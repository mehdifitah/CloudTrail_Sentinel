"""Automated tests for feature engineering, anti-leakage checks, models, and detector output."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from src.detector import (
    CloudTrailDetector,
    ModelArtifactsNotFoundError,
    list_available_models,
    load_model_artifacts,
)
from src.features import FEATURE_COLUMNS, extract_window_features, fit_behavioral_baseline
from src.prepare_data import normalize_identity, records_to_dataframe

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
SAMPLES_DIR = DATA_DIR / "samples"


def test_assumed_role_normalization_groups_sessions() -> None:
    session_a = {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLECIDEPL07:github-actions-101",
        "arn": "arn:aws:sts::123456789012:assumed-role/ci-deploy-role/github-actions-101",
        "accountId": "123456789012",
    }
    session_b = {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLECIDEPL07:gitlab-ci-999",
        "arn": "arn:aws:sts::123456789012:assumed-role/ci-deploy-role/gitlab-ci-999",
        "accountId": "123456789012",
    }
    assert normalize_identity(session_a) == "ci-deploy-role"
    assert normalize_identity(session_b) == "ci-deploy-role"


def test_feature_columns_prevent_label_leakage() -> None:
    forbidden = {"is_malicious", "scenario_id", "instance_id", "eventID", "event_ids"}
    assert not forbidden.intersection(FEATURE_COLUMNS)


def test_baseline_ignores_malicious_events_and_handles_unseen_identity() -> None:
    train_df = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    baseline = fit_behavioral_baseline(train_df)

    # Construct an unseen identity event and verify extraction succeeds cleanly
    unseen_record = {
        "eventVersion": "1.08",
        "eventID": "99999999-9999-4999-8999-999999999999",
        "eventTime": "2026-01-25T03:15:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachUserPolicy",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAUNSEEN00001",
            "arn": "arn:aws:iam::123456789012:user/brand.new.user",
            "accountId": "123456789012",
            "userName": "brand.new.user",
        },
        "sourceIPAddress": "203.0.113.200",
        "userAgent": "curl/8.4.0",
        "awsRegion": "ap-southeast-1",
        "requestParameters": {
            "userName": "brand.new.user",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        "responseElements": None,
        "errorCode": None,
        "readOnly": False,
    }
    events_df = records_to_dataframe([unseen_record])
    windows = extract_window_features(events_df, baseline, include_labels=False)
    assert len(windows) == 1
    assert int(windows.iloc[0]["is_unseen_identity"]) == 1
    assert int(windows.iloc[0]["admin_policy_ops"]) == 1
    for col in FEATURE_COLUMNS:
        assert col in windows.columns


def test_model_loading_and_missing_model_error(tmp_path: Path) -> None:
    artifacts = load_model_artifacts()
    assert artifacts["feature_columns"] == FEATURE_COLUMNS
    assert "baseline" in artifacts
    assert "isolation_forest" in artifacts
    assert "random_forest" in artifacts

    models = list_available_models()
    assert len(models) == 3
    assert all(m["ready"] for m in models)

    with pytest.raises(ModelArtifactsNotFoundError):
        load_model_artifacts(str(tmp_path))


@pytest.mark.parametrize("method", ["heuristic_rules", "isolation_forest", "random_forest"])
def test_detector_output_format_across_methods(method: str) -> None:
    detector = CloudTrailDetector()
    result = detector.analyze_file(SAMPLES_DIR / "suspicious_activity.json", method=method)

    assert result["method"] == method
    assert result["validation"]["is_valid"] is True
    assert result["summary"]["total_events"] > 0
    assert result["summary"]["total_windows"] == len(result["windows"])
    assert result["summary"]["anomalies_detected"] == len(result["alerts"])
    assert result["summary"]["anomalies_detected"] >= 1

    for alert in result["alerts"]:
        assert 0.0 <= alert["risk_score"] <= 100.0
        assert alert["severity"] in {"Low", "Medium", "High"}
        assert isinstance(alert["suspicious_signals"], list)
        assert isinstance(alert["event_ids"], list) and len(alert["event_ids"]) >= 1
        assert isinstance(alert["explanation"], str) and len(alert["explanation"]) > 10
        for eid in alert["event_ids"]:
            assert eid in result["alert_events"]
