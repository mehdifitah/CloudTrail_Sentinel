"""Automated tests for synthetic data generation, Pydantic schema validation, labeling, and splits."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from src.generate_data import DEFAULT_SEED, generate_dataset
from src.schema import FORBIDDEN_LABEL_FIELDS, validate_cloudtrail_payload
from src.validate_data import validate_dataset

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
SAMPLES_DIR = DATA_DIR / "samples"


def test_generated_json_and_schema_valid() -> None:
    logs_path = DATA_DIR / "cloudtrail_logs.json"
    assert logs_path.exists(), "data/cloudtrail_logs.json must exist."

    with logs_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)

    assert isinstance(payload, dict) and "Records" in payload
    assert 5000 <= len(payload["Records"]) <= 11000

    result = validate_cloudtrail_payload(payload, check_no_labels=True)
    assert result.is_valid
    assert result.invalid_records == 0
    assert len(result.duplicate_event_ids) == 0
    assert result.label_leak_records == 0


def test_schema_allows_extra_fields_and_rejects_invalid_records() -> None:
    valid_with_extra = {
        "Records": [
            {
                "eventVersion": "1.08",
                "eventID": "11111111-1111-4111-8111-111111111111",
                "eventTime": "2026-01-01T10:00:00Z",
                "eventSource": "iam.amazonaws.com",
                "eventName": "ListUsers",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLE0001",
                    "arn": "arn:aws:iam::123456789012:user/alice.admin",
                    "accountId": "123456789012",
                    "userName": "alice.admin",
                },
                "sourceIPAddress": "192.0.2.10",
                "userAgent": "aws-cli/2.15.30",
                "awsRegion": "eu-west-1",
                "requestParameters": None,
                "responseElements": None,
                "errorCode": None,
                "readOnly": True,
                # Extra valid CloudTrail field
                "recipientAccountId": "123456789012",
                "eventType": "AwsApiCall",
            }
        ]
    }
    res_ok = validate_cloudtrail_payload(valid_with_extra)
    assert res_ok.is_valid
    assert res_ok.valid_records == 1

    # Invalid timestamp & duplicate eventID & missing userName
    bad_payload = {
        "Records": [
            {
                **valid_with_extra["Records"][0],
                "eventTime": "not-a-timestamp",
            },
            {
                **valid_with_extra["Records"][0],
                "eventID": "22222222-2222-4222-8222-222222222222",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLE0001",
                    "arn": "arn:aws:iam::123456789012:user/alice.admin",
                    "accountId": "123456789012",
                },
            },
        ]
    }
    res_bad = validate_cloudtrail_payload(bad_payload)
    assert not res_bad.is_valid
    assert res_bad.invalid_records == 2

    # Duplicate eventID detection
    dup_payload = {
        "Records": [valid_with_extra["Records"][0], dict(valid_with_extra["Records"][0])]
    }
    res_dup = validate_cloudtrail_payload(dup_payload)
    assert not res_dup.is_valid
    assert len(res_dup.duplicate_event_ids) == 1


def test_raw_logs_do_not_contain_labels_and_labels_cover_all_events() -> None:
    summary = validate_dataset()
    assert summary["all_checks_passed"], f"Dataset validation failed: {summary}"

    with (DATA_DIR / "cloudtrail_logs.json").open("r", encoding="utf-8") as fh:
        records = json.load(fh)["Records"]

    for rec in records:
        assert not FORBIDDEN_LABEL_FIELDS.intersection(rec.keys())

    labels_df = pd.read_csv(DATA_DIR / "labels.csv", keep_default_na=False)
    assert len(labels_df) == len(records)
    assert labels_df["eventID"].nunique() == len(records)

    scenarios = set(labels_df.loc[labels_df["is_malicious"] == 1, "scenario_id"])
    assert scenarios == {
        "privilege_escalation",
        "compromised_credentials",
        "persistence_defense_evasion",
    }


def test_dataset_splits_integrity_and_scenario_isolation() -> None:
    train_df = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    val_df = pd.read_csv(DATA_DIR / "validation.csv", keep_default_na=False)
    test_df = pd.read_csv(DATA_DIR / "test.csv", keep_default_na=False)

    # Chronological boundaries
    assert train_df["day_index"].max() <= 8
    assert val_df["day_index"].min() >= 9 and val_df["day_index"].max() <= 11
    assert test_df["day_index"].min() >= 12

    # Zero event overlap
    train_ids = set(train_df["eventID"])
    val_ids = set(val_df["eventID"])
    test_ids = set(test_df["eventID"])
    assert not (train_ids & val_ids)
    assert not (train_ids & test_ids)
    assert not (val_ids & test_ids)

    # Zero scenario instances crossing split boundaries
    train_inst = set(train_df.loc[train_df["instance_id"] != "", "instance_id"])
    val_inst = set(val_df.loc[val_df["instance_id"] != "", "instance_id"])
    test_inst = set(test_df.loc[test_df["instance_id"] != "", "instance_id"])
    assert not (train_inst & val_inst)
    assert not (train_inst & test_inst)
    assert not (val_inst & test_inst)

    # All 3 scenarios present in validation and test
    expected_scenarios = {
        "privilege_escalation",
        "compromised_credentials",
        "persistence_defense_evasion",
    }
    assert set(val_df.loc[val_df["scenario_id"] != "", "scenario_id"]) == expected_scenarios
    assert set(test_df.loc[test_df["scenario_id"] != "", "scenario_id"]) == expected_scenarios


def test_reproducible_dataset_generation() -> None:
    payload_a, labels_a = generate_dataset(seed=DEFAULT_SEED)
    payload_b, labels_b = generate_dataset(seed=DEFAULT_SEED)

    assert payload_a == payload_b
    pd.testing.assert_frame_equal(labels_a, labels_b)


def test_demo_sample_files_valid() -> None:
    for fname in [
        "normal_activity.json",
        "privilege_escalation_demo.json",
        "suspicious_activity.json",
        "mixed_activity.json",
    ]:
        path = SAMPLES_DIR / fname
        assert path.exists(), f"Missing demonstration file: {path}"
        with path.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        result = validate_cloudtrail_payload(payload, check_no_labels=True)
        assert result.is_valid, f"Sample file {fname} failed validation: {result.errors}"
