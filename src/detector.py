"""Shared CloudTrail anomaly detection engine used by both FastAPI and Streamlit.

Loads saved training baselines, feature column order, trained models, and
validation-selected thresholds from `models/`. Never retrains models or
requires ground-truth labels during uploaded file analysis.
"""

from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from src.features import extract_window_features
from src.prepare_data import records_to_dataframe
from src.rules import describe_observed_signals, score_to_severity, score_windows_heuristic
from src.schema import validate_cloudtrail_payload
from src.train_models import isolation_raw_to_risk_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"

METHOD_ALIASES: dict[str, str] = {
    "heuristic_rules": "heuristic_rules",
    "heuristic": "heuristic_rules",
    "rules": "heuristic_rules",
    "heuristic rules": "heuristic_rules",
    "isolation_forest": "isolation_forest",
    "isolation forest": "isolation_forest",
    "iforest": "isolation_forest",
    "random_forest": "random_forest",
    "random forest": "random_forest",
    "rf": "random_forest",
}

METHOD_METADATA: dict[str, dict[str, str]] = {
    "heuristic_rules": {
        "key": "heuristic_rules",
        "label": "Heuristic Rules",
        "type": "Rule-Based",
        "description": "Weighted cybersecurity rules combining IAM privilege changes, unfamiliar IP/region, off-hours activity, access failures, and CloudTrail tampering.",
    },
    "isolation_forest": {
        "key": "isolation_forest",
        "label": "Isolation Forest",
        "type": "Unsupervised ML",
        "description": "Unsupervised anomaly detection trained strictly on benign identity windows to detect unusual behavior without malicious training labels.",
    },
    "random_forest": {
        "key": "random_forest",
        "label": "Random Forest",
        "type": "Supervised ML",
        "description": "Supervised ensemble classifier trained on labeled benign and malicious activity windows with balanced class weights.",
    },
}


class ModelArtifactsNotFoundError(FileNotFoundError):
    """Raised when required trained model files are missing from `models/`."""


class PayloadValidationError(ValueError):
    """Raised when an uploaded CloudTrail JSON payload fails schema validation."""

    def __init__(self, message: str, validation_summary: dict[str, Any]) -> None:
        super().__init__(message)
        self.validation_summary = validation_summary


def normalize_method_name(method: str) -> str:
    """Resolve user-supplied detection method name to a canonical method key."""
    key = METHOD_ALIASES.get(method.strip().lower())
    if not key:
        valid = ", ".join(METHOD_METADATA.keys())
        raise ValueError(f"Unsupported detection method '{method}'. Supported methods: {valid}.")
    return key


@lru_cache(maxsize=4)
def load_model_artifacts(models_dir_str: str = str(DEFAULT_MODELS_DIR)) -> dict[str, Any]:
    """Load and cache trained models, scalers, thresholds, feature order, and baselines."""
    models_dir = Path(models_dir_str)
    required_files = [
        "baseline.joblib",
        "feature_columns.joblib",
        "heuristic_config.joblib",
        "isolation_forest.joblib",
        "random_forest.joblib",
    ]
    missing = [fname for fname in required_files if not (models_dir / fname).exists()]
    if missing:
        raise ModelArtifactsNotFoundError(
            f"Missing trained model artifacts in '{models_dir}': {', '.join(missing)}. "
            "Run 'python -m src.train_models' first."
        )

    return {
        "baseline": joblib.load(models_dir / "baseline.joblib"),
        "feature_columns": joblib.load(models_dir / "feature_columns.joblib"),
        "heuristic_config": joblib.load(models_dir / "heuristic_config.joblib"),
        "isolation_forest": joblib.load(models_dir / "isolation_forest.joblib"),
        "random_forest": joblib.load(models_dir / "random_forest.joblib"),
    }


def list_available_models(models_dir: Path = DEFAULT_MODELS_DIR) -> list[dict[str, Any]]:
    """Return metadata and saved thresholds for each supported detection method."""
    thresholds: dict[str, float | None] = {k: None for k in METHOD_METADATA}
    try:
        artifacts = load_model_artifacts(str(models_dir))
        thresholds["heuristic_rules"] = float(artifacts["heuristic_config"]["threshold"])
        thresholds["isolation_forest"] = float(artifacts["isolation_forest"]["threshold"])
        thresholds["random_forest"] = float(artifacts["random_forest"]["threshold"])
        ready = True
    except ModelArtifactsNotFoundError:
        ready = False

    models_list: list[dict[str, Any]] = []
    for key, info in METHOD_METADATA.items():
        models_list.append(
            {
                **info,
                "threshold": thresholds[key],
                "ready": ready,
            }
        )
    return models_list


class CloudTrailDetector:
    """High-level detection engine wrapping validation, feature extraction, and inference."""

    def __init__(self, models_dir: Path = DEFAULT_MODELS_DIR) -> None:
        self.models_dir = Path(models_dir)

    def _get_artifacts(self) -> dict[str, Any]:
        return load_model_artifacts(str(self.models_dir))

    def analyze_payload(
        self,
        payload: Any,
        method: str = "random_forest",
    ) -> dict[str, Any]:
        """Validate a CloudTrail JSON payload and detect anomalous 15-minute identity windows."""
        method_key = normalize_method_name(method)
        artifacts = self._get_artifacts()

        # 1. Validate CloudTrail records
        validation = validate_cloudtrail_payload(payload, check_no_labels=False)
        if not validation.is_valid:
            first_err = validation.errors[0] if validation.errors else "Invalid CloudTrail JSON structure."
            raise PayloadValidationError(first_err, validation.to_dict())

        validated_records = validation.validated_records
        records_by_id = {rec["eventID"]: rec for rec in validated_records}

        # 2. Parse records and extract 15-minute behavioral windows
        events_df = records_to_dataframe(validated_records)
        baseline = artifacts["baseline"]
        feature_columns: list[str] = artifacts["feature_columns"]
        windows_df = extract_window_features(events_df, baseline, include_labels=False)

        X = windows_df[feature_columns].astype(float).values

        # 3. Score windows with the selected detection method
        if method_key == "heuristic_rules":
            threshold = float(artifacts["heuristic_config"]["threshold"])
            heur_df = score_windows_heuristic(windows_df, threshold=threshold)
            risk_scores = heur_df["risk_score"].values
            predictions = heur_df["prediction"].values
            rule_signals = heur_df["triggered_rules"].tolist()
            rule_explanations = heur_df["explanation"].tolist()
        elif method_key == "isolation_forest":
            iso_bundle = artifacts["isolation_forest"]
            threshold = float(iso_bundle["threshold"])
            X_scaled = iso_bundle["scaler"].transform(X)
            raw_scores = -iso_bundle["model"].decision_function(X_scaled)
            risk_scores = isolation_raw_to_risk_score(raw_scores, iso_bundle["low_ref"], iso_bundle["p99_ref"])
            predictions = (risk_scores >= threshold).astype(int)
            rule_signals = None
            rule_explanations = None
        else:
            rf_bundle = artifacts["random_forest"]
            threshold = float(rf_bundle["threshold"])
            risk_scores = np.round(rf_bundle["model"].predict_proba(X)[:, 1] * 100.0, 2)
            predictions = (risk_scores >= threshold).astype(int)
            rule_signals = None
            rule_explanations = None

        # 4. Assemble structured window results and alerts with supporting evidence
        method_label = METHOD_METADATA[method_key]["label"]
        windows_out: list[dict[str, Any]] = []
        alerts_out: list[dict[str, Any]] = []
        alert_events: dict[str, dict[str, Any]] = {}

        for idx, row in windows_df.iterrows():
            score = round(float(risk_scores[idx]), 2)
            is_anom = bool(int(predictions[idx]) == 1)
            severity = score_to_severity(score)

            if method_key == "heuristic_rules":
                signals = list(rule_signals[idx]) if rule_signals else []
                explanation = str(rule_explanations[idx]) if rule_explanations else "Normal baseline activity."
            else:
                signals, obs_text = describe_observed_signals(row)
                if is_anom:
                    explanation = (
                        f"Flagged by {method_label} (risk score {score:.1f} >= threshold {threshold:.1f}). "
                        f"{obs_text}"
                    )
                else:
                    explanation = (
                        f"Classified as normal by {method_label} (risk score {score:.1f} < threshold {threshold:.1f})."
                    )

            window_item = {
                "window_id": int(idx) + 1,
                "identity": str(row["normalized_identity"]),
                "window_start": str(row["window_start"]),
                "window_end": str(row["window_end"]),
                "method": method_key,
                "method_label": method_label,
                "is_anomaly": is_anom,
                "risk_score": score,
                "severity": severity,
                "total_events": int(row["total_events"]),
                "unique_operations": int(row["unique_operations"]),
                "access_failures": int(row["access_failures"]),
                "iam_write_ops": int(row["iam_write_ops"]),
                "monitoring_evasion_ops": int(row["monitoring_evasion_ops"]),
                "has_unfamiliar_ip": bool(int(row["has_unfamiliar_ip"]) == 1),
                "has_unfamiliar_region": bool(int(row["has_unfamiliar_region"]) == 1),
                "off_hours_events": int(row["off_hours_events"]),
                "source_ips": list(row["source_ips"]),
                "regions": list(row["regions"]),
                "event_names_summary": str(row["event_names_summary"]),
                "suspicious_signals": signals,
                "event_ids": list(row["event_ids"]),
                "explanation": explanation,
            }
            windows_out.append(window_item)

            if is_anom:
                alerts_out.append(window_item)
                for eid in window_item["event_ids"]:
                    if eid in records_by_id:
                        alert_events[eid] = records_by_id[eid]

        alerts_out.sort(key=lambda item: (-item["risk_score"], item["window_start"]))

        high_risk = sum(1 for a in alerts_out if a["severity"] == "High")
        medium_risk = sum(1 for a in alerts_out if a["severity"] == "Medium")
        low_risk_alerts = sum(1 for a in alerts_out if a["severity"] == "Low")

        return {
            "method": method_key,
            "method_label": method_label,
            "threshold": threshold,
            "validation": validation.to_dict(),
            "summary": {
                "total_events": int(len(events_df)),
                "total_windows": int(len(windows_out)),
                "unique_identities": int(events_df["normalized_identity"].nunique()),
                "anomalies_detected": int(len(alerts_out)),
                "normal_windows": int(len(windows_out) - len(alerts_out)),
                "high_risk_alerts": int(high_risk),
                "medium_risk_alerts": int(medium_risk),
                "low_risk_alerts": int(low_risk_alerts),
                "time_range": {
                    "start": str(events_df["eventTime"].min()),
                    "end": str(events_df["eventTime"].max()),
                },
            },
            "windows": windows_out,
            "alerts": alerts_out,
            "alert_events": alert_events,
        }

    def analyze_file(self, file_path: Path | str, method: str = "random_forest") -> dict[str, Any]:
        """Load a CloudTrail JSON file from disk and analyze it."""
        path = Path(file_path)
        with path.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        return self.analyze_payload(payload, method=method)
