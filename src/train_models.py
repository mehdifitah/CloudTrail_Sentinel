"""Train and save CloudTrail Sentinel detection models using train and validation splits only.

Trains:
  1. Heuristic Rules threshold (tuned on validation data only)
  2. Isolation Forest (trained strictly on benign training windows, threshold tuned on validation)
  3. Random Forest (trained on labeled training windows, threshold tuned on validation)

Never reads or touches `data/test.csv`. Saves all artifacts to `models/` using joblib.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.preprocessing import StandardScaler

from src.features import FEATURE_COLUMNS, extract_window_features, fit_behavioral_baseline
from src.rules import score_windows_heuristic, select_rule_threshold

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"
RANDOM_SEED = 42


def isolation_raw_to_risk_score(
    raw_scores: np.ndarray,
    low_ref: float,
    p99_ref: float,
) -> np.ndarray:
    """Convert raw Isolation Forest anomaly scores (-decision_function) into a 0-100 risk score.

    Documented scaling formula fitted on benign training windows only:
      - `low_ref` (5th percentile of benign training raw scores) maps to 0.
      - `p99_ref` (99th percentile of benign training raw scores) maps to 60.
      - More anomalous points scale linearly above 60 and are clipped to [0, 100].
    """
    denom = max(p99_ref - low_ref, 1e-6)
    scaled = (raw_scores - low_ref) / denom * 60.0
    return np.round(np.clip(scaled, 0.0, 100.0), 2)


def _select_best_threshold(
    val_scores: np.ndarray,
    val_labels: np.ndarray,
    low: float = 20.0,
    high: float = 85.0,
    step: float = 1.0,
) -> tuple[float, float]:
    """Select decision threshold on validation scores maximizing F1-score.

    Breaks ties by choosing the higher threshold to reduce false positives.
    """
    best_thresh = 50.0
    best_f1 = -1.0
    for candidate in np.arange(low, high + 1e-9, step):
        preds = (val_scores >= candidate).astype(int)
        score = float(f1_score(val_labels, preds, zero_division=0))
        if score > best_f1 + 1e-9 or (abs(score - best_f1) <= 1e-9 and candidate > best_thresh):
            best_f1 = score
            best_thresh = float(candidate)
    return round(best_thresh, 2), round(best_f1, 4)


def train_and_save_models(
    train_csv: Path = DATA_DIR / "train.csv",
    val_csv: Path = DATA_DIR / "validation.csv",
    models_dir: Path = MODELS_DIR,
) -> dict[str, Any]:
    """Fit behavioral baselines, train models, tune thresholds on validation, and save artifacts."""
    models_dir.mkdir(parents=True, exist_ok=True)

    train_events = pd.read_csv(train_csv, keep_default_na=False)
    val_events = pd.read_csv(val_csv, keep_default_na=False)

    # 1. Fit behavioral baseline strictly on benign training events
    baseline = fit_behavioral_baseline(train_events)

    # 2. Extract 15-minute identity windows for train and validation
    train_windows = extract_window_features(train_events, baseline, include_labels=True)
    val_windows = extract_window_features(val_events, baseline, include_labels=True)

    X_train = train_windows[FEATURE_COLUMNS].astype(float).values
    y_train = train_windows["is_malicious"].astype(int).values
    X_val = val_windows[FEATURE_COLUMNS].astype(float).values
    y_val = val_windows["is_malicious"].astype(int).values

    # 3. Heuristic Rules threshold tuning on validation split only
    val_heur_df = score_windows_heuristic(val_windows)
    heuristic_threshold = select_rule_threshold(val_heur_df["risk_score"].values, y_val)
    val_heur_preds = (val_heur_df["risk_score"].values >= heuristic_threshold).astype(int)
    val_heur_f1 = round(float(f1_score(y_val, val_heur_preds, zero_division=0)), 4)

    # 4. Isolation Forest trained strictly on BENIGN training windows
    benign_mask = y_train == 0
    X_train_benign = X_train[benign_mask]

    iso_scaler = StandardScaler()
    X_train_benign_scaled = iso_scaler.fit_transform(X_train_benign)
    X_val_scaled = iso_scaler.transform(X_val)

    iso_model = IsolationForest(
        n_estimators=200,
        max_samples="auto",
        contamination=0.02,
        random_state=RANDOM_SEED,
    )
    iso_model.fit(X_train_benign_scaled)

    # Reference percentiles fitted on benign training windows only
    benign_raw_scores = -iso_model.decision_function(X_train_benign_scaled)
    low_ref = float(np.percentile(benign_raw_scores, 5))
    p99_ref = float(np.percentile(benign_raw_scores, 99))

    val_iso_raw = -iso_model.decision_function(X_val_scaled)
    val_iso_risk = isolation_raw_to_risk_score(val_iso_raw, low_ref, p99_ref)
    iso_threshold, val_iso_f1 = _select_best_threshold(val_iso_risk, y_val, low=25.0, high=95.0, step=1.0)

    # 5. Random Forest trained on labeled training windows
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=RANDOM_SEED,
    )
    rf_model.fit(X_train, y_train)

    val_rf_risk = np.round(rf_model.predict_proba(X_val)[:, 1] * 100.0, 2)
    rf_threshold, val_rf_f1 = _select_best_threshold(val_rf_risk, y_val, low=15.0, high=85.0, step=1.0)

    # 6. Persist artifacts with joblib
    joblib.dump(baseline, models_dir / "baseline.joblib")
    joblib.dump(list(FEATURE_COLUMNS), models_dir / "feature_columns.joblib")
    joblib.dump({"threshold": heuristic_threshold}, models_dir / "heuristic_config.joblib")
    joblib.dump(
        {
            "model": iso_model,
            "scaler": iso_scaler,
            "low_ref": low_ref,
            "p99_ref": p99_ref,
            "threshold": iso_threshold,
        },
        models_dir / "isolation_forest.joblib",
    )
    joblib.dump(
        {
            "model": rf_model,
            "threshold": rf_threshold,
        },
        models_dir / "random_forest.joblib",
    )

    metadata = {
        "random_seed": RANDOM_SEED,
        "feature_columns": list(FEATURE_COLUMNS),
        "train_windows_total": int(len(train_windows)),
        "train_windows_benign": int(benign_mask.sum()),
        "train_windows_malicious": int((~benign_mask).sum()),
        "validation_windows_total": int(len(val_windows)),
        "validation_windows_malicious": int(y_val.sum()),
        "thresholds": {
            "heuristic_rules": heuristic_threshold,
            "isolation_forest": iso_threshold,
            "random_forest": rf_threshold,
        },
        "validation_f1": {
            "heuristic_rules": val_heur_f1,
            "isolation_forest": val_iso_f1,
            "random_forest": val_rf_f1,
        },
        "isolation_forest_scaling": {
            "low_ref_p05": round(low_ref, 6),
            "high_ref_p99": round(p99_ref, 6),
        },
    }

    with (models_dir / "model_metadata.json").open("w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    return metadata


def main() -> None:
    meta = train_and_save_models()
    print("CloudTrail Sentinel - Model Training Complete")
    print(
        f"  Train windows      : {meta['train_windows_total']} "
        f"(benign={meta['train_windows_benign']}, malicious={meta['train_windows_malicious']})"
    )
    print(
        f"  Validation windows : {meta['validation_windows_total']} "
        f"(malicious={meta['validation_windows_malicious']})"
    )
    print(f"  Tuned thresholds   : {meta['thresholds']}")
    print(f"  Validation F1      : {meta['validation_f1']}")
    print("  Saved artifacts to : models/")


if __name__ == "__main__":
    main()
