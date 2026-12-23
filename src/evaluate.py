"""Evaluate Heuristic Rules, Isolation Forest, and Random Forest on the untouched test split.

Computes window-level classification metrics, per-scenario incident recall,
per-identity false positive rates on benign windows, and incident time-to-detect
from first malicious event to end of the first alerted 15-minute window.
Saves machine-readable metrics to `reports/metrics.json` and a detailed report
to `reports/evaluation_report.md`.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from src.features import extract_window_features
from src.rules import score_windows_heuristic
from src.train_models import isolation_raw_to_risk_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"
REPORTS_DIR = PROJECT_ROOT / "reports"


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _compute_method_metrics(
    test_windows: pd.DataFrame,
    test_events: pd.DataFrame,
    predictions: np.ndarray,
    risk_scores: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    """Compute full window-level, identity-level, and incident-level metrics for one method."""
    y_true = test_windows["is_malicious"].astype(int).values
    y_pred = predictions.astype(int)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    # 1. Per-identity false positive rate computed strictly over benign windows
    identity_fpr: dict[str, dict[str, Any]] = {}
    eval_df = test_windows[["normalized_identity", "is_malicious", "window_start", "window_end", "instance_ids"]].copy()
    eval_df["pred"] = y_pred
    eval_df["risk_score"] = risk_scores

    for identity, grp in eval_df.groupby("normalized_identity"):
        benign_grp = grp[grp["is_malicious"] == 0]
        n_benign = int(len(benign_grp))
        n_fp = int((benign_grp["pred"] == 1).sum())
        id_fpr = round(n_fp / n_benign, 4) if n_benign > 0 else 0.0
        identity_fpr[str(identity)] = {
            "benign_windows": n_benign,
            "false_positives": n_fp,
            "false_positive_rate": id_fpr,
        }

    # 2. Scenario recall & time-to-detect per scenario instance in test_events
    mal_events = test_events[test_events["is_malicious"] == 1].copy()
    instance_meta = (
        mal_events.groupby(["instance_id", "scenario_id"])
        .agg(
            first_malicious_time=("eventTime", "min"),
            last_malicious_time=("eventTime", "max"),
            actor=("normalized_identity", "first"),
            malicious_events=("eventID", "count"),
        )
        .reset_index()
        .sort_values(["scenario_id", "instance_id"])
    )

    scenario_totals: dict[str, int] = {}
    scenario_detected: dict[str, int] = {}
    detected_delays_minutes: list[float] = []
    incident_details: list[dict[str, Any]] = []
    missed_incidents: list[dict[str, Any]] = []

    for _, inst in instance_meta.iterrows():
        inst_id = str(inst["instance_id"])
        scen_id = str(inst["scenario_id"])
        first_ts = _parse_utc(str(inst["first_malicious_time"]))

        scenario_totals[scen_id] = scenario_totals.get(scen_id, 0) + 1

        # All test windows overlapping this instance's malicious activity
        matching_windows = eval_df[eval_df["instance_ids"].apply(lambda ids: inst_id in ids)]
        alerted_windows = matching_windows[matching_windows["pred"] == 1].sort_values("window_end")

        if len(alerted_windows) > 0:
            scenario_detected[scen_id] = scenario_detected.get(scen_id, 0) + 1
            first_alert_end = _parse_utc(str(alerted_windows.iloc[0]["window_end"]))
            delay_seconds = max(0.0, (first_alert_end - first_ts).total_seconds())
            delay_minutes = round(delay_seconds / 60.0, 2)
            detected_delays_minutes.append(delay_minutes)
            incident_details.append(
                {
                    "instance_id": inst_id,
                    "scenario_id": scen_id,
                    "actor": str(inst["actor"]),
                    "first_malicious_time": str(inst["first_malicious_time"]),
                    "first_alert_window_end": str(alerted_windows.iloc[0]["window_end"]),
                    "detected": True,
                    "detection_delay_minutes": delay_minutes,
                    "max_risk_score": round(float(alerted_windows["risk_score"].max()), 2),
                }
            )
        else:
            missed_entry = {
                "instance_id": inst_id,
                "scenario_id": scen_id,
                "actor": str(inst["actor"]),
                "first_malicious_time": str(inst["first_malicious_time"]),
                "first_alert_window_end": None,
                "detected": False,
                "detection_delay_minutes": None,
                "max_risk_score": round(float(matching_windows["risk_score"].max()), 2)
                if len(matching_windows)
                else 0.0,
            }
            incident_details.append(missed_entry)
            missed_incidents.append(missed_entry)

    scenario_recall: dict[str, dict[str, Any]] = {}
    for scen_id in sorted(scenario_totals):
        tot = scenario_totals[scen_id]
        det = scenario_detected.get(scen_id, 0)
        scenario_recall[scen_id] = {
            "detected_instances": det,
            "total_instances": tot,
            "recall": round(det / tot, 4) if tot > 0 else 0.0,
        }

    total_instances = int(sum(scenario_totals.values()))
    total_detected = int(sum(scenario_detected.values()))

    detection_delay = {
        "detected_instances": total_detected,
        "total_instances": total_instances,
        "missed_instances_count": len(missed_incidents),
        "mean_delay_minutes": round(float(np.mean(detected_delays_minutes)), 2)
        if detected_delays_minutes
        else None,
        "median_delay_minutes": round(float(np.median(detected_delays_minutes)), 2)
        if detected_delays_minutes
        else None,
        "min_delay_minutes": round(float(np.min(detected_delays_minutes)), 2)
        if detected_delays_minutes
        else None,
        "max_delay_minutes": round(float(np.max(detected_delays_minutes)), 2)
        if detected_delays_minutes
        else None,
        "missed_incidents": missed_incidents,
        "incidents": incident_details,
    }

    return {
        "threshold": threshold,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
            "matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        },
        "scenario_recall": scenario_recall,
        "identity_fpr": identity_fpr,
        "detection_delay": detection_delay,
    }


def write_evaluation_report(metrics: dict[str, Any], report_path: Path = REPORTS_DIR / "evaluation_report.md") -> None:
    """Write human-readable comparison report from actual saved evaluation metrics."""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    test_info = metrics["test_dataset"]
    models_data = metrics["models"]
    display_names = {
        "heuristic_rules": "Heuristic Rules",
        "isolation_forest": "Isolation Forest",
        "random_forest": "Random Forest",
    }

    lines = [
        "# CloudTrail Sentinel — Model Evaluation Report",
        "",
        "## 1. Evaluation Methodology",
        "",
        "- **Test set**: Chronological hold-out split covering **Days 12-14** (`data/test.csv`), completely untouched during baseline fitting, model training, and threshold selection.",
        f"- **Evaluated test windows**: {test_info['total_windows']:,} total ({test_info['benign_windows']:,} benign, {test_info['malicious_windows']:,} malicious) across {test_info['identities']} identities and {test_info['total_incidents']} independent suspicious incidents.",
        "- **Decision thresholds**: Selected strictly on the chronological validation split (Days 9-11).",
        "- **Scenario Recall**: Proportion of independent test scenario instances detected in at least one window during their malicious activity period.",
        "- **Detection Delay (Time-to-Detect)**: Elapsed time from the first malicious event of an incident to the **end of the first alerted 15-minute window**. Missed incidents are reported separately and never assigned a zero delay.",
        "",
        "## 2. Model Comparison Summary (Test Split)",
        "",
        "| Model | Threshold | Accuracy | Precision | Recall | F1-Score | False Positive Rate | Incidents Detected | Mean Delay (min) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
        m = models_data[key]
        dd = m["detection_delay"]
        delay_str = f"{dd['mean_delay_minutes']:.2f}" if dd["mean_delay_minutes"] is not None else "N/A"
        lines.append(
            f"| {display_names[key]} | {m['threshold']:.1f} | {m['accuracy']:.4f} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | {m['f1_score']:.4f} | "
            f"{m['false_positive_rate']:.4f} | {dd['detected_instances']}/{dd['total_instances']} | {delay_str} |"
        )

    lines.extend(["", "## 3. Scenario Recall Comparison", "", "| Scenario | Heuristic Rules | Isolation Forest | Random Forest |", "|---|---:|---:|---:|"])
    scenarios = sorted(next(iter(models_data.values()))["scenario_recall"].keys())
    for scen in scenarios:
        row_cells = [f"`{scen}`"]
        for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
            sr = models_data[key]["scenario_recall"][scen]
            row_cells.append(f"{sr['detected_instances']}/{sr['total_instances']} ({sr['recall'] * 100:.1f}%)")
        lines.append("| " + " | ".join(row_cells) + " |")

    lines.extend(["", "## 4. Confusion Matrices (Window-Level)", ""])
    for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
        cm = models_data[key]["confusion_matrix"]
        lines.extend(
            [
                f"### {display_names[key]}",
                "",
                "| Actual \\ Predicted | Benign (0) | Malicious (1) |",
                "|---|---:|---:|",
                f"| **Benign (0)** | {cm['tn']} (TN) | {cm['fp']} (FP) |",
                f"| **Malicious (1)** | {cm['fn']} (FN) | {cm['tp']} (TP) |",
                "",
            ]
        )

    lines.extend(["## 5. False Positive Rate per Identity (Benign Test Windows)", ""])
    lines.append("| Identity | Benign Windows | Heuristic FPR | Isolation Forest FPR | Random Forest FPR |")
    lines.append("|---|---:|---:|---:|---:|")
    identities = sorted(next(iter(models_data.values()))["identity_fpr"].keys())
    for ident in identities:
        b_cnt = models_data["heuristic_rules"]["identity_fpr"][ident]["benign_windows"]
        h_fpr = models_data["heuristic_rules"]["identity_fpr"][ident]["false_positive_rate"]
        i_fpr = models_data["isolation_forest"]["identity_fpr"][ident]["false_positive_rate"]
        r_fpr = models_data["random_forest"]["identity_fpr"][ident]["false_positive_rate"]
        lines.append(f"| `{ident}` | {b_cnt} | {h_fpr:.4f} | {i_fpr:.4f} | {r_fpr:.4f} |")

    lines.extend(["", "## 6. Detection Delay & Missed Incidents", ""])
    for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
        dd = models_data[key]["detection_delay"]
        lines.append(f"### {display_names[key]}")
        lines.append(
            f"- **Detected incidents**: {dd['detected_instances']} / {dd['total_instances']}"
        )
        lines.append(
            f"- **Missed incidents**: {dd['missed_instances_count']}"
            + (
                f" ({', '.join(item['instance_id'] for item in dd['missed_incidents'])})"
                if dd["missed_incidents"]
                else " (none)"
            )
        )
        if dd["mean_delay_minutes"] is not None:
            lines.append(
                f"- **Detection delay (detected incidents only)**: mean = {dd['mean_delay_minutes']:.2f} min, "
                f"median = {dd['median_delay_minutes']:.2f} min, range = [{dd['min_delay_minutes']:.2f}, {dd['max_delay_minutes']:.2f}] min"
            )
        lines.append("")

    lines.extend(
        [
            "## 7. Model Strengths and Weaknesses",
            "",
            "- **Heuristic Rules**: Fully transparent, easy for security analysts to audit and tune, requires no labeled training data. However, static rule weights can struggle when attackers mimic normal timing/IP patterns or when novel attack patterns do not match predefined rules.",
            "- **Isolation Forest**: Unsupervised anomaly detector trained strictly on benign windows—capable of flagging previously unseen attack patterns without malicious labels. Its tradeoff is higher sensitivity to rare but legitimate administrative bursts or travel connections.",
            "- **Random Forest**: Supervised ensemble classifier that learns non-linear feature interactions from labeled examples, typically achieving strong precision/recall balance on known threat patterns. Its key limitation is dependence on labeled training data and potential blind spots for completely novel attack types.",
            "",
            "## 8. Dataset & Evaluation Limitations",
            "",
            "- **Synthetic data cannot establish generalization to real AWS environments.** All logs were generated locally using scripted distributions and RFC 5737 documentation IP addresses.",
            "- The test split contains 3 days of activity and 9 independent malicious incidents (3 per scenario); small incident counts mean single missed or delayed incidents noticeably shift percentage metrics.",
            "- Fixed 15-minute tumbling windows introduce up to 15 minutes of structural detection latency because alerts are emitted at window completion.",
            "",
        ]
    )

    report_path.write_text("\n".join(lines), encoding="utf-8")


def evaluate_models(
    test_csv: Path = DATA_DIR / "test.csv",
    models_dir: Path = MODELS_DIR,
    reports_dir: Path = REPORTS_DIR,
) -> dict[str, Any]:
    """Run evaluation of all three saved detection methods on the untouched test split."""
    reports_dir.mkdir(parents=True, exist_ok=True)

    baseline = joblib.load(models_dir / "baseline.joblib")
    feature_columns: list[str] = joblib.load(models_dir / "feature_columns.joblib")
    heur_cfg = joblib.load(models_dir / "heuristic_config.joblib")
    iso_bundle = joblib.load(models_dir / "isolation_forest.joblib")
    rf_bundle = joblib.load(models_dir / "random_forest.joblib")

    test_events = pd.read_csv(test_csv, keep_default_na=False)
    test_windows = extract_window_features(test_events, baseline, include_labels=True)
    X_test = test_windows[feature_columns].astype(float).values

    # 1. Heuristic Rules
    heur_thresh = float(heur_cfg["threshold"])
    heur_scores_df = score_windows_heuristic(test_windows, threshold=heur_thresh)
    heur_metrics = _compute_method_metrics(
        test_windows,
        test_events,
        heur_scores_df["prediction"].values,
        heur_scores_df["risk_score"].values,
        heur_thresh,
    )

    # 2. Isolation Forest
    X_test_scaled = iso_bundle["scaler"].transform(X_test)
    iso_raw = -iso_bundle["model"].decision_function(X_test_scaled)
    iso_risk = isolation_raw_to_risk_score(iso_raw, iso_bundle["low_ref"], iso_bundle["p99_ref"])
    iso_thresh = float(iso_bundle["threshold"])
    iso_preds = (iso_risk >= iso_thresh).astype(int)
    iso_metrics = _compute_method_metrics(
        test_windows,
        test_events,
        iso_preds,
        iso_risk,
        iso_thresh,
    )

    # 3. Random Forest
    rf_risk = np.round(rf_bundle["model"].predict_proba(X_test)[:, 1] * 100.0, 2)
    rf_thresh = float(rf_bundle["threshold"])
    rf_preds = (rf_risk >= rf_thresh).astype(int)
    rf_metrics = _compute_method_metrics(
        test_windows,
        test_events,
        rf_preds,
        rf_risk,
        rf_thresh,
    )

    total_windows = len(test_windows)
    mal_windows = int(test_windows["is_malicious"].sum())
    total_incidents = int(test_events.loc[test_events["instance_id"] != "", "instance_id"].nunique())

    metrics = {
        "test_dataset": {
            "total_events": int(len(test_events)),
            "total_windows": int(total_windows),
            "benign_windows": int(total_windows - mal_windows),
            "malicious_windows": mal_windows,
            "identities": int(test_windows["normalized_identity"].nunique()),
            "total_incidents": total_incidents,
        },
        "models": {
            "heuristic_rules": heur_metrics,
            "isolation_forest": iso_metrics,
            "random_forest": rf_metrics,
        },
    }

    with (reports_dir / "metrics.json").open("w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)

    write_evaluation_report(metrics, reports_dir / "evaluation_report.md")
    return metrics


def main() -> None:
    metrics = evaluate_models()
    print("CloudTrail Sentinel - Test Set Evaluation Complete")
    for name, m in metrics["models"].items():
        dd = m["detection_delay"]
        print(
            f"  {name:18s} | Acc={m['accuracy']:.4f} | Prec={m['precision']:.4f} | "
            f"Rec={m['recall']:.4f} | F1={m['f1_score']:.4f} | FPR={m['false_positive_rate']:.4f} | "
            f"Incidents={dd['detected_instances']}/{dd['total_instances']} | "
            f"MeanDelay={dd['mean_delay_minutes']}m"
        )
    print("  Saved reports/metrics.json and reports/evaluation_report.md")


if __name__ == "__main__":
    main()
