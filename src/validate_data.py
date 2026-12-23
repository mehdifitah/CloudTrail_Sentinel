"""Validate synthetic CloudTrail logs and ground-truth labels."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

import pandas as pd

from src.schema import ValidationResult, validate_cloudtrail_payload

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOGS_PATH = PROJECT_ROOT / "data" / "cloudtrail_logs.json"
DEFAULT_LABELS_PATH = PROJECT_ROOT / "data" / "labels.csv"


def validate_dataset(
    logs_path: Path = DEFAULT_LOGS_PATH,
    labels_path: Path | None = DEFAULT_LABELS_PATH,
) -> dict[str, Any]:
    """Validate CloudTrail JSON logs and verify 1-to-1 alignment with labels.csv."""
    with logs_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)

    record_validation: ValidationResult = validate_cloudtrail_payload(payload, check_no_labels=True)
    summary = record_validation.to_dict()

    label_errors: list[str] = []
    if labels_path is not None and labels_path.exists():
        labels_df = pd.read_csv(labels_path, keep_default_na=False)
        required_cols = {"eventID", "is_malicious", "scenario_id", "instance_id"}
        missing_cols = required_cols.difference(labels_df.columns)
        if missing_cols:
            label_errors.append(f"labels.csv missing required columns: {sorted(missing_cols)}")
        else:
            record_ids = {r["eventID"] for r in record_validation.validated_records}
            label_ids = set(labels_df["eventID"].astype(str))

            missing_labels = record_ids - label_ids
            extra_labels = label_ids - record_ids
            dup_labels = int(labels_df["eventID"].duplicated().sum())

            if missing_labels:
                label_errors.append(f"{len(missing_labels)} CloudTrail events are missing labels.")
            if extra_labels:
                label_errors.append(f"{len(extra_labels)} labels do not match any CloudTrail event.")
            if dup_labels:
                label_errors.append(f"{dup_labels} duplicate eventID entries in labels.csv.")

            invalid_flags = ~labels_df["is_malicious"].isin([0, 1])
            if invalid_flags.any():
                label_errors.append(f"{int(invalid_flags.sum())} rows have is_malicious outside {{0, 1}}.")

            benign_with_scenario = (
                (labels_df["is_malicious"] == 0)
                & ((labels_df["scenario_id"] != "") | (labels_df["instance_id"] != ""))
            )
            if benign_with_scenario.any():
                label_errors.append(
                    f"{int(benign_with_scenario.sum())} benign rows have non-empty scenario_id or instance_id."
                )

            malicious_missing_meta = (
                (labels_df["is_malicious"] == 1)
                & ((labels_df["scenario_id"] == "") | (labels_df["instance_id"] == ""))
            )
            if malicious_missing_meta.any():
                label_errors.append(
                    f"{int(malicious_missing_meta.sum())} malicious rows lack scenario_id or instance_id."
                )
    elif labels_path is not None:
        label_errors.append(f"Labels file not found: {labels_path}")

    summary["label_errors"] = label_errors
    summary["all_checks_passed"] = bool(record_validation.is_valid and len(label_errors) == 0)
    return summary


def main() -> None:
    summary = validate_dataset()
    print("CloudTrail Sentinel - Dataset Validation")
    print(f"  Total records       : {summary['total_records']}")
    print(f"  Valid records       : {summary['valid_records']}")
    print(f"  Invalid records     : {summary['invalid_records']}")
    print(f"  Duplicate eventIDs  : {summary['duplicate_event_id_count']}")
    print(f"  Label leak records  : {summary['label_leak_records']}")
    if summary["sample_errors"]:
        print("  Record errors (sample):")
        for err in summary["sample_errors"]:
            print(f"    - {err}")
    if summary["label_errors"]:
        print("  Label errors:")
        for err in summary["label_errors"]:
            print(f"    - {err}")
    print(f"  Overall status      : {'PASSED' if summary['all_checks_passed'] else 'FAILED'}")
    if not summary["all_checks_passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
