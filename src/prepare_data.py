"""Data preparation and chronological dataset splitting for CloudTrail Sentinel.

Parses raw AWS CloudTrail JSON logs with pandas, normalizes IAM and assumed-role
identities, assigns 15-minute time windows, merges labels for offline splits,
verifies zero leakage across split boundaries, writes train/validation/test CSVs,
and generates `reports/dataset_report.md`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from src.validate_data import validate_dataset

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
REPORTS_DIR = PROJECT_ROOT / "reports"

TRAIN_MAX_DAY = 8       # Days 1-8
VALIDATION_MAX_DAY = 11 # Days 9-11 (Days 12-14 -> Test)


def normalize_identity(user_identity: dict[str, Any]) -> str:
    """Normalize CloudTrail userIdentity so sessions of the same role group together.

    Examples:
      - IAMUser `alice.admin` -> `alice.admin`
      - AssumedRole `arn:aws:sts::123456789012:assumed-role/ci-deploy-role/github-actions-412`
        -> `ci-deploy-role`
      - Root -> `root`
    """
    identity_type = str(user_identity.get("type", "Unknown"))
    if identity_type == "Root":
        return "root"

    if identity_type == "IAMUser":
        username = user_identity.get("userName")
        if username:
            return str(username)

    if identity_type == "AssumedRole":
        session_ctx = user_identity.get("sessionContext") or {}
        issuer = session_ctx.get("sessionIssuer") or {}
        if issuer.get("userName"):
            return str(issuer["userName"])
        arn = str(user_identity.get("arn", ""))
        if ":assumed-role/" in arn:
            role_part = arn.split(":assumed-role/", 1)[1]
            return role_part.split("/", 1)[0]

    arn = str(user_identity.get("arn", ""))
    if "/" in arn:
        return arn.rsplit("/", 1)[-1]
    return str(user_identity.get("principalId", "unknown"))


def _extract_policy_is_admin(request_params: Any) -> int:
    """Return 1 if requestParameters references an AWS administrator-level managed policy."""
    if not isinstance(request_params, dict):
        return 0
    policy_arn = str(request_params.get("policyArn", "")).lower()
    if any(token in policy_arn for token in ("administratoraccess", "poweruseraccess", "iamfullaccess")):
        return 1
    return 0


def _extract_target_user(request_params: Any) -> str:
    """Return target userName from requestParameters if present."""
    if not isinstance(request_params, dict):
        return ""
    target = request_params.get("userName")
    return str(target) if target else ""


def records_to_dataframe(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Convert raw CloudTrail JSON records into a clean, analysis-ready DataFrame.

    This function is shared by offline dataset preparation AND online detection
    so live inference sees the exact same parsed schema as training.
    """
    rows: list[dict[str, Any]] = []
    for rec in records:
        uid = rec.get("userIdentity") or {}
        req_params = rec.get("requestParameters")
        rows.append(
            {
                "eventID": str(rec.get("eventID", "")),
                "eventTime": str(rec.get("eventTime", "")),
                "eventSource": str(rec.get("eventSource", "")),
                "eventName": str(rec.get("eventName", "")),
                "awsRegion": str(rec.get("awsRegion", "")),
                "sourceIPAddress": str(rec.get("sourceIPAddress", "")),
                "userAgent": str(rec.get("userAgent", "")),
                "errorCode": "" if rec.get("errorCode") is None else str(rec.get("errorCode")),
                "readOnly": bool(rec.get("readOnly", False)),
                "identity_type": str(uid.get("type", "")),
                "identity_arn": str(uid.get("arn", "")),
                "normalized_identity": normalize_identity(uid),
                "policy_is_admin": _extract_policy_is_admin(req_params),
                "target_user": _extract_target_user(req_params),
            }
        )

    df = pd.DataFrame(rows)
    if df.empty:
        return df

    df["eventTime_dt"] = pd.to_datetime(df["eventTime"], utc=True)
    df = df.sort_values(["eventTime_dt", "eventID"]).reset_index(drop=True)
    df["window_start"] = df["eventTime_dt"].dt.floor("15min").dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    df["window_end"] = (
        df["eventTime_dt"].dt.floor("15min") + pd.Timedelta(minutes=15)
    ).dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    df["hour_of_day"] = df["eventTime_dt"].dt.hour.astype(int)
    df["day_of_week"] = df["eventTime_dt"].dt.dayofweek.astype(int)

    first_day = df["eventTime_dt"].min().floor("D")
    df["day_index"] = ((df["eventTime_dt"].dt.floor("D") - first_day).dt.days + 1).astype(int)
    return df


def split_dataset_chronologically(
    events_df: pd.DataFrame,
    train_max_day: int = TRAIN_MAX_DAY,
    validation_max_day: int = VALIDATION_MAX_DAY,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split events chronologically into Train (days 1-8), Validation (days 9-11), Test (days 12-14).

    Raises ValueError if any event overlaps or any scenario instance crosses split boundaries.
    """
    train_df = events_df[events_df["day_index"] <= train_max_day].copy()
    val_df = events_df[
        (events_df["day_index"] > train_max_day) & (events_df["day_index"] <= validation_max_day)
    ].copy()
    test_df = events_df[events_df["day_index"] > validation_max_day].copy()

    # Guard against event overlap
    train_ids = set(train_df["eventID"])
    val_ids = set(val_df["eventID"])
    test_ids = set(test_df["eventID"])
    if (train_ids & val_ids) or (train_ids & test_ids) or (val_ids & test_ids):
        raise ValueError("Data leakage detected: overlapping eventIDs across dataset splits.")

    # Guard against scenario instances crossing split boundaries
    if "instance_id" in events_df.columns:
        split_instances = {
            "train": set(train_df.loc[train_df["instance_id"] != "", "instance_id"]),
            "validation": set(val_df.loc[val_df["instance_id"] != "", "instance_id"]),
            "test": set(test_df.loc[test_df["instance_id"] != "", "instance_id"]),
        }
        for left, right in [("train", "validation"), ("train", "test"), ("validation", "test")]:
            crossed = split_instances[left] & split_instances[right]
            if crossed:
                raise ValueError(
                    f"Data leakage detected: scenario instances cross {left}/{right} boundary: {sorted(crossed)}"
                )

    return train_df, val_df, test_df


def write_dataset_report(
    full_df: pd.DataFrame,
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    validation_summary: dict[str, Any],
    report_path: Path = REPORTS_DIR / "dataset_report.md",
) -> None:
    """Write a clear markdown report summarizing dataset statistics and validation results."""
    report_path.parent.mkdir(parents=True, exist_ok=True)

    total_events = len(full_df)
    total_identities = full_df["normalized_identity"].nunique()
    malicious_events = int(full_df["is_malicious"].sum())
    normal_events = total_events - malicious_events
    malicious_pct = (malicious_events / total_events * 100.0) if total_events else 0.0

    mal_df = full_df[full_df["is_malicious"] == 1]
    scenario_stats = (
        mal_df.groupby("scenario_id")
        .agg(events=("eventID", "count"), instances=("instance_id", "nunique"))
        .reset_index()
        .sort_values("scenario_id")
    )

    def _split_row(name: str, split_df: pd.DataFrame, days_label: str) -> str:
        n_total = len(split_df)
        n_mal = int(split_df["is_malicious"].sum())
        n_norm = n_total - n_mal
        n_inst = split_df.loc[split_df["instance_id"] != "", "instance_id"].nunique()
        n_scen = split_df.loc[split_df["scenario_id"] != "", "scenario_id"].nunique()
        return f"| {name} | {days_label} | {n_total:,} | {n_norm:,} | {n_mal:,} | {n_inst} | {n_scen} |"

    lines = [
        "# CloudTrail Sentinel — Dataset Report",
        "",
        "## 1. Overview",
        "",
        f"- **Total events**: {total_events:,}",
        f"- **Normalized identities**: {total_identities}",
        f"- **Normal (benign) events**: {normal_events:,} ({100.0 - malicious_pct:.2f}%)",
        f"- **Suspicious (malicious) events**: {malicious_events:,} ({malicious_pct:.2f}%)",
        f"- **Time span**: {full_df['eventTime'].min()} to {full_df['eventTime'].max()} ({full_df['day_index'].max()} days)",
        "- **Aggregation granularity**: 15-minute UTC windows per normalized identity",
        "",
        "## 2. Suspicious Scenarios Breakdown",
        "",
        "| Scenario ID | Events | Independent Instances |",
        "|---|---:|---:|",
    ]
    for _, row in scenario_stats.iterrows():
        lines.append(f"| `{row['scenario_id']}` | {int(row['events']):,} | {int(row['instances'])} |")

    lines.extend(
        [
            "",
            "## 3. Chronological Dataset Splits",
            "",
            "| Split | Days | Total Events | Normal Events | Malicious Events | Scenario Instances | Scenarios Present |",
            "|---|---|---:|---:|---:|---:|---:|",
            _split_row("Train", train_df, "Days 1-8"),
            _split_row("Validation", val_df, "Days 9-11"),
            _split_row("Test", test_df, "Days 12-14"),
            "",
            "### Anti-Leakage Guarantees",
            "- Splits are strictly chronological with zero overlapping `eventID`s.",
            "- Every suspicious scenario instance belongs entirely to a single split.",
            "- Raw CloudTrail JSON logs (`data/cloudtrail_logs.json`) contain **zero** label fields.",
            "- Behavioral baselines and model preprocessing are fitted strictly on benign training data (`train.csv`).",
            "- `is_malicious`, `scenario_id`, and `instance_id` are never used as model input features.",
            "",
            "## 4. Schema Validation Results",
            "",
            f"- **Total records checked**: {validation_summary['total_records']:,}",
            f"- **Valid records**: {validation_summary['valid_records']:,}",
            f"- **Invalid records**: {validation_summary['invalid_records']}",
            f"- **Duplicate eventIDs**: {validation_summary['duplicate_event_id_count']}",
            f"- **Raw records with label leakage**: {validation_summary['label_leak_records']}",
            f"- **Overall validation status**: **{'PASSED' if validation_summary['all_checks_passed'] else 'FAILED'}**",
            "",
            "## 5. Identities Summary",
            "",
            "| Normalized Identity | Type | Total Events | Malicious Events |",
            "|---|---|---:|---:|",
        ]
    )

    id_stats = (
        full_df.groupby(["normalized_identity", "identity_type"])
        .agg(total=("eventID", "count"), mal=("is_malicious", "sum"))
        .reset_index()
        .sort_values("total", ascending=False)
    )
    for _, row in id_stats.iterrows():
        lines.append(
            f"| `{row['normalized_identity']}` | {row['identity_type']} | {int(row['total']):,} | {int(row['mal']):,} |"
        )

    lines.extend(
        [
            "",
            "## 6. Known Limitations",
            "",
            "- **Synthetic data cannot prove real-world cloud detection performance.** All logs in this dataset are generated locally using scripted behavioral profiles and documentation IP ranges (RFC 5737).",
            "- Real production AWS accounts contain thousands of services, cross-account role chains, federated SSO sessions, and noisier operational patterns that are only approximated here.",
            "- The three suspicious scenarios represent common IAM attack patterns (privilege escalation, compromised credentials, persistence/defense evasion) but do not cover every real-world cloud attack vector.",
            "- Model evaluation scores on this synthetic dataset serve to compare detection methodologies fairly in an academic setting, not to certify production readiness.",
            "",
        ]
    )

    report_path.write_text("\n".join(lines), encoding="utf-8")


def prepare_datasets(
    logs_path: Path = DATA_DIR / "cloudtrail_logs.json",
    labels_path: Path = DATA_DIR / "labels.csv",
) -> dict[str, Any]:
    """Run full preparation pipeline: parse, normalize, merge labels, split, save, report."""
    validation_summary = validate_dataset(logs_path=logs_path, labels_path=labels_path)
    if not validation_summary["all_checks_passed"]:
        raise RuntimeError(f"Dataset validation failed: {validation_summary}")

    with logs_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)

    events_df = records_to_dataframe(payload["Records"])
    labels_df = pd.read_csv(labels_path, keep_default_na=False)

    merged_df = events_df.merge(labels_df, on="eventID", how="inner", validate="one_to_one")
    if len(merged_df) != len(events_df):
        raise ValueError("Mismatch between CloudTrail events and labels.csv during merge.")

    train_df, val_df, test_df = split_dataset_chronologically(merged_df)

    # Drop temporary datetime object column before writing CSVs
    export_cols = [c for c in merged_df.columns if c != "eventTime_dt"]
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    train_df[export_cols].to_csv(DATA_DIR / "train.csv", index=False)
    val_df[export_cols].to_csv(DATA_DIR / "validation.csv", index=False)
    test_df[export_cols].to_csv(DATA_DIR / "test.csv", index=False)

    write_dataset_report(merged_df, train_df, val_df, test_df, validation_summary)

    return {
        "total_events": len(merged_df),
        "train_events": len(train_df),
        "validation_events": len(val_df),
        "test_events": len(test_df),
        "identities": int(merged_df["normalized_identity"].nunique()),
    }


def main() -> None:
    summary = prepare_datasets()
    print("CloudTrail Sentinel - Dataset Preparation Complete")
    print(f"  Total events     : {summary['total_events']}")
    print(f"  Train (days 1-8) : {summary['train_events']}")
    print(f"  Val (days 9-11)  : {summary['validation_events']}")
    print(f"  Test (days 12-14): {summary['test_events']}")
    print(f"  Identities       : {summary['identities']}")
    print("  Report written   : reports/dataset_report.md")


if __name__ == "__main__":
    main()
