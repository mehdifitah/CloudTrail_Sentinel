"""Identity-based 15-minute window feature engineering for CloudTrail Sentinel.

This module computes behavioral baselines strictly from benign training data
and extracts 19 explainable features per `(normalized_identity, window_start)`.
The exact same feature extraction logic is used during offline training,
evaluation, and live API/dashboard inference.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

# Exact ordered list of numerical features passed to ML models.
# Never includes labels, scenario IDs, instance IDs, or event IDs.
FEATURE_COLUMNS: list[str] = [
    "total_events",
    "unique_operations",
    "access_failures",
    "access_failure_ratio",
    "iam_write_ops",
    "privilege_escalation_ops",
    "admin_policy_ops",
    "monitoring_evasion_ops",
    "account_credential_ops",
    "cross_user_cred_ops",
    "unique_ips",
    "unique_regions",
    "has_unfamiliar_ip",
    "has_unfamiliar_region",
    "off_hours_events",
    "unusual_api_ops",
    "unfamiliar_user_agent_events",
    "event_volume_zscore",
    "is_unseen_identity",
]

IAM_WRITE_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreatePolicyVersion",
    "UpdateAssumeRolePolicy",
    "PassRole",
    "CreateUser",
    "CreateLoginProfile",
    "AddUserToGroup",
    "CreateAccessKey",
    "UpdateAccessKey",
    "DeleteAccessKey",
}

PRIVILEGE_ESCALATION_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreatePolicyVersion",
    "UpdateAssumeRolePolicy",
    "PassRole",
}

MONITORING_EVASION_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
}

ACCOUNT_CREDENTIAL_EVENTS = {
    "CreateUser",
    "CreateLoginProfile",
    "CreateAccessKey",
    "AddUserToGroup",
}

CROSS_USER_SENSITIVE_EVENTS = {
    "CreateAccessKey",
    "AttachUserPolicy",
    "PutUserPolicy",
    "CreateLoginProfile",
}


def fit_behavioral_baseline(train_events_df: pd.DataFrame) -> dict[str, Any]:
    """Learn normal identity baselines using BENIGN training events only.

    For each identity seen in benign training data, records:
      - typical IP addresses (filtered to recurring IPs so rare one-off travel IPs
        do not pollute the corporate baseline)
      - typical AWS regions
      - typical user agents
      - typical API operation names
      - typical active hours of the day
      - mean and standard deviation of events per active 15-minute window

    Also computes a global fallback baseline so unseen identities during live
    inference are handled cleanly without crashing.
    """
    if "is_malicious" in train_events_df.columns:
        benign_df = train_events_df[train_events_df["is_malicious"] == 0].copy()
    else:
        benign_df = train_events_df.copy()

    if benign_df.empty:
        raise ValueError("Cannot fit behavioral baseline: no benign training events available.")

    per_identity: dict[str, dict[str, Any]] = {}

    for identity, group in benign_df.groupby("normalized_identity"):
        n_events = len(group)

        # Recurring IPs: at least 5 events or >= 5% of that identity's benign events
        ip_counts = group["sourceIPAddress"].value_counts()
        min_ip_count = 1 if n_events < 15 else max(5, int(n_events * 0.04))
        known_ips = sorted(ip_counts[ip_counts >= min_ip_count].index.tolist())
        if not known_ips:
            known_ips = sorted(ip_counts.index.tolist())

        # Known regions: at least 2% share (or any seen for low-volume identities like root)
        reg_counts = group["awsRegion"].value_counts()
        min_reg_count = 1 if n_events < 15 else max(2, int(n_events * 0.02))
        known_regions = sorted(reg_counts[reg_counts >= min_reg_count].index.tolist())
        if not known_regions:
            known_regions = sorted(reg_counts.index.tolist())

        # Known user agents
        ua_counts = group["userAgent"].value_counts()
        min_ua_count = 1 if n_events < 15 else 2
        known_uas = sorted(ua_counts[ua_counts >= min_ua_count].index.tolist())
        if not known_uas:
            known_uas = sorted(ua_counts.index.tolist())

        # Known API operations
        known_events = sorted(group["eventName"].dropna().astype(str).unique().tolist())

        # Typical hours of day
        if n_events < 15:
            # Very low-volume accounts (e.g. root): standard daytime window
            typical_hours = list(range(8, 19))
        else:
            hour_counts = group["hour_of_day"].value_counts()
            min_hour_count = max(2, int(n_events * 0.015))
            typical_hours = sorted(hour_counts[hour_counts >= min_hour_count].index.astype(int).tolist())
            if not typical_hours:
                typical_hours = list(range(8, 19))

        # Per-window event count statistics
        win_counts = group.groupby("window_start")["eventID"].count()
        win_mean = float(win_counts.mean()) if len(win_counts) else 1.0
        win_std = float(win_counts.std(ddof=0)) if len(win_counts) > 1 else 1.0

        per_identity[str(identity)] = {
            "known_ips": known_ips,
            "known_regions": known_regions,
            "known_user_agents": known_uas,
            "known_events": known_events,
            "typical_hours": typical_hours,
            "window_event_mean": round(win_mean, 4),
            "window_event_std": round(max(win_std, 1.0), 4),
            "training_event_count": int(n_events),
        }

    # Global fallback for previously unseen identities
    global_win_counts = benign_df.groupby(["normalized_identity", "window_start"])["eventID"].count()
    global_baseline = {
        "known_ips": sorted(benign_df["sourceIPAddress"].value_counts().head(25).index.tolist()),
        "known_regions": sorted(benign_df["awsRegion"].value_counts().head(5).index.tolist()),
        "known_user_agents": sorted(benign_df["userAgent"].value_counts().head(10).index.tolist()),
        "known_events": sorted(benign_df["eventName"].dropna().astype(str).unique().tolist()),
        "typical_hours": list(range(8, 19)),
        "window_event_mean": round(float(global_win_counts.mean()), 4),
        "window_event_std": round(max(float(global_win_counts.std(ddof=0)), 1.0), 4),
    }

    return {
        "identities": per_identity,
        "global_fallback": global_baseline,
    }


def extract_window_features(
    events_df: pd.DataFrame,
    baseline: dict[str, Any],
    include_labels: bool = False,
) -> pd.DataFrame:
    """Aggregate event-level DataFrame into 15-minute identity behavioral windows.

    Parameters:
        events_df: Output of `records_to_dataframe` (or loaded train/val/test CSV).
        baseline: Baseline dictionary produced by `fit_behavioral_baseline`.
        include_labels: When True (offline training/evaluation), also attaches
            window-level `is_malicious`, `scenario_ids`, `instance_ids`, and
            `first_malicious_time` as metadata columns (never in FEATURE_COLUMNS).
    """
    if events_df.empty:
        return pd.DataFrame(
            columns=["normalized_identity", "window_start", "window_end", *FEATURE_COLUMNS]
        )

    df = events_df.copy()
    df["errorCode"] = df["errorCode"].fillna("").astype(str)
    df["target_user"] = df["target_user"].fillna("").astype(str) if "target_user" in df.columns else ""
    df["policy_is_admin"] = df["policy_is_admin"].fillna(0).astype(int) if "policy_is_admin" in df.columns else 0

    identity_profiles: dict[str, dict[str, Any]] = baseline["identities"]
    global_fallback: dict[str, Any] = baseline["global_fallback"]

    window_rows: list[dict[str, Any]] = []

    grouped = df.groupby(["normalized_identity", "window_start", "window_end"], sort=True)
    for (identity, window_start, window_end), grp in grouped:
        identity_str = str(identity)
        is_unseen = 0 if identity_str in identity_profiles else 1
        profile = identity_profiles.get(identity_str, global_fallback)

        known_ips = set(profile["known_ips"])
        known_regions = set(profile["known_regions"])
        known_uas = set(profile["known_user_agents"])
        known_events = set(profile["known_events"])
        typical_hours = set(profile["typical_hours"])

        total_events = int(len(grp))
        event_names = grp["eventName"].astype(str)
        unique_operations = int(event_names.nunique())

        access_failures = int((grp["errorCode"] != "").sum())
        access_failure_ratio = round(access_failures / total_events, 4) if total_events > 0 else 0.0

        iam_write_ops = int(event_names.isin(IAM_WRITE_EVENTS).sum())
        privilege_escalation_ops = int(event_names.isin(PRIVILEGE_ESCALATION_EVENTS).sum())
        admin_policy_ops = int((grp["policy_is_admin"] == 1).sum())
        monitoring_evasion_ops = int(event_names.isin(MONITORING_EVASION_EVENTS).sum())
        account_credential_ops = int(event_names.isin(ACCOUNT_CREDENTIAL_EVENTS).sum())

        cross_user_mask = (
            event_names.isin(CROSS_USER_SENSITIVE_EVENTS)
            & (grp["target_user"] != "")
            & (grp["target_user"] != identity_str)
        )
        cross_user_cred_ops = int(cross_user_mask.sum())

        unique_ips = int(grp["sourceIPAddress"].nunique())
        unique_regions = int(grp["awsRegion"].nunique())

        has_unfamiliar_ip = int((~grp["sourceIPAddress"].isin(known_ips)).any())
        has_unfamiliar_region = int((~grp["awsRegion"].isin(known_regions)).any())
        off_hours_events = int((~grp["hour_of_day"].isin(typical_hours)).sum())
        unusual_api_ops = int((~event_names.isin(known_events)).sum())
        unfamiliar_user_agent_events = int((~grp["userAgent"].isin(known_uas)).sum())

        mean_vol = float(profile.get("window_event_mean", 1.0))
        std_vol = max(float(profile.get("window_event_std", 1.0)), 1.0)
        zscore = float(np.clip((total_events - mean_vol) / std_vol, -2.0, 10.0))

        top_events = event_names.value_counts().head(5).to_dict()
        event_summary = ", ".join(f"{name} ({cnt})" for name, cnt in top_events.items())

        row: dict[str, Any] = {
            "normalized_identity": identity_str,
            "window_start": str(window_start),
            "window_end": str(window_end),
            "event_ids": grp["eventID"].astype(str).tolist(),
            "event_names_summary": event_summary,
            "source_ips": sorted(grp["sourceIPAddress"].astype(str).unique().tolist()),
            "regions": sorted(grp["awsRegion"].astype(str).unique().tolist()),
            # Numerical model features
            "total_events": total_events,
            "unique_operations": unique_operations,
            "access_failures": access_failures,
            "access_failure_ratio": access_failure_ratio,
            "iam_write_ops": iam_write_ops,
            "privilege_escalation_ops": privilege_escalation_ops,
            "admin_policy_ops": admin_policy_ops,
            "monitoring_evasion_ops": monitoring_evasion_ops,
            "account_credential_ops": account_credential_ops,
            "cross_user_cred_ops": cross_user_cred_ops,
            "unique_ips": unique_ips,
            "unique_regions": unique_regions,
            "has_unfamiliar_ip": has_unfamiliar_ip,
            "has_unfamiliar_region": has_unfamiliar_region,
            "off_hours_events": off_hours_events,
            "unusual_api_ops": unusual_api_ops,
            "unfamiliar_user_agent_events": unfamiliar_user_agent_events,
            "event_volume_zscore": round(zscore, 4),
            "is_unseen_identity": is_unseen,
        }

        if include_labels and "is_malicious" in grp.columns:
            mal_grp = grp[grp["is_malicious"] == 1]
            row["is_malicious"] = int(len(mal_grp) > 0)
            row["malicious_event_count"] = int(len(mal_grp))
            scenarios = sorted({s for s in mal_grp["scenario_id"].astype(str) if s})
            instances = sorted({i for i in mal_grp["instance_id"].astype(str) if i})
            row["scenario_ids"] = scenarios
            row["instance_ids"] = instances
            row["first_malicious_time"] = str(mal_grp["eventTime"].min()) if len(mal_grp) > 0 else ""

        window_rows.append(row)

    result_df = pd.DataFrame(window_rows)
    return result_df.sort_values(["window_start", "normalized_identity"]).reset_index(drop=True)
