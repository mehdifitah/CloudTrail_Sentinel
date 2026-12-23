"""Heuristic rule-based anomaly detector and behavioral signal explainer.

Implements transparent weighted security rules for 15-minute identity activity
windows, computes a 0-100 risk score, assigns Low/Medium/High severity, and
produces human-readable explanations. Also provides a shared signal description
helper used by ML models so explanations remain factual and interpretable.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score


DEFAULT_RULE_THRESHOLD = 40.0


def score_to_severity(risk_score: float) -> str:
    """Map a 0-100 risk score to Low, Medium, or High severity."""
    if risk_score >= 65.0:
        return "High"
    if risk_score >= 35.0:
        return "Medium"
    return "Low"


def evaluate_window_rules(row: dict[str, Any] | pd.Series) -> dict[str, Any]:
    """Evaluate all heuristic rules on a single feature window.

    Notice that routine legitimate actions (e.g., a single scoped IAM change by an
    admin, self access-key rotation, or a normal-hours login from a new travel IP)
    accumulate low scores and are NOT automatically flagged as malicious.
    """
    triggered_rules: list[str] = []
    explanations: list[str] = []
    score = 0.0

    # 1. CloudTrail monitoring / logging tampering (strong indicator of defense evasion)
    if int(row["monitoring_evasion_ops"]) >= 1:
        score += 45.0
        triggered_rules.append("cloudtrail_monitoring_tampering")
        explanations.append(
            f"Detected {int(row['monitoring_evasion_ops'])} CloudTrail logging/configuration modification(s)."
        )

    # 2. Administrator-level IAM policy modification
    if int(row["admin_policy_ops"]) >= 1:
        score += 35.0
        triggered_rules.append("admin_privilege_grant")
        explanations.append(
            f"Detected {int(row['admin_policy_ops'])} administrator-level IAM policy change(s)."
        )

    # 3. Multiple or baseline-unusual IAM privilege modifications
    priv_ops = int(row["privilege_escalation_ops"])
    unusual_ops = int(row["unusual_api_ops"])
    if priv_ops >= 2 or (priv_ops >= 1 and unusual_ops >= 1):
        score += 28.0
        triggered_rules.append("unexpected_privilege_modification")
        explanations.append(
            f"Performed {priv_ops} IAM privilege/role modification(s) with {unusual_ops} unusual API call(s)."
        )

    # 4. Excessive access failures (brute-force / permission probing)
    failures = int(row["access_failures"])
    failure_ratio = float(row["access_failure_ratio"])
    if failures >= 3 and failure_ratio >= 0.25:
        score += 28.0
        triggered_rules.append("excessive_access_failures")
        explanations.append(
            f"Recorded {failures} failed requests ({failure_ratio * 100:.0f}% failure rate)."
        )

    # 5. Unfamiliar IP address
    if int(row["has_unfamiliar_ip"]) == 1:
        score += 15.0
        triggered_rules.append("unfamiliar_ip_address")
        explanations.append("Activity originated from an IP address outside this identity's training baseline.")

    # 6. Unfamiliar AWS region
    if int(row["has_unfamiliar_region"]) == 1:
        score += 18.0
        triggered_rules.append("unfamiliar_aws_region")
        explanations.append("API calls were made in an AWS region not normally used by this identity.")

    # 7. Unusual connection time (outside normal working hours)
    if int(row["off_hours_events"]) >= 2:
        score += 15.0
        triggered_rules.append("unusual_connection_time")
        explanations.append(
            f"{int(row['off_hours_events'])} event(s) occurred outside the identity's normal working hours."
        )

    # 8. Unexpected API operations
    if unusual_ops >= 2:
        score += 16.0
        triggered_rules.append("unusual_api_activity")
        explanations.append(
            f"Executed {unusual_ops} API operation(s) never seen in this identity's normal baseline."
        )

    # 9. Unfamiliar user-agent / client tool
    if int(row["unfamiliar_user_agent_events"]) >= 2:
        score += 12.0
        triggered_rules.append("unfamiliar_user_agent")
        explanations.append(
            f"{int(row['unfamiliar_user_agent_events'])} event(s) used an unfamiliar client/user-agent."
        )

    # 10. Suspicious account or credential creation combined with risky context
    acct_ops = int(row["account_credential_ops"])
    cross_user = int(row["cross_user_cred_ops"])
    risky_context = (
        int(row["has_unfamiliar_ip"]) == 1
        or int(row["off_hours_events"]) >= 1
        or int(row["admin_policy_ops"]) >= 1
        or int(row["monitoring_evasion_ops"]) >= 1
    )
    if (acct_ops >= 2 or cross_user >= 2) and risky_context:
        score += 20.0
        triggered_rules.append("suspicious_account_or_key_change")
        explanations.append(
            f"Account/access-key creation ({acct_ops} ops, {cross_user} cross-user) combined with anomalous context."
        )

    # 11. Abnormal burst of API events
    if float(row["event_volume_zscore"]) >= 3.5 and int(row["total_events"]) >= 10:
        score += 12.0
        triggered_rules.append("abnormal_event_frequency")
        explanations.append(
            f"Abnormal activity volume ({int(row['total_events'])} events, z-score {float(row['event_volume_zscore']):.1f})."
        )

    bounded_score = round(min(100.0, score), 2)
    return {
        "risk_score": bounded_score,
        "risk_level": score_to_severity(bounded_score),
        "triggered_rules": triggered_rules,
        "explanations": explanations,
    }


def score_windows_heuristic(
    windows_df: pd.DataFrame,
    threshold: float = DEFAULT_RULE_THRESHOLD,
) -> pd.DataFrame:
    """Run heuristic rules across all windows and return predictions, scores, and evidence."""
    records: list[dict[str, Any]] = []
    for _, row in windows_df.iterrows():
        res = evaluate_window_rules(row)
        is_anomaly = int(res["risk_score"] >= threshold)
        records.append(
            {
                "risk_score": res["risk_score"],
                "prediction": is_anomaly,
                "risk_level": res["risk_level"],
                "triggered_rules": res["triggered_rules"],
                "explanation": " ".join(res["explanations"]) if res["explanations"] else "Normal baseline activity.",
            }
        )
    return pd.DataFrame(records, index=windows_df.index)


def select_rule_threshold(val_scores: np.ndarray, val_labels: np.ndarray) -> float:
    """Select the heuristic decision threshold using VALIDATION data only.

    Searches candidate thresholds in [20, 75] and selects the threshold maximizing
    F1-score on validation windows, breaking ties in favor of a higher threshold
    (fewer false positives).
    """
    best_threshold = DEFAULT_RULE_THRESHOLD
    best_f1 = -1.0

    for candidate in np.arange(20.0, 76.0, 2.5):
        preds = (val_scores >= candidate).astype(int)
        score = float(f1_score(val_labels, preds, zero_division=0))
        if score > best_f1 + 1e-9 or (abs(score - best_f1) <= 1e-9 and candidate > best_threshold):
            best_f1 = score
            best_threshold = float(candidate)

    return round(best_threshold, 2)


def describe_observed_signals(row: dict[str, Any] | pd.Series) -> tuple[list[str], str]:
    """Summarize observable behavioral signals for any window (used for ML alerts).

    Instead of falsely claiming to know the exact internal reasoning of a tree or
    isolation path, this reports the concrete CloudTrail behavioral deviations
    observed in the flagged window.
    """
    signals: list[str] = []
    details: list[str] = []

    if int(row["monitoring_evasion_ops"]) >= 1:
        signals.append("monitoring_configuration_change")
        details.append(f"{int(row['monitoring_evasion_ops'])} CloudTrail monitoring change(s)")
    if int(row["admin_policy_ops"]) >= 1:
        signals.append("admin_policy_modification")
        details.append(f"{int(row['admin_policy_ops'])} admin-level IAM policy change(s)")
    if int(row["privilege_escalation_ops"]) >= 1:
        signals.append("iam_privilege_modification")
        details.append(f"{int(row['privilege_escalation_ops'])} IAM privilege/role change(s)")
    if int(row["account_credential_ops"]) >= 1:
        signals.append("account_or_key_creation")
        details.append(f"{int(row['account_credential_ops'])} account/access-key creation op(s)")
    if int(row["access_failures"]) >= 2:
        signals.append("elevated_access_failures")
        details.append(
            f"{int(row['access_failures'])} failed request(s) ({float(row['access_failure_ratio']) * 100:.0f}%)"
        )
    if int(row["has_unfamiliar_ip"]) == 1:
        signals.append("unfamiliar_ip")
        details.append("unfamiliar source IP")
    if int(row["has_unfamiliar_region"]) == 1:
        signals.append("unfamiliar_region")
        details.append("unfamiliar AWS region")
    if int(row["off_hours_events"]) >= 1:
        signals.append("off_hours_activity")
        details.append(f"{int(row['off_hours_events'])} off-hours event(s)")
    if int(row["unusual_api_ops"]) >= 1:
        signals.append("unusual_api_calls")
        details.append(f"{int(row['unusual_api_ops'])} baseline-unusual API call(s)")
    if int(row["unfamiliar_user_agent_events"]) >= 1:
        signals.append("unfamiliar_user_agent")
        details.append("unfamiliar user-agent")
    if float(row["event_volume_zscore"]) >= 2.5:
        signals.append("high_event_volume")
        details.append(f"elevated volume ({int(row['total_events'])} events)")
    if int(row["is_unseen_identity"]) == 1:
        signals.append("unseen_identity")
        details.append("identity not seen in training baseline")

    if details:
        explanation = "Observed behavioral signals in this window: " + "; ".join(details) + "."
    else:
        explanation = "Window deviated slightly from baseline statistics without strong individual rule flags."

    return signals, explanation
