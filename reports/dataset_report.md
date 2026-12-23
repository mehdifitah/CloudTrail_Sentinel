# CloudTrail Sentinel — Dataset Report

## 1. Overview

- **Total events**: 8,061
- **Normalized identities**: 10
- **Normal (benign) events**: 7,671 (95.16%)
- **Suspicious (malicious) events**: 390 (4.84%)
- **Time span**: 2026-01-01T00:00:49Z to 2026-01-14T23:38:45Z (14 days)
- **Aggregation granularity**: 15-minute UTC windows per normalized identity

## 2. Suspicious Scenarios Breakdown

| Scenario ID | Events | Independent Instances |
|---|---:|---:|
| `compromised_credentials` | 172 | 11 |
| `persistence_defense_evasion` | 98 | 11 |
| `privilege_escalation` | 120 | 11 |

## 3. Chronological Dataset Splits

| Split | Days | Total Events | Normal Events | Malicious Events | Scenario Instances | Scenarios Present |
|---|---|---:|---:|---:|---:|---:|
| Train | Days 1-8 | 4,682 | 4,505 | 177 | 15 | 3 |
| Validation | Days 9-11 | 1,215 | 1,113 | 102 | 9 | 3 |
| Test | Days 12-14 | 2,164 | 2,053 | 111 | 9 | 3 |

### Anti-Leakage Guarantees
- Splits are strictly chronological with zero overlapping `eventID`s.
- Every suspicious scenario instance belongs entirely to a single split.
- Raw CloudTrail JSON logs (`data/cloudtrail_logs.json`) contain **zero** label fields.
- Behavioral baselines and model preprocessing are fitted strictly on benign training data (`train.csv`).
- `is_malicious`, `scenario_id`, and `instance_id` are never used as model input features.

## 4. Schema Validation Results

- **Total records checked**: 8,061
- **Valid records**: 8,061
- **Invalid records**: 0
- **Duplicate eventIDs**: 0
- **Raw records with label leakage**: 0
- **Overall validation status**: **PASSED**

## 5. Identities Summary

| Normalized Identity | Type | Total Events | Malicious Events |
|---|---|---:|---:|
| `ci-deploy-role` | AssumedRole | 1,151 | 39 |
| `alice.admin` | IAMUser | 944 | 48 |
| `charlie.dev` | IAMUser | 913 | 86 |
| `diana.dev` | IAMUser | 912 | 68 |
| `evan.dev` | IAMUser | 894 | 49 |
| `bob.admin` | IAMUser | 879 | 51 |
| `audit-readonly-role` | AssumedRole | 856 | 0 |
| `fatima.dev` | IAMUser | 803 | 36 |
| `backup-service-role` | AssumedRole | 703 | 13 |
| `root` | Root | 6 | 0 |

## 6. Known Limitations

- **Synthetic data cannot prove real-world cloud detection performance.** All logs in this dataset are generated locally using scripted behavioral profiles and documentation IP ranges (RFC 5737).
- Real production AWS accounts contain thousands of services, cross-account role chains, federated SSO sessions, and noisier operational patterns that are only approximated here.
- The three suspicious scenarios represent common IAM attack patterns (privilege escalation, compromised credentials, persistence/defense evasion) but do not cover every real-world cloud attack vector.
- Model evaluation scores on this synthetic dataset serve to compare detection methodologies fairly in an academic setting, not to certify production readiness.
