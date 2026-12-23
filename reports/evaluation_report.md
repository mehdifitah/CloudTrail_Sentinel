# CloudTrail Sentinel — Model Evaluation Report

## 1. Evaluation Methodology

- **Test set**: Chronological hold-out split covering **Days 12-14** (`data/test.csv`), completely untouched during baseline fitting, model training, and threshold selection.
- **Evaluated test windows**: 985 total (970 benign, 15 malicious) across 10 identities and 9 independent suspicious incidents.
- **Decision thresholds**: Selected strictly on the chronological validation split (Days 9-11).
- **Scenario Recall**: Proportion of independent test scenario instances detected in at least one window during their malicious activity period.
- **Detection Delay (Time-to-Detect)**: Elapsed time from the first malicious event of an incident to the **end of the first alerted 15-minute window**. Missed incidents are reported separately and never assigned a zero delay.

## 2. Model Comparison Summary (Test Split)

| Model | Threshold | Accuracy | Precision | Recall | F1-Score | False Positive Rate | Incidents Detected | Mean Delay (min) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Heuristic Rules | 45.0 | 0.9980 | 0.8824 | 1.0000 | 0.9375 | 0.0021 | 9/9 | 8.54 |
| Isolation Forest | 71.0 | 0.9970 | 1.0000 | 0.8000 | 0.8889 | 0.0000 | 9/9 | 13.54 |
| Random Forest | 56.0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 9/9 | 8.54 |

## 3. Scenario Recall Comparison

| Scenario | Heuristic Rules | Isolation Forest | Random Forest |
|---|---:|---:|---:|
| `compromised_credentials` | 3/3 (100.0%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `persistence_defense_evasion` | 3/3 (100.0%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `privilege_escalation` | 3/3 (100.0%) | 3/3 (100.0%) | 3/3 (100.0%) |

## 4. Confusion Matrices (Window-Level)

### Heuristic Rules

| Actual \ Predicted | Benign (0) | Malicious (1) |
|---|---:|---:|
| **Benign (0)** | 968 (TN) | 2 (FP) |
| **Malicious (1)** | 0 (FN) | 15 (TP) |

### Isolation Forest

| Actual \ Predicted | Benign (0) | Malicious (1) |
|---|---:|---:|
| **Benign (0)** | 970 (TN) | 0 (FP) |
| **Malicious (1)** | 3 (FN) | 12 (TP) |

### Random Forest

| Actual \ Predicted | Benign (0) | Malicious (1) |
|---|---:|---:|
| **Benign (0)** | 970 (TN) | 0 (FP) |
| **Malicious (1)** | 0 (FN) | 15 (TP) |

## 5. False Positive Rate per Identity (Benign Test Windows)

| Identity | Benign Windows | Heuristic FPR | Isolation Forest FPR | Random Forest FPR |
|---|---:|---:|---:|---:|
| `alice.admin` | 106 | 0.0189 | 0.0000 | 0.0000 |
| `audit-readonly-role` | 119 | 0.0000 | 0.0000 | 0.0000 |
| `backup-service-role` | 64 | 0.0000 | 0.0000 | 0.0000 |
| `bob.admin` | 105 | 0.0000 | 0.0000 | 0.0000 |
| `charlie.dev` | 103 | 0.0000 | 0.0000 | 0.0000 |
| `ci-deploy-role` | 150 | 0.0000 | 0.0000 | 0.0000 |
| `diana.dev` | 102 | 0.0000 | 0.0000 | 0.0000 |
| `evan.dev` | 106 | 0.0000 | 0.0000 | 0.0000 |
| `fatima.dev` | 113 | 0.0000 | 0.0000 | 0.0000 |
| `root` | 2 | 0.0000 | 0.0000 | 0.0000 |

## 6. Detection Delay & Missed Incidents

### Heuristic Rules
- **Detected incidents**: 9 / 9
- **Missed incidents**: 0 (none)
- **Detection delay (detected incidents only)**: mean = 8.54 min, median = 8.87 min, range = [1.80, 14.00] min

### Isolation Forest
- **Detected incidents**: 9 / 9
- **Missed incidents**: 0 (none)
- **Detection delay (detected incidents only)**: mean = 13.54 min, median = 12.80 min, range = [6.83, 20.88] min

### Random Forest
- **Detected incidents**: 9 / 9
- **Missed incidents**: 0 (none)
- **Detection delay (detected incidents only)**: mean = 8.54 min, median = 8.87 min, range = [1.80, 14.00] min

## 7. Model Strengths and Weaknesses

- **Heuristic Rules**: Fully transparent, easy for security analysts to audit and tune, requires no labeled training data. However, static rule weights can struggle when attackers mimic normal timing/IP patterns or when novel attack patterns do not match predefined rules.
- **Isolation Forest**: Unsupervised anomaly detector trained strictly on benign windows—capable of flagging previously unseen attack patterns without malicious labels. Its tradeoff is higher sensitivity to rare but legitimate administrative bursts or travel connections.
- **Random Forest**: Supervised ensemble classifier that learns non-linear feature interactions from labeled examples, typically achieving strong precision/recall balance on known threat patterns. Its key limitation is dependence on labeled training data and potential blind spots for completely novel attack types.

## 8. Dataset & Evaluation Limitations

- **Synthetic data cannot establish generalization to real AWS environments.** All logs were generated locally using scripted distributions and RFC 5737 documentation IP addresses.
- The test split contains 3 days of activity and 9 independent malicious incidents (3 per scenario); small incident counts mean single missed or delayed incidents noticeably shift percentage metrics.
- Fixed 15-minute tumbling windows introduce up to 15 minutes of structural detection latency because alerts are emitted at window completion.
