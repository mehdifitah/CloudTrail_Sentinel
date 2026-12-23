# CloudTrail Sentinel — AI-Powered AWS IAM Anomaly Detection

**Project 13 — EMSI Artificial Intelligence for Cybersecurity (5th Year Engineering)**  
**Team:** Fitah Mehdi & Gammal Oussama  
**Repository:** https://github.com/mehdifitah/CloudTrail_Sentinel

CloudTrail Sentinel is a local, reproducible cybersecurity application that analyzes synthetic AWS CloudTrail logs to detect suspicious IAM activities. It compares three detection approaches side-by-side:

1. **Heuristic Rules** (weighted, explainable security rules — baseline)
2. **Isolation Forest** (unsupervised anomaly detection trained on benign behavior only)
3. **Random Forest** (supervised classification trained on labeled activity windows)

Everything runs locally with synthetic laboratory data and RFC 5737 documentation IP ranges — no AWS account, AWS SDK, paid APIs, real credentials, or real attacks are required.

---

## Architecture

```text
Synthetic CloudTrail JSON ({"Records": [...]})
        │
        ▼
[1. Pydantic Schema Validation]   src/schema.py, src/validate_data.py
        │
        ▼
[2. Parsing & Identity Normalization]   src/prepare_data.py
   - Groups assumed-role sessions under the same role
   - Chronological anti-leakage splits (Train J1–8 / Val J9–11 / Test J12–14)
        │
        ▼
[3. Behavioral Feature Engineering]   src/features.py
   - Baselines fitted strictly on benign training data (Days 1–8)
   - 19 explainable behavioral features per (identity, 15-min window)
        │
        ▼
[4. Detection Methods]   src/rules.py, src/train_models.py, src/detector.py
   - Heuristic Rules | Isolation Forest | Random Forest
   - Thresholds tuned strictly on Validation split (Days 9–11)
   - Evaluated on untouched Test split (Days 12–14)
        │
        ├──▶ [FastAPI Backend]     api/main.py      (/health, /models, /metrics, /analyze, /audit-logs, /docs)
        │                          └─ Audit Trail   logs/audit_log.jsonl (traced decisions)
        └──▶ [Streamlit Dashboard] dashboard/app.py (5 interactive SOC pages + Plotly charts)
```

---

## Repository Structure

```text
cloudtrail-sentinel/
├── .streamlit/
│   └── config.toml                        # Dark navy cybersecurity Streamlit theme
├── data/
│   ├── cloudtrail_logs.json               # 8,061 raw synthetic CloudTrail events (no labels)
│   ├── labels.csv                         # Separate ground-truth labels
│   ├── train.csv                          # Chronological training split (Days 1–8)
│   ├── validation.csv                     # Chronological validation split (Days 9–11)
│   ├── test.csv                           # Chronological hold-out test split (Days 12–14)
│   └── samples/                           # Independent demo files (unseen in training/tuning)
│       ├── normal_activity.json
│       ├── privilege_escalation_demo.json
│       ├── suspicious_activity.json
│       └── mixed_activity.json
├── src/
│   ├── __init__.py
│   ├── schema.py                          # Pydantic CloudTrail models & payload validator
│   ├── generate_data.py                   # Reproducible synthetic log & demo sample generator
│   ├── validate_data.py                   # Dataset & label integrity validation CLI
│   ├── prepare_data.py                    # Normalization, chronological splitting & dataset report
│   ├── features.py                        # Behavioral baselines & 15-min window feature extraction
│   ├── rules.py                           # Weighted heuristic rules & observed signal explainer
│   ├── train_models.py                    # Model training, validation threshold tuning & joblib export
│   ├── evaluate.py                        # Untouched test-set comparison & report generation
│   └── detector.py                        # Shared detection engine for FastAPI & Streamlit
├── models/                                # Saved joblib artifacts (baselines, models, thresholds)
├── api/
│   ├── __init__.py
│   └── main.py                            # FastAPI application + JSONL audit trail
├── dashboard/
│   └── app.py                             # 5-page dark-theme Streamlit + Plotly dashboard
├── logs/
│   └── .gitkeep                           # Runtime audit trail written to logs/audit_log.jsonl
├── reports/
│   ├── dataset_report.md                  # Generated dataset statistics & validation summary
│   ├── evaluation_report.md               # Generated model comparison & error/delay analysis
│   └── metrics.json                       # Machine-readable test-set metrics served by /metrics
├── rapport/
│   ├── rapport_cloudtrail_sentinel.tex    # Final EMSI LaTeX report (8–12 pages + annexes)
│   ├── CloudTrail_Sentinel_Presentation.pptx # 17-slide EMSI defense presentation
│   ├── figures/                           # High-resolution charts & workflow diagrams
│   └── screenshots/                       # Live application demonstration screenshots
├── tests/
│   ├── test_data.py                       # Schema, uniqueness, labeling, splits, reproducibility
│   ├── test_detection.py                  # Features, anti-leakage, model loading & inference output
│   └── test_api.py                        # FastAPI endpoints, audit trail & invalid file handling
├── run_pipeline.py                        # Convenience script to run the entire offline pipeline
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Data Source, License & Schema Description

### Source & License / Conditions of Use
- **Schema Reference:** Official AWS CloudTrail Record Contents documentation — https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
- **IP Address Ranges:** RFC 5737 reserved documentation IPv4 blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **License & Usage Conditions:** All datasets in `data/` are **100% synthetic laboratory data** generated locally by `src/generate_data.py` (fixed seed `42` for the main dataset, seed `2026` for `data/samples/`). They contain **zero real AWS credentials, zero PII, and zero third-party targets**, and are released for academic and educational reuse under the MIT License.

### Dataset Schemas (Columns, Formats & Labels)

#### 1. Raw CloudTrail Logs (`data/cloudtrail_logs.json` & `data/samples/*.json`)
JSON container `{"Records": [ ... ]}` where each record follows the official AWS CloudTrail schema (validated via Pydantic v2, no label fields ever embedded):

| Field | Type | Description |
|---|---|---|
| `eventVersion` | `str` | CloudTrail record version (`"1.08"`) |
| `eventID` | `str` (UUIDv4) | Unique event identifier |
| `eventTime` | `str` (ISO-8601 UTC) | Event timestamp (`YYYY-MM-DDTHH:MM:SSZ`) |
| `eventSource` | `str` | AWS service domain (e.g. `iam.amazonaws.com`, `sts.amazonaws.com`, `cloudtrail.amazonaws.com`) |
| `eventName` | `str` | AWS API action (e.g. `ListUsers`, `AttachUserPolicy`, `StopLogging`) |
| `userIdentity` | `object` | Caller identity (`type`, `principalId`, `arn`, `accountId`, `userName`, optional `sessionContext`) |
| `sourceIPAddress` | `str` | RFC 5737 documentation IPv4 address |
| `userAgent` | `str` | Client tool / SDK / Console browser string |
| `awsRegion` | `str` | AWS region code (e.g. `eu-west-1`, `us-east-1`) |
| `requestParameters` | `object \| null` | API request parameters (e.g. `userName`, `policyArn`, `name`) |
| `responseElements` | `object \| null` | API response payload |
| `errorCode` | `str \| null` | Error code if denied/failed (e.g. `AccessDenied`, `Failed authentication`) |
| `readOnly` | `bool` | `true` for read/describe/list operations, `false` for write/auth operations |

#### 2. Separate Ground-Truth Labels (`data/labels.csv`)

| Column | Type | Description |
|---|---|---|
| `eventID` | `str` | Foreign key matching `cloudtrail_logs.json` (strict 1-to-1 alignment) |
| `is_malicious` | `int` (`0` or `1`) | `0` = benign event, `1` = suspicious scenario event |
| `scenario_id` | `str` | Empty for normal events; one of `privilege_escalation`, `compromised_credentials`, `persistence_defense_evasion` |
| `instance_id` | `str` | Unique incident ID (e.g. `privilege_escalation_01`) ensuring incident isolation across splits |

#### 3. Prepared Chronological Splits (`data/train.csv`, `data/validation.csv`, `data/test.csv`)
Parsed flat event tables with normalized `normalized_identity`, 15-minute UTC window boundaries (`window_start`, `window_end`), `hour_of_day`, `day_of_week`, `day_index`, plus the label columns (kept strictly out of `FEATURE_COLUMNS`):
- **Train (`train.csv`):** Days 1–8 (`4,682` events, `2,248` windows, `15` incidents) — baseline fitting & model training.
- **Validation (`validation.csv`):** Days 9–11 (`1,215` events, `620` windows, `9` incidents) — threshold selection only.
- **Test (`test.csv`):** Days 12–14 (`2,164` events, `985` windows, `9` incidents) — untouched hold-out evaluation.

---

## Installation

Python 3.11 or newer is recommended.

### Windows (PowerShell)

```powershell
git clone https://github.com/mehdifitah/CloudTrail_Sentinel.git
cd CloudTrail_Sentinel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Linux / macOS

```bash
git clone https://github.com/mehdifitah/CloudTrail_Sentinel.git
cd CloudTrail_Sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Running the Offline Pipeline & Tests

Run all five stages individually:

```bash
python -m src.generate_data
python -m src.validate_data
python -m src.prepare_data
python -m src.train_models
python -m src.evaluate
```

Or run everything in one command:

```bash
python run_pipeline.py
```

Run the automated test suite (`18` tests covering schema, anti-leakage, models, API, and audit trail):

```bash
python -m pytest -v
```

---

## Starting the Application

### Terminal 1 — FastAPI Backend

```bash
python -m uvicorn api.main:app --port 8000
```

- Health check: `http://127.0.0.1:8000/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`
- Traced audit log endpoint: `http://127.0.0.1:8000/audit-logs` (persisted to `logs/audit_log.jsonl`)

*(If port `8000` is occupied on your machine, start on `--port 8001` and update the Backend URL in the Streamlit sidebar.)*

### Terminal 2 — Streamlit Dashboard

```bash
python -m streamlit run dashboard/app.py
```

Open `http://localhost:8501`.

---

## API Usage Examples

```bash
# Check API readiness
curl http://127.0.0.1:8000/health

# List available detection methods and tuned thresholds
curl http://127.0.0.1:8000/models

# Retrieve saved test-set evaluation metrics
curl http://127.0.0.1:8000/metrics

# Analyze a CloudTrail JSON file (unseen demo sample)
curl -X POST http://127.0.0.1:8000/analyze \
  -F "file=@data/samples/privilege_escalation_demo.json" \
  -F "method=random_forest"

# View traced analysis decisions (audit log)
curl http://127.0.0.1:8000/audit-logs?limit=20
```

---

## Evaluation Summary (Untouched Test Split — Days 12–14)

| Model | Threshold | Accuracy | Precision | Recall | F1-Score | FPR | Incidents Detected | Mean Delay (min) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Heuristic Rules** | 45.0 | 0.9980 | 0.8824 | 1.0000 | 0.9375 | 0.0021 | 9 / 9 | 8.54 |
| **Isolation Forest** | 71.0 | 0.9970 | 1.0000 | 0.8000 | 0.8889 | 0.0000 | 9 / 9 | 13.54 |
| **Random Forest** | 56.0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 9 / 9 | 8.54 |

---

## 7-Minute Defense Demonstration Script

1. Open `http://127.0.0.1:8000/docs` briefly to show the FastAPI endpoints (`/health`, `/models`, `/metrics`, `/analyze`, `/audit-logs`).
2. On Streamlit **Analyze Logs**, analyze **`normal_activity.json`** with **Random Forest** → confirm 0 false alerts despite authorized admin activity and key rotation.
3. Switch to **`privilege_escalation_demo.json`** (or **`mixed_activity.json`**) → run analysis and compare alerts across **Heuristic Rules**, **Isolation Forest**, and **Random Forest**.
4. Open **Overview** (KPIs, activity timeline, risk score distribution with threshold) and **Security Alerts** (select an alert → inspect observed behavioral explanation, API event timeline, raw CloudTrail JSON, CSV export).
5. Open the **Audit Trail** expander on **Analyze Logs** (or `GET /audit-logs`) to show every analysis decision traced with UTC timestamps.
6. Finish on **Model Comparison** to discuss the untouched test-split benchmark and synthetic dataset limitations.

---

## Known Limitations

- **Synthetic data cannot establish generalization to real AWS environments.** Real cloud accounts exhibit broader service diversity, federated SSO chains, and operational noise not captured by local simulations.
- Fixed 15-minute tumbling windows introduce up to 15 minutes of structural detection latency before emitting an alert.
- Machine learning explanations describe concrete observed behavioral deviations in the flagged window rather than claiming exact internal tree-path attribution.
