# AI-Powered Cybersecurity Threat Detection System

**Developed by Mohammad Tashfeen**

A defensive, dataset-driven cybersecurity analytics application that combines a supervised network-intrusion classifier, unsupervised anomaly scoring, transparent triage rules, a validated prediction API, safe local threat simulations, persisted alerts, and an investigation dashboard.

> **Scope:** This is an offline benchmark and local-simulation project. A model-generated “suspicious” result is an investigation lead, not a confirmed incident. The application does not scan networks, send packets, block addresses, collect real passwords, or claim complete enterprise protection.

## Project overview

Traditional signatures and fixed rules can miss behaviour that was not previously described. This project demonstrates how a security team can use labelled network-flow features and an anomaly detector to prioritize records for review:

```text
NSL-KDD / compatible CSV / safe synthetic scenario
                    ↓
        validation → cleaning → feature pipeline
                    ↓
  Random Forest + Logistic Regression baseline + Isolation Forest
                    ↓
 prediction → category/risk triage → reason + action
                    ↓
      SQLite event log → alert queue → reports/dashboard
```

### Implemented capabilities

- NSL-KDD `KDDTrain+` and official `KDDTest+` loading and inspection.
- Data-quality handling for missing values, infinities, duplicate rows, types, labels and inconsistent test-set periods.
- A leak-resistant scikit-learn `ColumnTransformer`: median imputation + `StandardScaler` for 38 numeric fields, and imputation + `OneHotEncoder(handle_unknown="ignore")` for protocol, service and flag.
- Random Forest main classifier for Normal vs Suspicious traffic.
- Logistic Regression baseline.
- Random Forest attack-family classifier for Normal, DoS, Probe, R2L and U2R views.
- Isolation Forest trained on a sampled normal-only training set.
- Joblib model artifacts, metadata, feature definitions and JSON evaluation report.
- API validation for all 41 NSL-KDD feature fields with meaningful error responses.
- Transparent demo triage rules with Low/Medium/High/Critical labels. These are not objectively verified severity levels.
- SQLite persistence for users, events, alerts, simulations and upload validation records.
- Email/password local account flow and clearly labelled Guest access.
- Safe simulation scenarios: Normal baseline, synthetic high-frequency traffic, offline DoS-labelled records, synthetic suspicious logins, and anomaly review, with functional start/pause/resume/stop/reset controls for the local event feed.
- Alert statuses: New, Investigating, Resolved and Dismissed.
- CSV/JSON exports, visual evidence, PowerPoint presentation and automated screenshots.
- Responsive professional dashboard with exact credit: **Developed by Mohammad Tashfeen**.

### Supported threat categories

The primary dataset supports the following mapped families:

| Category | Meaning in this project | Evidence |
|---|---|---|
| Normal | Benchmark normal connection | NSL-KDD label |
| DoS | Denial-of-service-like benchmark record | NSL-KDD label mapping |
| Probe | Surveillance/scanning-like benchmark record | NSL-KDD label mapping |
| R2L | Remote-to-local attack family | NSL-KDD label mapping |
| U2R | User-to-root attack family | NSL-KDD label mapping |
| Brute-force-like login | Synthetic login rule demonstration only | `failed_login_count >= 4` or `login_frequency >= 12` |
| Anomaly | Isolation Forest review signal | Unsupervised score; not a confirmed attack |

Network-flow classification does **not** claim to detect malware files or phishing websites. Those would require a suitable file/URL dataset and a different detection pipeline.

## Technical approach comparison

| Option | Stack and dataset | Strength | Trade-off | Decision |
|---|---|---|---|---|
| A — beginner | Python, Pandas, scikit-learn, Random Forest, Streamlit, manageable NSL-KDD subset | Fastest to understand and run | Limited separation between API, persistence and investigation workflow | Useful learning baseline |
| B — selected | Python, Flask, Pandas/NumPy, scikit-learn, Random Forest, Logistic Regression, Isolation Forest, SQLite, server-rendered responsive frontend | Real model service, alerts, simulations, reports, low operational overhead, no GPU | Still an offline benchmark, not a production SIEM | **Selected** |
| C — advanced | Streaming bus, search platform, containers, real-time event processing and richer SIEM architecture | Closer to enterprise monitoring | Heavy installation and operational complexity, not justified for this hardware or dataset | Future direction |

Option B best balances portfolio value, reliability, reproducibility and beginner accessibility. Classical models run on CPU; no GPU is required.

## Dataset and attribution

Primary dataset: **NSL-KDD**, a refined intrusion-detection benchmark published by the Canadian Institute for Cybersecurity at the University of New Brunswick. The project uses the published `KDDTrain+.txt` and `KDDTest+.txt` splits. In this sandbox the files were fetched from the reproducible public mirror `https://github.com/defcom17/NSL_KDD`; the official source page is:

- https://www.unb.ca/cic/datasets/nsl.html
- Mirror used for the downloaded files: https://github.com/defcom17/NSL_KDD

The UNB page states that NSL-KDD may be redistributed with attribution to the dataset and the referenced paper. Keep the attribution with any redistribution. The dataset is an older benchmark and is not representative of every modern enterprise environment. The official test split contains attack types that may not appear in training; that is a useful generalisation challenge, not a production guarantee.

Downloaded files are included in `data/raw/` for this project package. `data/processed/nsl_kdd_preview.csv` is a compact UI preview; the full raw files are the authoritative input.

## Measured model results

These values were produced by executing `python scripts/train_models.py` on the official test split with preprocessing fitted only on the training split:

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Random Forest | 0.776 | 0.969 | 0.627 | 0.761 | 0.957 |
| Logistic Regression | 0.754 | 0.917 | 0.624 | 0.743 | 0.793 |

The attack-family model achieved weighted F1 **0.689** on the official test split. R2L and U2R recall is weak because these families are rare and difficult; this is documented in `outputs/reports/model_evaluation.json` rather than hidden behind overall accuracy. Isolation Forest was fit on 12,000 normal training records and flagged 2,047 of a 5,000-record test sample under its configured detector threshold.

## Architecture

### Module-level architecture

```text
src/data/nsl_kdd.py        schema, cleaning, labels, summaries
src/models/train.py        preprocessing, RF, LR, IF, metrics, plots, artifacts
src/detection/engine.py    validation, inference, anomaly score, triage reason
src/simulation/scenarios.py safe dataset/synthetic scenarios and login rule
src/db.py                  SQLite schema and persistence
app.py                     Flask pages, API routes, uploads, exports
static/                    dashboard CSS, JavaScript, generated chart assets
templates/                 homepage, auth, dashboard and investigation pages
```

### Data flow

```mermaid
flowchart LR
  A[NSL-KDD train/test] --> B[Loader and quality report]
  C[CSV validation] --> B
  D[Safe synthetic scenarios] --> E[Event schema]
  B --> F[ColumnTransformer]
  E --> F
  F --> G[Random Forest]
  F --> H[Logistic Regression]
  F --> I[Isolation Forest]
  G --> J[Detection result]
  H --> J
  I --> J
  J --> K[Transparent triage]
  K --> L[(SQLite events and alerts)]
  L --> M[Dashboard, filters, exports, reports]
```

## Folder structure

```text
AI-Cybersecurity-Threat-Detection/
├── app.py                         Flask web app and API
├── templates/                     Jinja UI pages
├── static/css, static/js/         Responsive styling and interactions
├── data/raw/                      KDDTrain+ and KDDTest+ source files
├── data/processed/                Compact inspected preview
├── data/synthetic/                Clearly labelled login demonstration data
├── src/data/                      Dataset schema and preprocessing inputs
├── src/models/                    Training, evaluation and persistence
├── src/detection/                 Prediction and triage service
├── src/simulation/                Safe offline scenario generation
├── src/db.py                      SQLite persistence
├── models/                        Joblib artifacts and metadata
├── outputs/graphs/                Matplotlib/Seaborn charts
├── outputs/reports/               JSON evaluation and dataset reports
├── outputs/predictions/           CSV exports created by the app
├── screenshots/                   Genuine Playwright captures
├── presentation/                  PowerPoint deliverable
├── docs/                          Architecture, ethics, deployment, testing
├── tests/                         Unit and API tests
├── scripts/                       Training, seeding and screenshot scripts
├── requirements.txt               Dependency manifest
├── START_APPLICATION.bat          One-click Windows launcher
└── shutdown_application.bat       Optional local shutdown helper
```

## Installation and startup

### Windows

1. Install Python 3.12.x (the project also works with the sandbox Python used for validation).
2. Double-click `START_APPLICATION.bat`. It creates `.venv`, installs `requirements.txt` and starts the Flask app.
3. Open `http://127.0.0.1:5000` and choose **Continue as Guest**.

### Manual Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python scripts\train_models.py
python scripts\seed_demo.py
python app.py
```

### Mac/Linux

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/train_models.py
python scripts/seed_demo.py
python app.py
```

The included models are already trained. Re-running training regenerates artifacts and charts from the raw files. No external OAuth or email service is required for the Guest workflow.

## Using the application

1. Open `/` for the project overview.
2. Choose **Continue as Guest**. Guest display name is **Mohammad Tashfeen**.
3. Review `/datasets`, `/preprocessing` and `/models` for actual dataset and evaluation evidence.
4. Use `/detection` to submit a JSON event with the required 41 feature names.
5. Use `/simulation` to exercise the safe scenarios. Results are persisted in `instance/security.db`.
6. Use `/alerts` to filter and update local alert statuses.
7. Use `/reports` to download evaluation JSON, dataset summary, event CSV and alert CSV.

### Prediction API

`POST /api/predict` accepts JSON containing all 41 NSL-KDD feature fields. Optional fields are `event_id`, `timestamp` and `source_type`.

Example shape (the UI's **Load example** button provides a complete valid request):

```json
{
  "duration": 0,
  "protocol_type": "tcp",
  "service": "http",
  "flag": "SF",
  "src_bytes": 181,
  "dst_bytes": 5450,
  "land": 0,
  "wrong_fragment": 0,
  "urgent": 0,
  "hot": 0,
  "num_failed_logins": 0,
  "logged_in": 1,
  "num_compromised": 0,
  "root_shell": 0,
  "su_attempted": 0,
  "num_root": 0,
  "num_file_creations": 0,
  "num_shells": 0,
  "num_access_files": 0,
  "num_outbound_cmds": 0,
  "is_host_login": 0,
  "is_guest_login": 0,
  "count": 8,
  "srv_count": 8,
  "serror_rate": 0,
  "srv_serror_rate": 0,
  "rerror_rate": 0,
  "srv_rerror_rate": 0,
  "same_srv_rate": 1,
  "diff_srv_rate": 0,
  "srv_diff_host_rate": 0,
  "dst_host_count": 9,
  "dst_host_srv_count": 9,
  "dst_host_same_srv_rate": 1,
  "dst_host_diff_srv_rate": 0,
  "dst_host_same_src_port_rate": 0.11,
  "dst_host_srv_diff_host_rate": 0,
  "dst_host_serror_rate": 0,
  "dst_host_srv_serror_rate": 0,
  "dst_host_rerror_rate": 0,
  "dst_host_srv_rerror_rate": 0
}
```

The response includes `prediction`, `status`, `threat_category`, `severity`, `model_confidence`, `anomaly_score`, `reason`, `recommended_action` and `alert_generated`. Confidence is a model score, not a guarantee.

## Authentication status

- Local email/password signup and login are implemented with Werkzeug password hashing.
- Guest access is implemented and does not depend on external credentials.
- Google OAuth is **not configured** in this package because no client credentials or authorization were provided. The Settings page documents the required environment variables without claiming that Google sign-in works.
- Email verification is **not configured** because no mail service was provided. Newly created local accounts are marked pending; the app does not falsely claim that an email was sent.
- Do not put secrets in the repository. Use `.env.example` as a configuration reference and a secret manager for any authorized deployment.

## Testing and proof assets

Run:

```bash
pytest -q
python scripts/capture_screenshots.py   # requires a running app and Playwright Chromium
```

`docs/testing_report.md` records the executed test cases. `screenshots/` contains genuine captures of the running site, and `presentation/AI_Cybersecurity_Threat_Detection.pptx` uses those captures and measured results.

## Limitations and ethics

- NSL-KDD is an older benchmark; it does not model all current protocols, cloud telemetry, encrypted traffic or enterprise context.
- Offline flow classification alone does not detect malware binaries or phishing websites.
- Rare R2L/U2R categories have materially weaker recall than the common categories.
- Local simulations are not real-time monitoring and do not prove operational readiness.
- No automated blocking, account lockout or external response is implemented.
- Validate alerts with additional authorized telemetry and human review.

## GitHub-ready publishing plan

Suggested repository name: `AI-Cybersecurity-Threat-Detection`  
Suggested topics: `cybersecurity`, `intrusion-detection`, `machine-learning`, `scikit-learn`, `flask`, `anomaly-detection`, `soc-analytics`, `python`

Suggested proof-of-work commits:

1. `chore: initialize defensive analytics project structure`
2. `data: add NSL-KDD attribution and dataset inspection`
3. `feat: add leak-resistant preprocessing pipeline`
4. `feat: train random forest logistic baseline and isolation forest`
5. `feat: add detection API alert persistence and safe scenarios`
6. `feat: add responsive security operations dashboard`
7. `docs: add evaluation evidence screenshots presentation and deployment notes`

Do not publish the repository or any secrets without authorization. This package includes a complete local GitHub-ready repository but no invented remote URL.

## Developer information

**Developed by Mohammad Tashfeen**
