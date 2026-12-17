# System architecture

**Developed by Mohammad Tashfeen**

## Boundary

The application is a local defensive analytics lab. It consumes public offline NSL-KDD records, validates compatible CSVs for inspection, and creates clearly labelled local synthetic events. It does not emit network traffic or connect to corporate infrastructure.

## Components

1. **Data source layer** — NSL-KDD train/test files and synthetic login-event generator.
2. **Quality and schema layer** — `src/data/nsl_kdd.py` assigns the 41 published fields, removes duplicate rows, normalizes labels, handles invalid/infinite values and maps attack families.
3. **Preprocessing layer** — a saved `ColumnTransformer` fits numeric and categorical transformations on `KDDTrain+` only. Unknown categories in test or inference are ignored.
4. **Model layer** — Random Forest binary classifier, Logistic Regression baseline, category Random Forest, and normal-only Isolation Forest.
5. **Detection layer** — `src/detection/engine.py` validates every API payload, applies the saved pipeline, returns class/category/confidence/anomaly score and applies documented demo triage rules.
6. **Persistence layer** — SQLite stores users, detection events, alerts, simulation runs and upload validations.
7. **Presentation layer** — Flask/Jinja pages, responsive CSS and lightweight JavaScript interactions.
8. **Export layer** — JSON model/dataset reports and CSV event/alert exports.

## Data flow

```text
Raw NSL-KDD TXT ──> loader ──> clean frame ──> train-only fit ──> transformed matrix
                                                │
                                                ├──> Random Forest binary
                                                ├──> Logistic Regression baseline
                                                ├──> Random Forest category
                                                └──> Isolation Forest (normal sample)

User/API/simulation event ──> schema validation ──> preprocessor.transform
       ──> RF + category RF + IF ──> result + reason + triage
       ──> SQLite event ──> alert when suspicious/anomalous ──> dashboard/export
```

## Risk policy

- `Low`: Normal prediction or low-severity review signal.
- `Medium`: Suspicious prediction with limited supporting signal.
- `High`: Suspicious prediction with model confidence ≥ 0.75 or anomaly score ≥ 0.60.
- `Critical`: combined extreme signals (confidence ≥ 0.92 and anomaly score ≥ 0.75), or DoS category with anomaly score ≥ 0.85.

These are transparent demonstration triage labels for prioritization. They are not verified incident severity and never trigger automated blocking.

## Authentication architecture

Local accounts use Flask sessions and Werkzeug password hashes. Guest sessions are created locally with the required display name. Google OAuth and email verification are documented configuration points but are not claimed as operational without credentials.
