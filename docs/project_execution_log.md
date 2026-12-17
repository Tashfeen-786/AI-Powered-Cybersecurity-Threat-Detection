# Project execution log

| Phase | Actual work | Verification |
|---|---|---|
| Environment inspection | Confirmed Linux sandbox, Python 3.13.18, ~20 GB workspace, ~1.9 GB RAM; installed only project dependencies and Playwright browser in tool cache. | Imports and `compileall` passed. |
| Approach selection | Compared beginner Streamlit, Flask analytics platform and heavy streaming architecture; selected Flask + SQLite + classical ML. | Documented in README. |
| Dataset acquisition | Downloaded NSL-KDD train/test from the public reproducible mirror; recorded official UNB CIC source and attribution. | Row counts: 125,973 train / 22,544 test; 41 features; no missing values after cleaning. |
| Preprocessing | Added schema loader, label mapping, duplicate/infinity/type handling, train-only `ColumnTransformer`. | Saved `preprocessor.joblib`, preview CSV and quality JSON. |
| Training | Trained Random Forest, Logistic Regression, category RF, Isolation Forest. | Saved Joblib artifacts and metadata. |
| Evaluation | Generated accuracy, precision, recall, F1, ROC-AUC, confusion matrix, classification report and charts. | Results in `outputs/reports/model_evaluation.json`. |
| Detection | Added validated API and engine with explanations, anomaly score and triage action. | API unit tests and live browser detection passed. |
| Simulation | Added five safe scenarios and SQLite persistence/alert generation. | Live Playwright run generated events and alerts. |
| Web application | Implemented homepage, auth, guest, dashboard, dataset, preprocessing, models, detection, anomaly, simulation, alerts, reports, profile, settings and help. | Routes smoke-tested and screenshots captured from running app. |
| Documentation | Added README, architecture, ethics, deployment, testing report, presentation. | Files checked in final package. |
| Packaging | Created exactly one requested ZIP after excluding caches and temporary files. | ZIP listing and test commands verified. |

## Honest unavailable/partial features

- Google OAuth: not configured because credentials were not supplied; UI and settings document the required variables.
- Email verification: not configured because a mail service was not supplied; local accounts are marked pending.
- Real-time enterprise monitoring: not claimed; this app is offline benchmark analysis plus safe local simulation.
- Malware/phishing detection: not claimed because network-flow data is not a suitable file/URL detection dataset.
