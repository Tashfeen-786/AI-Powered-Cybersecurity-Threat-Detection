# Requirements traceability

This document records how the attached project execution guide was interpreted and implemented. Educational interview/viva material from the source guide was intentionally excluded from the product deliverable.

| Requirement area | Implementation evidence |
|---|---|
| Compare three stacks and select one | README technical approach section; Flask + SQLite + scikit-learn selected |
| Dataset acquisition and integrity | `data/raw/`, `src/data/nsl_kdd.py`, attribution in README and `docs/data_and_ethics.md` |
| Cleaning and feature engineering | `clean_frame`, 41-field schema and saved `ColumnTransformer` |
| Random Forest + baseline | `src/models/train.py`, Joblib artifacts, evaluation JSON and dashboard |
| Isolation Forest anomaly detection | normal-only fit, calibrated score, `/anomaly`, API response |
| Metrics and confusion matrix | Accuracy, precision, recall, F1, ROC-AUC, classification report and PNG charts |
| Threat detection API | `POST /api/predict`, validation, prediction reason, alert generation |
| Safe virtual simulation | five scenarios in `src/simulation/scenarios.py`, no packets, local persistence |
| Alert management | SQLite `alerts` table, filters, details and status workflow |
| Professional website | Homepage, auth, guest, dashboard, dataset, preprocessing, models, detection, anomaly, simulation, alerts, reports, profile, settings, help |
| Developer credit | Homepage hero/footer, app footer, authentication, README, presentation: `Developed by Mohammad Tashfeen` |
| Guest access | `/guest`, local session, display name `Mohammad Tashfeen` |
| Google/email limitations | UI, README and deployment docs explicitly state credentials/services are not configured |
| Storage and exports | SQLite, JSON model/dataset reports, CSV event/alert exports |
| Screenshots | `scripts/capture_screenshots.py` and 24 files in `screenshots/` |
| Presentation | `presentation/AI_Cybersecurity_Threat_Detection.pptx`, 14 slides with genuine screenshots and measured results |
| Testing and packaging | `tests/`, `docs/testing_report.md`, `START_APPLICATION.bat`, final ZIP verification |

## Honest non-claims

The build does not claim malware-file detection, phishing-website classification, live enterprise monitoring, external OAuth, email delivery, automated blocking, or complete protection. These require additional data, credentials, deployment and authorization beyond this local defensive demonstration.
