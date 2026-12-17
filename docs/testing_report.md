# Testing report

**Executed:** 2026-12-17 local project validation in the Arena sandbox  
**Developer:** Developed by Mohammad Tashfeen

## Automated unit/API tests

Command: `pytest -q`  
Result: **9 passed**

| Test case | Expected | Actual | Status |
|---|---|---|---|
| NSL-KDD train/test loading | 125,973 / 22,544 rows, 41 fields | Counts and schema matched | PASS |
| Data cleaning | No remaining nulls on benchmark | 0 missing values after clean-up | PASS |
| Saved model loading | Joblib artifacts load without retraining | All five artifacts loaded | PASS |
| Single-event prediction | Valid class, confidence and anomaly score | Result returned with explanation | PASS |
| Evaluation artifact | Measured metrics available | JSON report contains both classifiers | PASS |
| Guest access and health | Guest opens dashboard; health 200 | Passed | PASS |
| Missing feature validation | API rejects incomplete JSON | HTTP 422 with field list | PASS |
| Valid API request | API returns event result | HTTP 200; event persisted | PASS |
| Safe login simulation | Synthetic results and count | HTTP 200; synthetic true | PASS |
| Malformed JSON and wrong numeric type | API rejects invalid input | HTTP 400 / 422 | PASS |
| Alert status validation | Valid update works; invalid status rejected | HTTP 200 / 422 | PASS |

The test suite has nine pytest functions; several functions cover multiple acceptance checks.

## Browser smoke test

The running Flask app was checked with Playwright Chromium at 1440×900 against:

`/`, `/login`, `/signup`, `/guest`, `/dashboard`, `/datasets`, `/preprocessing`, `/models`, `/detection`, `/anomaly`, `/simulation`, `/alerts`, `/reports`, `/profile`, `/settings`, `/help`.

- All routes returned HTTP 200 after a template fix to the category F1 key and anomaly template comparison.
- Browser console errors: **0**.
- Page errors: **0**.
- Responsive 390×844 dashboard smoke: captured successfully.
- Actual prediction click: result rendered and event persisted.
- Actual DoS-like simulation click: events and alerts persisted and rendered.
- Actual High-frequency simulation controls: pause, resume, stop and reset state transitions were exercised successfully; the feed is a client-side controlled reveal of already persisted safe results.
- Actual alert-detail navigation: captured.
- Model/reports assets loaded from the generated execution charts.

## Evidence generated

- 24 genuine screenshots in `screenshots/`.
- `outputs/reports/model_evaluation.json`.
- `outputs/reports/dataset_summary.json`.
- PNG charts in `outputs/graphs/` and `static/generated/`.
- PowerPoint presentation in `presentation/AI_Cybersecurity_Threat_Detection.pptx`.

## Known limitations

- Google OAuth and email delivery were not tested because no external credentials/service were supplied; the UI states this honestly.
- The Flask development server is suitable for the local demo only. Production requires a WSGI server, HTTPS, hardened auth, CSRF, rate limiting, audit logs and managed persistence.
- The benchmark is historical and offline; no claim of live enterprise monitoring is made.
