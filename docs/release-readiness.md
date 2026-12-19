# Release readiness — AEGIS AI Security Ops

**Maintainer:** Developed by Mohammad Tashfeen  
**Release target:** Public portfolio demonstration on Render Free

## What this release is

A defensive, offline cybersecurity analytics demonstration using the NSL-KDD benchmark, saved scikit-learn models, safe synthetic scenarios, explainable triage output, and a local SQLite event/alert store. It does not connect to a production network, ingest live telemetry, block traffic, or provide incident-response automation.

## Verified benchmark context

The committed evaluation artifact reports these Random Forest results on the official NSL-KDD test split:

- Accuracy: 77.59%
- Precision: 96.86%
- Recall: 62.67%
- F1: 76.10%
- ROC-AUC: 95.69%

Attack-family performance is uneven. In the same artifact, R2L recall is approximately 0.55% and U2R recall approximately 1.49%. These weaknesses mean the model must not be represented as reliable coverage for those threat families. Confidence scores are model scores, not calibrated probabilities of an incident.

## Hosting boundary — Render Free

This is a best-effort public demo, not a commercial production deployment. Render Free web services can spin down and have ephemeral filesystems. The app's SQLite database and uploaded demo files are local files; events, accounts, alerts, and uploads can be lost after a restart, redeploy, or spin-down. No paid persistent disk or paid datastore is configured or required by this release.

Hosted model retraining is disabled to avoid large CPU/RAM workloads on the 512 MiB Free instance. Model updates must be trained and validated in development, then committed as reviewed artifacts.

## Before accepting real customer data or selling this as a security service

1. Replace the historical benchmark with representative, current, independently labelled data from the intended environment and validate all classes, false-positive rates, recall, drift, and calibration.
2. Add authorized live telemetry connectors with customer-controlled scopes, documented retention, privacy controls, and tenant isolation.
3. Use durable managed persistence, backups, restore testing, and a documented retention/deletion policy.
4. Complete independent application and infrastructure security reviews, dependency scanning, threat modelling, and penetration testing.
5. Implement production identity, verified email, MFA/SSO as needed, role-based access, audit trails, secrets rotation, abuse controls, and incident response.
6. Establish support, monitoring, service objectives, privacy terms, data-processing agreements, and a tested rollback/recovery process.

**Release statement:** Suitable as an educational/portfolio demo and controlled offline evaluation. Not certified, not an enterprise SOC/SIEM, and not suitable for operational security decisions or customer production workloads.
