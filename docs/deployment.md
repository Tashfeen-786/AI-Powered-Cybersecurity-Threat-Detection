# Deployment and configuration

## Local development

Use Python 3.12.x. Install runtime dependencies with:

```powershell
py -3.12 -m pip install -r requirements.txt
py -3.12 app.py
```

For model training, presentation generation, charts, screenshots, and tests, install tooling dependencies:

```powershell
py -3.12 -m pip install -r requirements-dev.txt
py -3.12 -m pytest -q
```

Guest access is the recommended demo path. Model artifacts are loaded by the prediction engine; routine page rendering uses precomputed benchmark metadata and a bounded preview.

## Render Free demo

- Runtime dependencies are in `requirements.txt`; local tooling dependencies are isolated in `requirements-dev.txt`.
- Build command: `pip install -r requirements.txt && pip install gunicorn`.
- Start command: `gunicorn --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT app:app`.
- Health path: `/health`.
- Set a random `SECRET_KEY` in Render Environment. Set `COOKIE_SECURE=true` when serving over HTTPS.
- Hosted model retraining is disabled; train locally, test, and deploy reviewed artifacts.

**Free-tier limitation:** Render Free web services can spin down and have ephemeral filesystems. This application's SQLite database and uploaded files are not durable on Free hosting and may be lost on restart, redeploy, or spin-down. Treat hosted data as disposable demo data. Do not store real customer or security-incident data.

## Production hardening still required

This repository is a defensive offline demo, not a production SOC service. Before accepting real telemetry or customer data, use durable persistence and backups, production identity/MFA/role-based access and audit trails, verified email where needed, monitoring, retention controls, and independent security and model validation. See [release readiness](release-readiness.md).
