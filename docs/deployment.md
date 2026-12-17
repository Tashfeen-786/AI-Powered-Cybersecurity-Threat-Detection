# Deployment and configuration

## Local

Use Python 3.12.x in an isolated virtual environment, install `requirements.txt`, ensure `models/` contains the tracked artifacts, then run `python app.py`. The app binds to `0.0.0.0` so it can be previewed in a controlled local environment. Guest access is the recommended demo path.

## Production hardening checklist

This repository is not a production SOC service. Before any authorized deployment:

- Use a production WSGI server (for example, Waitress or Gunicorn) and HTTPS.
- Set a long random `SECRET_KEY` outside the repository.
- Move SQLite to a managed database if multiple analysts need concurrent access.
- Add CSRF protection, rate limiting, secure cookies, audit logs and role-based access.
- Configure OAuth callback URLs and consent settings only with authorized Google credentials.
- Configure a verified mail sender for email verification; do not mark accounts verified by assumption.
- Store model artifacts in trusted, access-controlled storage. Never load arbitrary uploaded joblib files.
- Add observability, backup/restore, dataset versioning and model drift monitoring.
- Connect only to authorized telemetry sources and document retention policy.
- Keep response actions manual and approved; this project does not block or isolate assets.
