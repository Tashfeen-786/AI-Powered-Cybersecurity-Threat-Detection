"""Flask web application for the defensive AI cybersecurity demonstration."""
from __future__ import annotations

import hmac
import json
import os
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import pandas as pd
from flask import Flask, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.utils import secure_filename

from src import db
from src.data.nsl_kdd import FEATURE_NAMES, dataset_summary, load_nsl_kdd, load_splits, model_features
from src.detection.engine import ModelNotReady, get_engine, reload_engine
from src.simulation.scenarios import run_scenario

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
    DATABASE_PATH=os.getenv("DATABASE_PATH", str(ROOT / "instance" / "security.db")),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").strip().lower() in {"1", "true", "yes"},
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)
db.init_db(app.config["DATABASE_PATH"])


def _read_json(path: Path, fallback=None):
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return fallback if fallback is not None else {}


def model_metadata(): return _read_json(ROOT / "models" / "metadata.json", {"model_version": "not trained", "metrics": {}})
def evaluation_report(): return _read_json(ROOT / "outputs" / "reports" / "model_evaluation.json", {})

def current_identity():
    return session.get("user") or ({"display_name": "Mohammad Tashfeen", "email": "Guest demonstration", "guest": True} if session.get("guest") else None)

def hosted_runtime() -> bool:
    return os.getenv("RENDER", "").strip().lower() == "true" or bool(os.getenv("RENDER_SERVICE_ID"))


def csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_globals():
    return {"identity": current_identity(), "active_page": request.endpoint or "",
            "developer_credit": "Developed by Mohammad Tashfeen", "model_meta": model_metadata(),
            "csrf_token": csrf_token(), "model_training_enabled": not hosted_runtime()}


@app.before_request
def before_request():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
            if request.path.startswith("/api/"):
                return jsonify({"error": "CSRF validation failed. Refresh the page and try again."}), 400
            return "CSRF validation failed. Refresh the page and try again.", 400


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


def app_access(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_identity():
            flash("Use guest access or sign in to open the security workspace.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def safe_engine():
    try:
        return get_engine()
    except Exception:
        app.logger.exception("Threat-detection model could not be loaded")
        return None

@app.route("/")
def home():
    meta = model_metadata(); metrics = db.dashboard_metrics()
    return render_template("home.html", meta=meta, metrics=metrics)

@app.route("/guest")
def guest():
    session.clear(); session["guest"] = True; session["display_name"] = "Mohammad Tashfeen"
    flash("Guest workspace ready. Synthetic actions stay local to this demonstration.", "success")
    return redirect(url_for("dashboard"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", ""); password = request.form.get("password", "")
        user = db.authenticate(email, password)
        if user:
            session.clear(); session["user"] = {"id": user["id"], "display_name": user["display_name"], "email": user["email"], "verified": bool(user["verified"])}
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Email or password did not match the local demo database.", "error")
    return render_template("auth.html", mode="login")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name = request.form.get("name", "Analyst").strip(); email = request.form.get("email", "").strip(); password = request.form.get("password", "")
        if len(password) < 8: flash("Use at least 8 characters for the local demo password.", "error")
        else:
            try:
                uid = db.create_user(email, password, name)
                session.clear(); session["user"] = {"id": uid, "display_name": name, "email": email.lower(), "verified": False}
                flash("Account created. Email verification is not configured in this offline build; the account is marked pending.", "info")
                return redirect(url_for("dashboard"))
            except Exception as exc: flash("That email is already registered or invalid.", "error")
    return render_template("auth.html", mode="signup")

@app.route("/logout")
def logout():
    session.clear(); flash("Workspace session closed.", "info"); return redirect(url_for("home"))

@app.route("/dashboard")
@app_access
def dashboard():
    metrics = db.dashboard_metrics(); alerts = db.list_alerts(limit=6); events = db.recent_events(8)
    return render_template("dashboard.html", metrics=metrics, alerts=alerts, events=events)

@app.route("/datasets")
@app_access
def datasets():
    summary = _read_json(ROOT / "outputs" / "reports" / "dataset_summary.json", {"train": {}, "test": {}})
    try:
        preview_frame = pd.read_csv(ROOT / "data" / "processed" / "nsl_kdd_preview.csv", nrows=8)
        preview = preview_frame.reindex(columns=FEATURE_NAMES + ["label", "attack_category", "binary_label"]).to_dict(orient="records")
    except Exception:
        preview = []
        app.logger.exception("Could not load the compact dataset preview")
        flash("The compact dataset preview is unavailable.", "warning")
    conn = db.get_conn(app.config["DATABASE_PATH"])
    uploads = conn.execute("SELECT * FROM dataset_uploads ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("datasets.html", summary=summary, preview=preview, uploads=[dict(x) for x in uploads])

@app.route("/preprocessing")
@app_access
def preprocessing():
    report = evaluation_report(); return render_template("preprocessing.html", report=report, meta=model_metadata())

@app.route("/models")
@app_access
def models_page():
    report = evaluation_report(); return render_template("models.html", report=report, meta=model_metadata())

@app.route("/detection")
@app_access
def detection():
    try:
        sample_frame = pd.read_csv(ROOT / "data" / "processed" / "nsl_kdd_preview.csv", nrows=1)
        sample = sample_frame[FEATURE_NAMES].iloc[0].to_dict()
    except Exception:
        sample = {}
        app.logger.exception("Could not load the compact detection example")
    return render_template("detection.html", feature_names=FEATURE_NAMES, sample=sample)

@app.route("/anomaly")
@app_access
def anomaly():
    events = db.recent_events(20); report=evaluation_report().get("anomaly", {})
    return render_template("anomaly.html", events=events, report=report)

@app.route("/simulation")
@app_access
def simulation():
    return render_template("simulation.html", runs=db.recent_simulations(8))

@app.route("/alerts")
@app_access
def alerts():
    severity=request.args.get("severity", "all"); status=request.args.get("status", "all"); category=request.args.get("category", "all")
    return render_template("alerts.html", alerts=db.list_alerts(severity, status, category), filters={"severity":severity,"status":status,"category":category})

@app.route("/alerts/<alert_id>")
@app_access
def alert_detail(alert_id):
    value=db.get_alert(alert_id)
    if not value: flash("Alert was not found.", "error"); return redirect(url_for("alerts"))
    return render_template("alert_detail.html", alert=value)

@app.route("/reports")
@app_access
def reports():
    report=evaluation_report(); metrics=db.dashboard_metrics(); return render_template("reports.html", report=report, metrics=metrics)

@app.route("/profile")
@app_access
def profile(): return render_template("profile.html")

@app.route("/settings")
@app_access
def settings(): return render_template("settings.html")

@app.route("/help")
def help_page(): return render_template("help.html")

@app.get("/health")
def health():
    """Lightweight process health check used by Render during deploys and restarts.

    Do not load ML artifacts here: a health probe should confirm that Flask and
    Gunicorn are accepting requests, not force all model files into memory.
    Model readiness is reported separately by /ready and on-demand by inference
    endpoints.
    """
    return jsonify({
        "status": "ok",
        "application": "AI-Powered Cybersecurity Threat Detection System",
        "model_readiness": "checked separately at /ready",
    }), 200


@app.get("/ready")
def readiness():
    """Report whether the saved ML artifacts can be loaded for inference."""
    ready = safe_engine() is not None
    return jsonify({
        "status": "ready" if ready else "degraded",
        "model_ready": ready,
        "application": "AI-Powered Cybersecurity Threat Detection System",
    }), (200 if ready else 503)

@app.get("/api/summary")
@app_access
def api_summary(): return jsonify(db.dashboard_metrics())

@app.post("/api/predict")
@app_access
def api_predict():
    payload=request.get_json(silent=True)
    if not isinstance(payload, dict): return jsonify({"error":"Request body must be a JSON object."}), 400
    engine=safe_engine()
    if engine is None: return jsonify({"error":"Model artifacts are not ready. Run training first."}), 503
    try: result=engine.predict(payload)
    except (ValueError, TypeError) as exc: return jsonify({"error":str(exc)}), 422
    db.save_event(result)
    alert_id=None
    if result["prediction"] == "Suspicious" or result["status"] == "Anomalous": alert_id=db.save_alert(result)
    result["alert_generated"] = bool(alert_id); result["alert_id"] = alert_id
    return jsonify(result)

@app.post("/api/simulation/run")
@app_access
def api_simulation_run():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400
    scenario = payload.get("scenario", "normal")
    if scenario not in {"normal", "high_frequency", "dos", "probe", "anomaly", "login"}:
        return jsonify({"error": "Unsupported simulation scenario."}), 422
    count = payload.get("count", 8)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 30:
        return jsonify({"error": "Simulation count must be an integer from 1 to 30."}), 422
    # The login-behaviour scenario is a transparent rule-based demo and
    # does not need the trained network models. Avoid loading their artifacts
    # unless the selected scenario actually performs model inference.
    engine = None if scenario == "login" else safe_engine()
    if scenario != "login" and engine is None:
        return jsonify({"error":"Model artifacts are not ready."}), 503
    try: run=run_scenario(engine, scenario, count)
    except (ValueError, FileNotFoundError) as exc: return jsonify({"error":str(exc)}), 422
    alert_ids=[]
    for result in run["results"]:
        db.save_event(result, scenario)
        if result.get("prediction") == "Suspicious" or result.get("status") == "Anomalous": alert_ids.append(db.save_alert(result, scenario))
    run["alert_ids"]=alert_ids; run["simulation_id"]=db.save_simulation(run); return jsonify(run)

@app.get("/api/alerts")
@app_access
def api_alerts(): return jsonify(db.list_alerts(request.args.get("severity","all"), request.args.get("status","all"), request.args.get("category","all")))

@app.patch("/api/alerts/<alert_id>")
@app_access
def api_alert_update(alert_id):
    value=request.get_json(silent=True) or {}; status=value.get("status")
    try: ok=db.update_alert(alert_id, status)
    except ValueError as exc: return jsonify({"error":str(exc)}), 422
    return jsonify({"updated":ok,"alert_id":alert_id,"status":status}) if ok else (jsonify({"error":"Alert not found"}),404)

@app.post("/api/datasets/upload")
@app_access
def api_upload():
    file=request.files.get("file")
    if not file or not file.filename: return jsonify({"error":"Choose a CSV file."}),400
    name=secure_filename(file.filename)
    if not name.lower().endswith(".csv"): return jsonify({"error":"Only CSV uploads are accepted for this demo."}),422
    dest = ROOT / "uploads" / f"{secrets.token_hex(8)}-{name}"
    file.save(dest)
    try:
        frame=pd.read_csv(dest, nrows=50000)
        cols={str(c).strip().lower() for c in frame.columns}; expected=set(FEATURE_NAMES)
        valid=expected.issubset(cols) or len(frame.columns) in {41,42,43}
        notes="Compatible feature schema detected; upload is stored for review and is not automatically trusted for training." if valid else "Schema mismatch. Expected NSL-KDD feature names or a compatible 41-column structure."
        status="validated" if valid else "rejected"
        conn=db.get_conn(app.config["DATABASE_PATH"]); conn.execute("INSERT INTO dataset_uploads(filename,rows,columns_count,validation_status,notes,created_at) VALUES (?,?,?,?,?,?)",(name,len(frame),len(frame.columns),status,notes,db.now())); conn.commit(); conn.close()
        return jsonify({"filename":name,"rows":len(frame),"columns":len(frame.columns),"status":status,"notes":notes})
    except Exception:
        dest.unlink(missing_ok=True)
        app.logger.exception("Could not inspect uploaded CSV")
        return jsonify({"error": "Could not inspect the uploaded CSV. Check its encoding and column structure."}), 422

@app.post("/api/model/train")
@app_access
def api_model_train():
    if hosted_runtime():
        return jsonify({"status": "disabled", "message": "Model retraining is disabled on the Render Free demo instance to protect memory and availability. Train and validate locally, then deploy reviewed model artifacts."}), 403
    try:
        proc=subprocess.run([sys.executable, str(ROOT/"scripts"/"train_models.py")], cwd=ROOT, capture_output=True, text=True, timeout=900)
        if proc.returncode != 0: return jsonify({"status":"error","log":proc.stderr[-4000:]}),500
        reload_engine(); return jsonify({"status":"ok","log":proc.stdout[-4000:],"metadata":model_metadata()})
    except Exception as exc: return jsonify({"status":"error","log":str(exc)}),500

@app.get("/download/<kind>")
@app_access
def download(kind):
    if kind == "evaluation": return send_file(ROOT/"outputs/reports/model_evaluation.json", as_attachment=True, download_name="model_evaluation.json")
    if kind == "dataset": return send_file(ROOT/"outputs/reports/dataset_summary.json", as_attachment=True, download_name="dataset_summary.json")
    if kind in {"events","alerts"}:
        rows=db.recent_events(10000) if kind=="events" else db.list_alerts(limit=10000)
        path=ROOT/"outputs"/"predictions"/(f"{kind}_export.csv"); pd.DataFrame(rows).to_csv(path,index=False)
        return send_file(path, as_attachment=True, download_name=path.name)
    return jsonify({"error":"Unknown download"}),404

if __name__ == "__main__":
    app.run(host=os.getenv("HOST","0.0.0.0"), port=int(os.getenv("PORT","5000")), debug=False)
