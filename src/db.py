"""Small SQLite persistence layer for local demo events, alerts, and users."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "instance" / "security.db"


def get_conn(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(path: str | Path = DEFAULT_DB) -> None:
    conn = get_conn(path)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, display_name TEXT NOT NULL,
        verified INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
        timestamp TEXT NOT NULL, scenario TEXT, source_type TEXT, prediction TEXT,
        threat_category TEXT, severity TEXT, anomaly_score REAL, model_confidence REAL,
        status TEXT, payload_json TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT UNIQUE NOT NULL,
        event_id TEXT NOT NULL, timestamp TEXT NOT NULL, scenario TEXT,
        threat_category TEXT, severity TEXT, detection_source TEXT,
        prediction TEXT, anomaly_score REAL, status TEXT NOT NULL DEFAULT 'New',
        reason TEXT, recommended_action TEXT, details_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS simulations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, scenario TEXT NOT NULL,
        description TEXT, synthetic INTEGER NOT NULL DEFAULT 0, event_count INTEGER NOT NULL,
        result_json TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS dataset_uploads (
        id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, rows INTEGER NOT NULL,
        columns_count INTEGER NOT NULL, validation_status TEXT NOT NULL, notes TEXT,
        created_at TEXT NOT NULL
    );
    """)
    conn.commit(); conn.close()


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_user(email: str, password: str, display_name: str) -> int:
    conn = get_conn();
    cur = conn.execute("INSERT INTO users(email,password_hash,display_name,created_at) VALUES (?,?,?,?)", (email.lower().strip(), generate_password_hash(password), display_name.strip() or "Analyst", now()))
    conn.commit(); user_id = int(cur.lastrowid); conn.close(); return user_id


def authenticate(email: str, password: str):
    conn = get_conn(); row = conn.execute("SELECT * FROM users WHERE email=?", (email.lower().strip(),)).fetchone(); conn.close()
    if row and check_password_hash(row["password_hash"], password): return dict(row)
    return None


def save_event(result: dict[str, Any], scenario: str | None = None) -> None:
    conn = get_conn()
    conn.execute("""INSERT OR REPLACE INTO events(event_id,timestamp,scenario,source_type,prediction,threat_category,severity,anomaly_score,model_confidence,status,payload_json,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (result.get("event_id"), result.get("timestamp", now()), scenario, result.get("source_type"), result.get("prediction"), result.get("threat_category"), result.get("severity"), result.get("anomaly_score"), result.get("model_confidence"), result.get("status"), json.dumps(result, default=str), now()))
    conn.commit(); conn.close()


def save_alert(result: dict[str, Any], scenario: str | None = None) -> str:
    alert_id = f"ALT-{uuid4().hex[:18].upper()}"
    conn = get_conn()
    conn.execute("""INSERT OR IGNORE INTO alerts(alert_id,event_id,timestamp,scenario,threat_category,severity,detection_source,prediction,anomaly_score,status,reason,recommended_action,details_json,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (alert_id, result.get("event_id"), result.get("timestamp", now()), scenario, result.get("threat_category"), result.get("severity"), result.get("detection_source"), result.get("prediction"), result.get("anomaly_score"), "New", result.get("reason"), result.get("recommended_action"), json.dumps(result, default=str), now()))
    conn.commit(); conn.close(); return alert_id


def save_simulation(payload: dict[str, Any]) -> int:
    conn = get_conn(); cur = conn.execute("INSERT INTO simulations(scenario,description,synthetic,event_count,result_json,created_at) VALUES (?,?,?,?,?,?)", (payload["scenario"], payload.get("description"), int(payload.get("synthetic", False)), len(payload.get("results", [])), json.dumps(payload, default=str), now())); conn.commit(); value = int(cur.lastrowid); conn.close(); return value


def list_alerts(severity: str = "all", status: str = "all", category: str = "all", limit: int = 100) -> list[dict]:
    conn = get_conn(); clauses=[]; params=[]
    if severity != "all": clauses.append("severity=?"); params.append(severity)
    if status != "all": clauses.append("status=?"); params.append(status)
    if category != "all": clauses.append("threat_category=?"); params.append(category)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows=conn.execute(f"SELECT * FROM alerts{where} ORDER BY id DESC LIMIT ?", (*params, limit)).fetchall(); conn.close()
    return [dict(r) for r in rows]


def get_alert(alert_id: str) -> dict | None:
    conn=get_conn(); row=conn.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone(); conn.close()
    if not row: return None
    value=dict(row); value["details"]=json.loads(value.pop("details_json")); return value


def update_alert(alert_id: str, status: str) -> bool:
    if status not in {"New", "Investigating", "Resolved", "Dismissed"}: raise ValueError("Invalid alert status")
    conn=get_conn(); cur=conn.execute("UPDATE alerts SET status=? WHERE alert_id=?", (status, alert_id)); conn.commit(); ok=cur.rowcount>0; conn.close(); return ok


def recent_events(limit: int = 100) -> list[dict]:
    conn=get_conn(); rows=conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall(); conn.close(); return [dict(r) for r in rows]


def recent_simulations(limit: int = 10) -> list[dict]:
    conn=get_conn(); rows=conn.execute("SELECT * FROM simulations ORDER BY id DESC LIMIT ?", (limit,)).fetchall(); conn.close(); return [dict(r) for r in rows]


def dashboard_metrics() -> dict[str, Any]:
    conn=get_conn()
    def one(sql): return conn.execute(sql).fetchone()[0]
    total=int(one("SELECT COUNT(*) FROM events")); suspicious=int(one("SELECT COUNT(*) FROM events WHERE prediction='Suspicious'")); anomalies=int(one("SELECT COUNT(*) FROM events WHERE status='Anomalous' OR (anomaly_score IS NOT NULL AND anomaly_score>=0.65)")); open_alerts=int(one("SELECT COUNT(*) FROM alerts WHERE status IN ('New','Investigating')")); resolved=int(one("SELECT COUNT(*) FROM alerts WHERE status='Resolved'"))
    rows=conn.execute("SELECT threat_category, COUNT(*) AS n FROM alerts GROUP BY threat_category ORDER BY n DESC").fetchall(); category={r["threat_category"]:int(r["n"]) for r in rows}
    timeline=conn.execute("SELECT substr(timestamp,1,10) AS day, COUNT(*) AS total, SUM(CASE WHEN prediction='Suspicious' THEN 1 ELSE 0 END) AS suspicious FROM events GROUP BY day ORDER BY day").fetchall(); conn.close()
    return {"total_events":total,"suspicious_events":suspicious,"normal_events":max(0,total-suspicious),"anomalies":anomalies,"open_alerts":open_alerts,"resolved_alerts":resolved,"category_distribution":category,"timeline":[dict(r) for r in timeline]}
