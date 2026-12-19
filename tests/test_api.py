from pathlib import Path
import re
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import app
from src import db
from src.data.nsl_kdd import FEATURE_NAMES, load_nsl_kdd


def client():
    app.config.update(TESTING=True)
    c = app.test_client()
    c.get("/guest")
    c.get("/dashboard")
    return c


def headers(c):
    page = c.get("/dashboard").get_data(as_text=True)
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', page)
    assert match, "CSRF token meta tag must be rendered"
    return {"X-CSRF-Token": match.group(1)}


def sample_event():
    row = load_nsl_kdd(ROOT / "data" / "raw" / "KDDTrain+.txt", nrows=1).iloc[0]
    return {key: (row[key].item() if hasattr(row[key], "item") else row[key]) for key in FEATURE_NAMES}


def test_health_and_guest_access():
    c = client()
    assert c.get("/health").status_code == 200
    assert c.get("/dashboard").status_code == 200
    assert b"Mohammad Tashfeen" in c.get("/profile").data
    assert c.get("/dashboard").headers.get("X-Frame-Options") == "DENY"


def test_state_changing_api_requires_csrf():
    c = client()
    assert c.post("/api/predict", json={}).status_code == 400
    assert c.post("/api/simulation/run", json={"scenario": "login", "count": 2}, headers=headers(c)).status_code == 200


def test_health_probe_does_not_load_model_artifacts(monkeypatch):
    import app as app_module

    def unexpected_model_load():
        raise AssertionError("Render /health must not load ML model artifacts")

    monkeypatch.setattr(app_module, "safe_engine", unexpected_model_load)
    response = client().get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_login_simulation_does_not_load_network_models(monkeypatch):
    import app as app_module

    def unexpected_model_load():
        raise AssertionError("Rule-based login simulation must not load network models")

    monkeypatch.setattr(app_module, "safe_engine", unexpected_model_load)
    c = client()
    response = c.post(
        "/api/simulation/run",
        json={"scenario": "login", "count": 5},
        headers=headers(c),
    )
    assert response.status_code == 200
    result = response.get_json()
    assert len(result["results"]) == 5
    assert len(result["alert_ids"]) == 1


def test_predict_rejects_invalid_payloads():
    c = client()
    h = headers(c)
    assert c.post("/api/predict", data="{", content_type="application/json", headers=h).status_code == 400
    assert c.post("/api/predict", json=["not", "an", "object"], headers=h).status_code == 400
    assert c.post("/api/predict", json={"duration": 0}, headers=h).status_code == 422
    event = sample_event()
    event["src_bytes"] = "not-a-number"
    assert c.post("/api/predict", json=event, headers=h).status_code == 422


def test_predict_accepts_valid_event_and_persists_result():
    c = client()
    event = sample_event()
    event["event_id"] = "TEST-API-VALID"
    response = c.post("/api/predict", json=event, headers=headers(c))
    assert response.status_code == 200
    result = response.get_json()
    assert result["event_id"] == "TEST-API-VALID"
    assert 0 <= result["model_confidence"] <= 1
    assert 0 <= result["anomaly_score"] <= 1


def test_simulation_validates_inputs_and_uses_unique_ids():
    c = client()
    h = headers(c)
    for count in (0, 31, "three", 1.5, True):
        assert c.post("/api/simulation/run", json={"scenario": "login", "count": count}, headers=h).status_code == 422
    assert c.post("/api/simulation/run", json={"scenario": "unknown", "count": 2}, headers=h).status_code == 422
    first = c.post("/api/simulation/run", json={"scenario": "login", "count": 3}, headers=h)
    second = c.post("/api/simulation/run", json={"scenario": "login", "count": 3}, headers=h)
    assert first.status_code == second.status_code == 200
    first_ids = {row["event_id"] for row in first.get_json()["results"]}
    second_ids = {row["event_id"] for row in second.get_json()["results"]}
    assert len(first_ids) == 3 and len(second_ids) == 3
    assert first_ids.isdisjoint(second_ids)


def test_hosted_retraining_is_disabled(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    c = client()
    response = c.post("/api/model/train", headers=headers(c))
    assert response.status_code == 403
    assert response.get_json()["status"] == "disabled"


def test_alert_status_validation():
    c = client()
    h = headers(c)
    # Seed a deterministic alert fixture. Alert-status validation should not
    # depend on a simulated event being classified as suspicious.
    alert_id = db.save_alert(
        {
            "event_id": f"TEST-ALERT-{uuid4().hex}",
            "timestamp": db.now(),
            "threat_category": "Test fixture",
            "severity": "High",
            "detection_source": "Automated test fixture",
            "prediction": "Suspicious",
            "anomaly_score": 0.95,
            "reason": "Deterministic alert fixture for API validation.",
            "recommended_action": "No operational action; this is test data.",
        },
        scenario="unit-test",
    )
    rows = c.get("/api/alerts").get_json()
    assert any(row["alert_id"] == alert_id for row in rows)
    assert c.patch("/api/alerts/" + alert_id, json={"status": "Investigating"}, headers=h).status_code == 200
    assert c.patch("/api/alerts/" + alert_id, json={"status": "not-valid"}, headers=h).status_code == 422
