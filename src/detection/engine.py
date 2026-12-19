"""Safe offline threat-detection service used by the API and simulation UI."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from src.data.nsl_kdd import FEATURE_NAMES, attack_category, model_features

ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = ROOT / "models"


class ModelNotReady(RuntimeError):
    pass


class DetectionEngine:
    def __init__(self, model_dir: str | Path = MODEL_DIR):
        self.model_dir = Path(model_dir)
        self.reload()

    def reload(self) -> None:
        required = ["preprocessor.joblib", "random_forest_binary.joblib", "random_forest_category.joblib", "isolation_forest.joblib", "metadata.json"]
        missing = [p for p in required if not (self.model_dir / p).exists()]
        if missing:
            raise ModelNotReady("Model artifacts missing: " + ", ".join(missing) + ". Run python scripts/train_models.py")
        self.preprocessor = joblib.load(self.model_dir / "preprocessor.joblib")
        self.rf = joblib.load(self.model_dir / "random_forest_binary.joblib")
        # The Logistic Regression artifact is loaded only if explicitly requested.
        # The hosted API defaults to Random Forest, so avoid paying this memory cost
        # on every Render Free instance startup.
        self.logreg = None
        self.category_model = joblib.load(self.model_dir / "random_forest_category.joblib")
        self.isolation = joblib.load(self.model_dir / "isolation_forest.joblib")
        self.metadata = json.loads((self.model_dir / "metadata.json").read_text(encoding="utf-8"))

    def validate_event(self, event: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(event, dict):
            raise ValueError("Event must be a JSON object")
        missing = [f for f in FEATURE_NAMES if f not in event]
        if missing:
            raise ValueError("Missing required feature fields: " + ", ".join(missing))
        extra = [k for k in event if k not in FEATURE_NAMES and k not in {"event_id", "timestamp", "source_type"}]
        if extra:
            raise ValueError("Unexpected fields: " + ", ".join(extra[:10]))
        valid = {k: event[k] for k in FEATURE_NAMES}
        numeric = set(self.metadata.get("numeric_features", []))
        for key in numeric:
            try:
                valid[key] = float(valid[key])
            except (TypeError, ValueError):
                raise ValueError(f"Feature '{key}' must be numeric")
        for key in set(FEATURE_NAMES) - numeric:
            if valid[key] is None or str(valid[key]).strip() == "":
                raise ValueError(f"Feature '{key}' must be a non-empty category")
            valid[key] = str(valid[key]).strip()
        return valid

    def _score_anomaly(self, matrix) -> tuple[float, int, float]:
        decision = float(self.isolation.decision_function(matrix)[0])
        q05 = float(self.metadata.get("isolation_normal_decision_q05", -0.1))
        q95 = float(self.metadata.get("isolation_normal_decision_q95", 0.1))
        if q95 <= q05: q95 = q05 + 1e-6
        score = float(np.clip((q95 - decision) / (q95 - q05), 0, 1))
        label = int(self.isolation.predict(matrix)[0])
        return score, label, decision

    def predict(self, event: dict[str, Any], model_name: str = "Random Forest") -> dict[str, Any]:
        valid = self.validate_event(event)
        frame = pd.DataFrame([valid], columns=FEATURE_NAMES)
        transformed = self.preprocessor.transform(model_features(frame))
        if model_name == "Random Forest":
            model = self.rf
        elif model_name == "Logistic Regression":
            if self.logreg is None:
                path = self.model_dir / "logistic_regression_binary.joblib"
                if not path.exists():
                    raise ModelNotReady("Logistic Regression artifact is missing.")
                self.logreg = joblib.load(path)
            model = self.logreg
        else:
            raise ValueError("Unsupported model: choose Random Forest or Logistic Regression")
        prediction = str(model.predict(transformed)[0])
        probabilities = model.predict_proba(transformed)[0]
        confidence = float(np.max(probabilities))
        category = str(self.category_model.predict(transformed)[0])
        anomaly_score, anomaly_label, raw_decision = self._score_anomaly(transformed.toarray() if hasattr(transformed, "toarray") else transformed)
        if prediction == "Suspicious":
            if (confidence >= 0.92 and anomaly_score >= 0.75) or (category == "DoS" and anomaly_score >= 0.85):
                severity = "Critical"
            elif confidence >= 0.75 or anomaly_score >= 0.60:
                severity = "High"
            else:
                severity = "Medium"
        elif anomaly_score >= 0.65:
            severity = "Low"
        else:
            severity = "Low"
        event_id = str(event.get("event_id") or f"EVT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')[:17]}")
        status = "Suspicious" if prediction == "Suspicious" else ("Anomalous" if anomaly_score >= 0.65 else "Normal")
        reason = (
            f"Random Forest predicted {prediction} with {confidence:.1%} confidence; category model suggests {category}."
            + (f" Isolation Forest anomaly score is {anomaly_score:.2f}." if anomaly_score >= .65 else "")
        )
        action = {
            "Critical": "Escalate for analyst review; correlate with other telemetry before response.",
            "High": "Investigate the source and related events; validate against known maintenance activity.",
            "Medium": "Review the event context and monitor for recurrence.",
            "Low": "Keep for baseline tracking; no automated response is taken.",
        }[severity]
        return {
            "event_id": event_id,
            "timestamp": str(event.get("timestamp") or datetime.now(timezone.utc).isoformat()),
            "prediction": prediction,
            "status": status,
            "threat_category": category if prediction == "Suspicious" else ("Anomaly" if status == "Anomalous" else "Normal"),
            "severity": severity,
            "model_confidence": round(confidence, 4),
            "anomaly_score": round(anomaly_score, 4),
            "anomaly_flag": bool(anomaly_label == -1),
            "raw_anomaly_decision": round(raw_decision, 6),
            "detection_source": "Random Forest + Isolation Forest",
            "reason": reason,
            "recommended_action": action,
            "source_type": str(event.get("source_type", "NSL-KDD feature record")),
            "features": valid,
        }


_ENGINE: DetectionEngine | None = None


def get_engine() -> DetectionEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = DetectionEngine()
    return _ENGINE


def reload_engine() -> DetectionEngine:
    global _ENGINE
    _ENGINE = DetectionEngine()
    return _ENGINE
