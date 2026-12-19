"""Safe, local-only virtual cybersecurity scenarios.

No packets are sent and no real credentials or networks are touched. Network
scenario records come from the offline NSL-KDD benchmark or are clearly marked
as synthetic variations for demonstration.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import pandas as pd

from src.data.nsl_kdd import ALL_COLUMNS, FEATURE_NAMES, attack_category, clean_frame
from src.detection.engine import DetectionEngine

ROOT = Path(__file__).resolve().parents[2]


# Keep only compact, stratified samples in memory. The raw NSL-KDD training file
# is large enough that loading the full DataFrame alongside the model can exceed
# the Render Free instance's 512 MiB memory limit.
_SAMPLE_CACHE: dict[str, pd.DataFrame] = {}


def _base_rows(category: str, max_rows: int = 2000) -> pd.DataFrame:
    """Stream the benchmark and retain a bounded sample for one traffic class."""
    cached = _SAMPLE_CACHE.get(category)
    if cached is not None:
        return cached

    path = ROOT / "data" / "raw" / "KDDTrain+.txt"
    if not path.exists():
        raise FileNotFoundError(f"NSL-KDD training file not found: {path}")

    reservoir = pd.DataFrame()
    for chunk_index, raw_chunk in enumerate(
        pd.read_csv(path, header=None, names=ALL_COLUMNS, chunksize=8192)
    ):
        raw_chunk["attack_category"] = raw_chunk["label"].map(attack_category)
        matching = raw_chunk.loc[raw_chunk["attack_category"].eq(category)]
        if matching.empty:
            continue

        # Cap each incoming batch before combining it with the existing sample.
        if len(matching) > max_rows:
            matching = matching.sample(n=max_rows, random_state=17 + chunk_index)
        reservoir = (
            matching.copy()
            if reservoir.empty
            else pd.concat((reservoir, matching), ignore_index=True)
        )
        if len(reservoir) > max_rows:
            reservoir = reservoir.sample(
                n=max_rows, random_state=101 + chunk_index
            ).reset_index(drop=True)

    if reservoir.empty:
        raise ValueError(f"No NSL-KDD records found for category: {category}")

    sample = clean_frame(reservoir).reset_index(drop=True)
    if sample.empty:
        raise ValueError(f"No usable NSL-KDD records found for category: {category}")
    _SAMPLE_CACHE[category] = sample
    return sample


def _as_event(row: pd.Series, event_id: str, source_type: str) -> dict[str, Any]:
    event = {k: row[k] for k in FEATURE_NAMES}
    event["event_id"] = event_id
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    event["source_type"] = source_type
    return event


def network_events(scenario: str, count: int = 8) -> tuple[list[dict[str, Any]], str, bool]:
    category = {
        "normal": "Normal",
        "dos": "DoS",
        "probe": "Probe",
        "high_frequency": "Normal",
        "anomaly": "Normal",
    }.get(scenario)
    if category is None:
        raise ValueError("Unknown network scenario")
    train = _base_rows(category)
    run_id = uuid4().hex[:10].upper()
    if scenario == "normal":
        pool = train[train["attack_category"] == "Normal"]
        desc = "Normal baseline connections sampled from NSL-KDD normal traffic."
        source = "NSL-KDD labelled benchmark — offline"
        synthetic = False
    elif scenario == "dos":
        pool = train[train["attack_category"] == "DoS"]
        desc = "DoS-like labelled records from the offline NSL-KDD benchmark; no traffic is generated."
        source = "NSL-KDD DoS-labelled records — offline"
        synthetic = False
    elif scenario == "probe":
        pool = train[train["attack_category"] == "Probe"]
        desc = "Probe/scanning-labelled records from the offline NSL-KDD benchmark."
        source = "NSL-KDD Probe-labelled records — offline"
        synthetic = False
    elif scenario == "high_frequency":
        base = train[train["attack_category"] == "Normal"].sample(n=1, random_state=42).iloc[0].copy()
        rows = []
        for i in range(count):
            r = base.copy()
            r["count"] = 250 + i * 11
            r["srv_count"] = 220 + i * 9
            r["dst_host_count"] = 240 + i * 13
            r["dst_host_srv_count"] = 225 + i * 12
            r["same_srv_rate"] = 1.0
            r["dst_host_same_srv_rate"] = 1.0
            rows.append(r)
        pool = pd.DataFrame(rows)
        desc = "Synthetic safe high-frequency request pattern; records exist only in this local demonstration."
        source = "Synthetic safe scenario — no network requests sent"
        synthetic = True
    elif scenario == "anomaly":
        # High-variance normal rows are intentionally used to demonstrate unsupervised scoring.
        pool = train[train["attack_category"] == "Normal"].sample(n=max(count * 3, 24), random_state=7)
        desc = "Normal-labelled records used to show Isolation Forest anomaly scoring; anomaly is not a confirmed attack."
        source = "NSL-KDD normal baseline + Isolation Forest"
        synthetic = False
    else:
        raise ValueError("Unknown network scenario")
    if len(pool) == 0:
        raise ValueError("No records available for scenario")
    if len(pool) >= count:
        selected = pool.sample(n=count, random_state=42)
    else:
        selected = pool.sample(n=count, replace=True, random_state=42)
    events = [_as_event(row, f"SIM-{scenario.upper()}-{run_id}-{i+1:03d}", source) for i, (_, row) in enumerate(selected.iterrows())]
    return events, desc, synthetic


def login_events(count: int = 8) -> tuple[list[dict[str, Any]], str, bool]:
    now = datetime.now(timezone.utc)
    rows = []
    for i in range(count):
        failed = [0, 1, 0, 2, 7, 11, 1, 0][i % 8]
        frequency = [1, 2, 1, 3, 18, 27, 4, 1][i % 8]
        outcome = "denied" if failed >= 4 else "success"
        rows.append({
            "event_id": f"SIM-LOGIN-{uuid4().hex[:10].upper()}-{i+1:03d}", "timestamp": (now - timedelta(minutes=i * 3)).isoformat(),
            "user_id": f"demo-user-{(i % 3) + 1}", "failed_login_count": failed,
            "login_frequency": frequency, "source_category": "synthetic-private-range",
            "outcome": outcome, "source_type": "Synthetic safe login scenario — no passwords collected",
        })
    return rows, "Synthetic login events use anonymized identifiers and a transparent rule: failed_login_count >= 4 or login_frequency >= 12 triggers investigation.", True


def run_scenario(engine: DetectionEngine | None, scenario: str, count: int = 8) -> dict[str, Any]:
    if scenario == "login":
        events, description, synthetic = login_events(count)
        results = []
        for e in events:
            flagged = e["failed_login_count"] >= 4 or e["login_frequency"] >= 12
            results.append({
                **e, "prediction": "Suspicious" if flagged else "Normal",
                "status": "Suspicious" if flagged else "Normal", "threat_category": "Brute-force-like login" if flagged else "Normal login",
                "severity": "High" if flagged else "Low", "model_confidence": None, "anomaly_score": None,
                "anomaly_flag": False, "detection_source": "Documented login-behaviour rule",
                "reason": "Synthetic rule: failed_login_count >= 4 or login_frequency >= 12." if flagged else "Within the demonstration baseline.",
                "recommended_action": "Review account activity and verify the user through approved channels." if flagged else "No action; retain for baseline monitoring.",
            })
        return {"scenario": scenario, "description": description, "synthetic": synthetic, "events": events, "results": results}
    events, description, synthetic = network_events(scenario, count)
    results = [engine.predict(e) for e in events]
    return {"scenario": scenario, "description": description, "synthetic": synthetic, "events": events, "results": results}
