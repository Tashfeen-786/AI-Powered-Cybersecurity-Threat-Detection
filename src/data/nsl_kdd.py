"""NSL-KDD loading, cleaning, label mapping, and dataset summaries.

The application uses the public NSL-KDD benchmark. It is a labelled offline
network-intrusion dataset, not a live network feed. Labels and categories are
kept explicit so that the dashboard never implies a confirmed incident.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

FEATURE_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
ALL_COLUMNS = FEATURE_NAMES + ["label", "difficulty_level"]
CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
NUMERIC_FEATURES = [c for c in FEATURE_NAMES if c not in CATEGORICAL_FEATURES]

DOS_ATTACKS = {
    "back", "land", "neptune", "pod", "smurf", "teardrop", "apache2",
    "udpstorm", "processtable", "mailbomb", "worm",
}
PROBE_ATTACKS = {"ipsweep", "nmap", "satan", "portsweep", "mscan", "saint"}
R2L_ATTACKS = {
    "ftp_write", "guess_passwd", "imap", "multihop", "phf", "spy", "warezclient",
    "warezmaster", "named", "sendmail", "xlock", "xsnoop", "snmpgetattack",
    "snmpguess", "httptunnel",
}
U2R_ATTACKS = {
    "buffer_overflow", "loadmodule", "perl", "rootkit", "ps", "sqlattack", "xterm",
}


def normalise_attack_name(value: object) -> str:
    """Return a clean NSL-KDD attack name without the test-set trailing period."""
    return str(value).strip().lower().rstrip(".")


def attack_category(label: object) -> str:
    name = normalise_attack_name(label)
    if name == "normal":
        return "Normal"
    if name in DOS_ATTACKS:
        return "DoS"
    if name in PROBE_ATTACKS:
        return "Probe"
    if name in R2L_ATTACKS:
        return "R2L"
    if name in U2R_ATTACKS:
        return "U2R"
    return "Other"


def clean_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Apply transparent, repeatable data-quality handling."""
    df = frame.copy()
    df.columns = [str(c).strip().lower() for c in df.columns]
    df = df.replace([np.inf, -np.inf], np.nan)
    for col in NUMERIC_FEATURES:
        if col in df:
            df[col] = pd.to_numeric(df[col], errors="coerce")
    for col in CATEGORICAL_FEATURES:
        if col in df:
            df[col] = df[col].astype("string").str.strip().fillna("unknown")
    if "label" in df:
        df["label"] = df["label"].map(normalise_attack_name)
        df["attack_category"] = df["label"].map(attack_category)
        df["binary_label"] = np.where(df["label"].eq("normal"), "Normal", "Suspicious")
    # The benchmark has no expected nulls, but the pipeline intentionally handles them.
    df = df.drop_duplicates().reset_index(drop=True)
    return df


def load_nsl_kdd(path: str | Path, nrows: int | None = None) -> pd.DataFrame:
    """Load an NSL-KDD TXT split; nrows supports bounded previews."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file not found: {path}")
    raw = pd.read_csv(path, header=None, names=ALL_COLUMNS, nrows=nrows)
    return clean_frame(raw)


def load_splits(data_dir: str | Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    data_dir = Path(data_dir)
    train = load_nsl_kdd(data_dir / "KDDTrain+.txt")
    test = load_nsl_kdd(data_dir / "KDDTest+.txt")
    return train, test


def model_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Return only the 41 feature columns expected by the model."""
    missing = [c for c in FEATURE_NAMES if c not in frame.columns]
    if missing:
        raise ValueError(f"Missing required NSL-KDD features: {', '.join(missing)}")
    return frame[FEATURE_NAMES].copy()


def dataset_summary(frame: pd.DataFrame, name: str, source: str) -> dict:
    missing = frame.isna().sum()
    return {
        "name": name,
        "source": source,
        "records": int(len(frame)),
        "features": len(FEATURE_NAMES),
        "columns": FEATURE_NAMES,
        "duplicate_rows": int(frame.duplicated().sum()),
        "missing_values": int(missing.sum()),
        "missing_by_column": {str(k): int(v) for k, v in missing[missing > 0].items()},
        "label_distribution": {str(k): int(v) for k, v in frame["binary_label"].value_counts().items()},
        "attack_categories": {str(k): int(v) for k, v in frame["attack_category"].value_counts().items()},
        "raw_labels": int(frame["label"].nunique()),
    }


def representative_records(frame: pd.DataFrame, n: int = 10) -> list[dict]:
    cols = FEATURE_NAMES + ["label", "attack_category", "binary_label"]
    return frame[cols].head(n).replace({np.nan: None}).to_dict(orient="records")
