"""Train and evaluate the supervised and anomaly models used by the app."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from src.data.nsl_kdd import (
    CATEGORICAL_FEATURES, FEATURE_NAMES, NUMERIC_FEATURES, dataset_summary,
    load_splits, model_features,
)

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data" / "raw"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "outputs" / "reports"
GRAPH_DIR = ROOT / "outputs" / "graphs"


def build_preprocessor() -> ColumnTransformer:
    numeric = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])
    categorical = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=True)),
    ])
    return ColumnTransformer([
        ("numeric", numeric, NUMERIC_FEATURES),
        ("categorical", categorical, CATEGORICAL_FEATURES),
    ])


def _metric_block(y_true, pred, prob, labels: list[str]) -> dict[str, Any]:
    positive = "Suspicious" if "Suspicious" in labels else labels[-1]
    result: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, pred)),
        "precision": float(precision_score(y_true, pred, pos_label=positive, zero_division=0)) if len(labels) == 2 else float(precision_score(y_true, pred, average="weighted", zero_division=0)),
        "recall": float(recall_score(y_true, pred, pos_label=positive, zero_division=0)) if len(labels) == 2 else float(recall_score(y_true, pred, average="weighted", zero_division=0)),
        "f1": float(f1_score(y_true, pred, pos_label=positive, zero_division=0)) if len(labels) == 2 else float(f1_score(y_true, pred, average="weighted", zero_division=0)),
        "confusion_matrix": confusion_matrix(y_true, pred, labels=labels).tolist(),
        "labels": labels,
        "classification_report": classification_report(y_true, pred, labels=labels, output_dict=True, zero_division=0),
    }
    if prob is not None and len(labels) == 2:
        try:
            result["roc_auc"] = float(roc_auc_score((pd.Series(y_true) == positive).astype(int), prob[:, list(labels).index(positive)]))
        except Exception:
            result["roc_auc"] = None
    return result


def _plot_class_distribution(train: pd.DataFrame, test: pd.DataFrame) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.4))
    palette = ["#22d3ee", "#fb7185"]
    for ax, frame, title in zip(axes, [train, test], ["Training split", "Official test split"]):
        counts = frame["attack_category"].value_counts().reindex(["Normal", "DoS", "Probe", "R2L", "U2R", "Other"]).dropna()
        ax.bar(counts.index, counts.values, color=palette + ["#a78bfa", "#fbbf24", "#34d399", "#94a3b8"][:max(0, len(counts)-2)])
        ax.set_title(title, color="#e2e8f0")
        ax.tick_params(axis="x", rotation=28, labelsize=8)
        ax.set_ylabel("Records")
        ax.grid(axis="y", alpha=.18)
    fig.suptitle("NSL-KDD attack-category distribution", color="#e2e8f0", fontsize=14, fontweight="bold")
    fig.patch.set_facecolor("#0b1220")
    for ax in axes:
        ax.set_facecolor("#111b2e")
        ax.tick_params(colors="#94a3b8")
        for spine in ax.spines.values(): spine.set_visible(False)
        ax.yaxis.label.set_color("#94a3b8")
        ax.title.set_color("#e2e8f0")
    fig.tight_layout()
    fig.savefig(GRAPH_DIR / "class_distribution.png", dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)


def _plot_confusion(matrix: list[list[int]], labels: list[str]) -> None:
    fig, ax = plt.subplots(figsize=(5.2, 4.4))
    fig.patch.set_facecolor("#0b1220")
    ax.set_facecolor("#111b2e")
    sns.heatmap(matrix, annot=True, fmt="d", cmap="mako", cbar=False, xticklabels=labels, yticklabels=labels, ax=ax)
    ax.set_title("Random Forest confusion matrix", color="#e2e8f0", pad=12, fontweight="bold")
    ax.set_xlabel("Predicted", color="#94a3b8")
    ax.set_ylabel("Actual", color="#94a3b8")
    ax.tick_params(colors="#94a3b8")
    fig.tight_layout()
    fig.savefig(GRAPH_DIR / "confusion_matrix_rf.png", dpi=170, facecolor=fig.get_facecolor())
    plt.close(fig)


def _plot_comparison(metrics: dict[str, dict]) -> None:
    names = list(metrics)
    vals = np.array([[metrics[n][m] for m in ["precision", "recall", "f1"]] for n in names])
    fig, ax = plt.subplots(figsize=(8, 4.5))
    fig.patch.set_facecolor("#0b1220")
    ax.set_facecolor("#111b2e")
    x = np.arange(3); width = .35
    for i, name in enumerate(names):
        ax.bar(x + (i - (len(names)-1)/2)*width, vals[i], width, label=name, color=["#22d3ee", "#a78bfa"][i % 2])
    ax.set_xticks(x, ["Precision", "Recall", "F1-score"])
    ax.set_ylim(0, 1.05)
    ax.set_title("Model comparison on official NSL-KDD test split", color="#e2e8f0", fontweight="bold")
    ax.tick_params(colors="#94a3b8")
    ax.grid(axis="y", alpha=.18)
    ax.legend(frameon=False, labelcolor="#cbd5e1")
    for spine in ax.spines.values(): spine.set_visible(False)
    fig.tight_layout()
    fig.savefig(GRAPH_DIR / "model_comparison.png", dpi=170, facecolor=fig.get_facecolor())
    plt.close(fig)


def _plot_importance(model, preprocessor) -> list[dict]:
    names = list(preprocessor.get_feature_names_out())
    imp = model.feature_importances_
    order = np.argsort(imp)[-15:][::-1]
    top = [{"feature": names[i].replace("numeric__", "").replace("categorical__", ""), "importance": float(imp[i])} for i in order]
    fig, ax = plt.subplots(figsize=(8, 5.2))
    fig.patch.set_facecolor("#0b1220")
    ax.set_facecolor("#111b2e")
    rev = list(reversed(top))
    ax.barh([x["feature"][:28] for x in rev], [x["importance"] for x in rev], color="#22d3ee")
    ax.set_title("Top Random Forest feature importances", color="#e2e8f0", fontweight="bold")
    ax.tick_params(colors="#94a3b8", labelsize=8)
    ax.grid(axis="x", alpha=.16)
    for spine in ax.spines.values(): spine.set_visible(False)
    fig.tight_layout()
    fig.savefig(GRAPH_DIR / "feature_importance.png", dpi=170, facecolor=fig.get_facecolor())
    plt.close(fig)
    return top


def train_all(force: bool = False) -> dict:
    MODEL_DIR.mkdir(parents=True, exist_ok=True); REPORT_DIR.mkdir(parents=True, exist_ok=True); GRAPH_DIR.mkdir(parents=True, exist_ok=True)
    train, test = load_splits(DATA_DIR)
    X_train, X_test = model_features(train), model_features(test)
    y_train, y_test = train["binary_label"], test["binary_label"]
    preprocessor = build_preprocessor()
    Xtr = preprocessor.fit_transform(X_train)
    Xte = preprocessor.transform(X_test)

    rf = RandomForestClassifier(n_estimators=90, max_depth=None, min_samples_leaf=1, class_weight="balanced_subsample", random_state=42, n_jobs=-1)
    logreg = LogisticRegression(max_iter=240, class_weight="balanced", solver="liblinear", random_state=42)
    rf.fit(Xtr, y_train); logreg.fit(Xtr, y_train)
    rf_pred, rf_prob = rf.predict(Xte), rf.predict_proba(Xte)
    lr_pred, lr_prob = logreg.predict(Xte), logreg.predict_proba(Xte)
    metrics = {
        "Random Forest": _metric_block(y_test, rf_pred, rf_prob, ["Normal", "Suspicious"]),
        "Logistic Regression": _metric_block(y_test, lr_pred, lr_prob, ["Normal", "Suspicious"]),
    }

    # A second, transparent classifier supports the dashboard's broader category view.
    y_cat_train = train["attack_category"]
    y_cat_test = test["attack_category"]
    cat_model = RandomForestClassifier(n_estimators=80, class_weight="balanced_subsample", random_state=42, n_jobs=-1)
    cat_model.fit(Xtr, y_cat_train)
    cat_pred = cat_model.predict(Xte)
    category_metrics = _metric_block(y_cat_test, cat_pred, None, ["Normal", "DoS", "Probe", "R2L", "U2R", "Other"])

    # Isolation Forest is fit only on normal training records.
    normal_idx = np.flatnonzero(y_train.to_numpy() == "Normal")
    rng = np.random.default_rng(42)
    sample_idx = rng.choice(normal_idx, size=min(12000, len(normal_idx)), replace=False)
    normal_matrix = Xtr[sample_idx]
    if hasattr(normal_matrix, "toarray"):
        normal_matrix = normal_matrix.toarray()
    iso = IsolationForest(n_estimators=100, contamination=0.08, random_state=42, n_jobs=-1)
    iso.fit(normal_matrix)
    normal_decisions = iso.decision_function(normal_matrix)
    q05, q95 = float(np.quantile(normal_decisions, .05)), float(np.quantile(normal_decisions, .95))
    anomaly_pred = iso.predict(Xte[: min(5000, Xte.shape[0])].toarray() if hasattr(Xte, "toarray") else Xte[:5000])

    joblib.dump(preprocessor, MODEL_DIR / "preprocessor.joblib", compress=3)
    joblib.dump(rf, MODEL_DIR / "random_forest_binary.joblib", compress=3)
    joblib.dump(logreg, MODEL_DIR / "logistic_regression_binary.joblib", compress=3)
    joblib.dump(cat_model, MODEL_DIR / "random_forest_category.joblib", compress=3)
    joblib.dump(iso, MODEL_DIR / "isolation_forest.joblib", compress=3)
    metadata = {
        "model_version": "1.0.0",
        "trained_at_utc": pd.Timestamp.utcnow().isoformat(),
        "dataset": "NSL-KDD",
        "dataset_source": "Canadian Institute for Cybersecurity, University of New Brunswick; mirrored at github.com/defcom17/NSL_KDD for reproducible download",
        "feature_names": FEATURE_NAMES,
        "categorical_features": CATEGORICAL_FEATURES,
        "numeric_features": NUMERIC_FEATURES,
        "training_rows": int(len(train)), "test_rows": int(len(test)),
        "preprocessing": "median imputation + StandardScaler for numeric features; most-frequent imputation + OneHotEncoder(handle_unknown=ignore) for categorical features; fit on KDDTrain+ only",
        "risk_policy": "Demo triage policy: suspicious classification with high model confidence or elevated anomaly score is High; combined extreme signals can be Critical. This is not an incident verdict.",
        "isolation_normal_decision_q05": q05, "isolation_normal_decision_q95": q95,
        "metrics": metrics, "category_metrics": category_metrics,
        "feature_importance": _plot_importance(rf, preprocessor),
        "class_distribution": dataset_summary(train, "KDDTrain+", "NSL-KDD") ["attack_categories"],
    }
    (MODEL_DIR / "metadata.json").write_text(json.dumps(metadata, indent=2, default=str), encoding="utf-8")
    report = {
        "dataset": {"train": dataset_summary(train, "KDDTrain+", metadata["dataset_source"]), "test": dataset_summary(test, "KDDTest+", metadata["dataset_source"])},
        "models": metrics,
        "category_model": category_metrics,
        "anomaly": {"algorithm": "Isolation Forest", "fit_rows": int(len(sample_idx)), "test_sample_rows": int(len(anomaly_pred)), "predicted_anomalies_in_test_sample": int((anomaly_pred == -1).sum()), "decision_quantiles_on_normal_fit": {"q05": q05, "q95": q95}},
        "limitations": ["NSL-KDD is an older benchmark and is not a live enterprise feed.", "The official test split includes attack families that may not appear in training; scores should be read with that context.", "Model outputs prioritize investigation and are not proof of malicious intent."],
    }
    (REPORT_DIR / "model_evaluation.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    (REPORT_DIR / "dataset_summary.json").write_text(json.dumps(report["dataset"], indent=2), encoding="utf-8")
    cm = metrics["Random Forest"]["confusion_matrix"]
    _plot_confusion(cm, ["Normal", "Suspicious"])
    _plot_class_distribution(train, test)
    _plot_comparison(metrics)
    # Store a compact, honest preview for the UI instead of duplicating the full processed benchmark.
    preview = pd.concat([train.head(100), test.head(100)], ignore_index=True)
    preview.to_csv(ROOT / "data" / "processed" / "nsl_kdd_preview.csv", index=False)
    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Train the project models on NSL-KDD")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    result = train_all(force=args.force)
    print(json.dumps({"status": "ok", "models": list(result["models"]), "random_forest": result["models"]["Random Forest"]}, indent=2))
