"""Train the 15-feature Random Forest pipeline and store real holdout metrics.

Usage:
    python phishprobe/train_model.py
"""
from __future__ import annotations

import json
import pickle
from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MinMaxScaler

try:
    from phishprobe.features import FEATURE_LABELS, MODEL_FEATURE_NAMES
except ModuleNotFoundError:  # running as a script: python phishprobe/train_model.py
    from features import FEATURE_LABELS, MODEL_FEATURE_NAMES

ROOT = Path(__file__).resolve().parent
DATASET_PATH = ROOT / "data" / "dataset_2.csv"
MODEL_DIR = ROOT / "model"
MODEL_PATH = MODEL_DIR / "model.pkl"
METRICS_PATH = MODEL_DIR / "metrics.json"


def train_model(dataset_path: Path = DATASET_PATH, model_path: Path = MODEL_PATH) -> dict:
    data = pd.read_csv(dataset_path)
    missing = [column for column in (*MODEL_FEATURE_NAMES, "Label") if column not in data]
    if missing:
        raise ValueError(f"Training dataset is missing columns: {missing}")

    features = data.loc[:, MODEL_FEATURE_NAMES]
    labels = data["Label"]
    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42
    )

    model = Pipeline(
        [
            ("scaler", MinMaxScaler()),
            ("classifier", RandomForestClassifier(n_estimators=100, random_state=42)),
        ]
    )
    model.fit(x_train, y_train)

    predictions = model.predict(x_test)
    classifier = model.named_steps["classifier"]
    class_counts = labels.value_counts().reindex([0, 1], fill_value=0)
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1": float(f1_score(y_test, predictions, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=[0, 1]).tolist(),
        "class_counts": [int(class_counts.loc[0]), int(class_counts.loc[1])],
        "test_size": int(len(y_test)),
        "train_size": int(len(y_train)),
        "feature_importance": [
            {"feature": name, "label": FEATURE_LABELS[name], "importance": float(value)}
            for name, value in zip(
                MODEL_FEATURE_NAMES, classifier.feature_importances_
            )
        ],
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    with model_path.open("wb") as model_file:
        pickle.dump(model, model_file, protocol=pickle.HIGHEST_PROTOCOL)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    result = train_model()
    print(f"Saved pipeline to {MODEL_PATH}")
    print(f"Metrics written to {METRICS_PATH}")
    print(
        "Holdout: accuracy={accuracy:.4f} precision={precision:.4f} "
        "recall={recall:.4f} f1={f1:.4f} (n={test_size})".format(**result)
    )
