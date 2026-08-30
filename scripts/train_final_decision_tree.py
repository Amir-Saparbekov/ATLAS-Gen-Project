from __future__ import annotations

from pathlib import Path
from collections import Counter
import json
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    classification_report,
    confusion_matrix,
)

# =========================
# CONFIG
# =========================
PROJECT_ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = PROJECT_ROOT / "data" / "NF-UQ-NIDS-v2.csv"
OUTPUT_DIR = PROJECT_ROOT / "ml_models" / "final_decision_tree"

CHUNK_SIZE = 100_000
RANDOM_STATE = 42
TEST_SIZE = 0.2

ALLOWED_CLASSES = [
    "Benign",
    "DDoS",
    "DoS",
    "scanning",
    "Reconnaissance",
    "password",
    "Bot",
    "Brute Force",
]

MAX_SAMPLES_PER_CLASS = {
    "Benign": 500_000,
    "DDoS": 500_000,
    "DoS": 500_000,
    "scanning": 500_000,
    "Reconnaissance": 500_000,
    "password": 500_000,
    "Bot": None,          # взять все доступное
    "Brute Force": None,  # взять все доступное
}

DROP_COLUMNS = [
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
    "Dataset",
    "Label",
]

TARGET_COLUMN = "Attack"


def clean_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.select_dtypes(include=[np.number]).copy()
    df = df.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    df = df.clip(-1e12, 1e12)
    return df


def to_json_safe(obj):
    if isinstance(obj, dict):
        return {str(k): to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [to_json_safe(v) for v in obj]
    if isinstance(obj, tuple):
        return [to_json_safe(v) for v in obj]
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return obj


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"Dataset not found: {INPUT_FILE}")

    rng = np.random.default_rng(RANDOM_STATE)
    selected_parts = []
    collected = Counter()

    print(f"[INFO] Reading dataset in chunks from: {INPUT_FILE}")
    print(f"[INFO] Allowed classes: {ALLOWED_CLASSES}")
    print(f"[INFO] Sampling policy: {MAX_SAMPLES_PER_CLASS}")

    chunk_idx = 0
    for chunk in pd.read_csv(INPUT_FILE, chunksize=CHUNK_SIZE, low_memory=False):
        chunk_idx += 1

        chunk = chunk[chunk[TARGET_COLUMN].isin(ALLOWED_CLASSES)].copy()
        if chunk.empty:
            continue

        cols_to_drop = [c for c in DROP_COLUMNS if c in chunk.columns]
        chunk.drop(columns=cols_to_drop, inplace=True, errors="ignore")

        y_chunk = chunk[TARGET_COLUMN].copy()
        X_chunk = clean_features(chunk.drop(columns=[TARGET_COLUMN]))

        prepared = X_chunk.copy()
        prepared[TARGET_COLUMN] = y_chunk.values

        chunk_selected = []

        for cls in ALLOWED_CLASSES:
            cls_df = prepared[prepared[TARGET_COLUMN] == cls]
            if cls_df.empty:
                continue

            limit = MAX_SAMPLES_PER_CLASS[cls]

            if limit is None:
                chunk_selected.append(cls_df)
                collected[cls] += len(cls_df)
                continue

            remaining = limit - collected[cls]
            if remaining <= 0:
                continue

            if len(cls_df) > remaining:
                take_idx = rng.choice(len(cls_df), size=remaining, replace=False)
                cls_df = cls_df.iloc[take_idx]

            chunk_selected.append(cls_df)
            collected[cls] += len(cls_df)

        if chunk_selected:
            selected_parts.append(pd.concat(chunk_selected, ignore_index=True))

        if chunk_idx % 20 == 0:
            print(f"[INFO] Processed chunks: {chunk_idx}")
            print(f"[INFO] Collected so far: {dict(collected)}")

    if not selected_parts:
        raise ValueError("No data selected after filtering.")

    df = pd.concat(selected_parts, ignore_index=True)

    print(f"[INFO] Final dataset shape: {df.shape}")
    print("[INFO] Final class distribution:")
    print(df[TARGET_COLUMN].value_counts())

    y_raw = df[TARGET_COLUMN].copy()
    X = df.drop(columns=[TARGET_COLUMN])

    feature_names = list(X.columns)
    print(f"[INFO] Number of features: {len(feature_names)}")

    encoder = LabelEncoder()
    y = encoder.fit_transform(y_raw)

    print("[INFO] Encoded classes:")
    for i, cls in enumerate(encoder.classes_):
        print(f"  {i}: {cls}")

    X_train, X_test, y_train, y_test = train_test_split(
        X.values,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print(f"[INFO] Train shape: {X_train.shape}")
    print(f"[INFO] Test shape: {X_test.shape}")

    model = DecisionTreeClassifier(random_state=RANDOM_STATE)

    print("[INFO] Training final Decision Tree...")
    start_train = time.perf_counter()
    model.fit(X_train, y_train)
    train_time = time.perf_counter() - start_train

    print("[INFO] Evaluating on holdout...")
    start_pred = time.perf_counter()
    y_pred = model.predict(X_test)
    predict_time = time.perf_counter() - start_pred

    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "macro_f1": f1_score(y_test, y_pred, average="macro"),
        "weighted_f1": f1_score(y_test, y_pred, average="weighted"),
        "macro_precision": precision_score(y_test, y_pred, average="macro", zero_division=0),
        "macro_recall": recall_score(y_test, y_pred, average="macro", zero_division=0),
        "train_time_sec": train_time,
        "predict_time_sec": predict_time,
    }

    report = classification_report(
        y_test,
        y_pred,
        target_names=list(encoder.classes_),
        output_dict=True,
        zero_division=0,
    )

    report_text = classification_report(
        y_test,
        y_pred,
        target_names=list(encoder.classes_),
        zero_division=0,
    )

    cm = confusion_matrix(y_test, y_pred)
    cm_df = pd.DataFrame(
        cm,
        index=list(encoder.classes_),
        columns=list(encoder.classes_)
    )

    # =========================
    # SAVE ARTIFACTS
    # =========================
    joblib.dump(model, OUTPUT_DIR / "final_decision_tree.joblib")
    joblib.dump(encoder, OUTPUT_DIR / "attack_encoder.joblib")
    joblib.dump(feature_names, OUTPUT_DIR / "feature_names.joblib")

    with open(OUTPUT_DIR / "final_training_meta.json", "w", encoding="utf-8") as f:
        json.dump(
            to_json_safe({
                "input_file": str(INPUT_FILE),
                "allowed_classes": ALLOWED_CLASSES,
                "sampling_policy": MAX_SAMPLES_PER_CLASS,
                "random_state": RANDOM_STATE,
                "test_size": TEST_SIZE,
                "n_features": len(feature_names),
                "class_distribution": dict(df[TARGET_COLUMN].value_counts()),
                "train_shape": list(X_train.shape),
                "test_shape": list(X_test.shape),
            }),
            f,
            ensure_ascii=False,
            indent=2,
        )

    with open(OUTPUT_DIR / "final_holdout_metrics.json", "w", encoding="utf-8") as f:
        json.dump(to_json_safe(metrics), f, ensure_ascii=False, indent=2)

    with open(OUTPUT_DIR / "final_holdout_report.json", "w", encoding="utf-8") as f:
        json.dump(to_json_safe(report), f, ensure_ascii=False, indent=2)

    with open(OUTPUT_DIR / "final_holdout_report.txt", "w", encoding="utf-8") as f:
        f.write(report_text)

    cm_df.to_csv(OUTPUT_DIR / "final_confusion_matrix.csv", encoding="utf-8-sig")

    with open(OUTPUT_DIR / "final_confusion_matrix.txt", "w", encoding="utf-8") as f:
        f.write("Confusion matrix (rows=true, cols=pred):\n")
        f.write(cm_df.to_string())

    print("[INFO] Final model and artifacts saved to:", OUTPUT_DIR)
    print("[INFO] Holdout metrics:")
    for k, v in metrics.items():
        print(f"  {k}: {v:.6f}" if isinstance(v, float) else f"  {k}: {v}")

    print("\n[INFO] Classification report:")
    print(report_text)

    print("\n[INFO] Confusion matrix:")
    print(cm_df.to_string())


if __name__ == "__main__":
    main()