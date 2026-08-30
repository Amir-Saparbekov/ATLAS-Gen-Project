from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import requests


PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMP_SOURCE_DIR = PROJECT_ROOT / "temp_demo_source"
DEMO_DIR = PROJECT_ROOT / "demo_samples"

API_URL = "http://127.0.0.1:8000/predict_flow"

FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"
ENCODER_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "attack_encoder.joblib"


def extract_predicted_class(response_json: Dict[str, Any]) -> str:
    ml = response_json.get("ml_prediction", {})
    is_attack = ml.get("is_attack", False)
    attack_class = ml.get("attack_class")

    if not is_attack:
        return "Benign"
    return attack_class or "UNKNOWN"


def main() -> None:
    x_test_path = TEMP_SOURCE_DIR / "X_test.npy"
    y_test_path = TEMP_SOURCE_DIR / "y_test.npy"

    if not x_test_path.exists() or not y_test_path.exists():
        raise FileNotFoundError("Не найдены temp_demo_source/X_test.npy и/или y_test.npy")

    X_test = np.load(x_test_path)
    y_test = np.load(y_test_path)

    feature_names: List[str] = joblib.load(FEATURE_NAMES_PATH)
    encoder = joblib.load(ENCODER_PATH)

    valid_numeric_labels = set(range(len(encoder.classes_)))
    valid_mask = np.isin(y_test, list(valid_numeric_labels))

    X_valid = X_test[valid_mask]
    y_valid = y_test[valid_mask]
    decoded_labels = encoder.inverse_transform(y_valid)

    scanning_indices = np.where(decoded_labels == "scanning")[0]
    if len(scanning_indices) == 0:
        raise ValueError("После фильтрации не найдено ни одного кандидата для scanning")

    print(f"[INFO] Найдено кандидатов scanning: {len(scanning_indices)}")

    for pos, idx in enumerate(scanning_indices, start=1):
        vector = X_valid[idx]
        features = {str(name): float(value) for name, value in zip(feature_names, vector)}
        ordered_features = [features[name] for name in feature_names]

        resp = requests.post(API_URL, json={"features": ordered_features}, timeout=180)
        if resp.status_code != 200:
            print(f"[SKIP] candidate #{pos}: HTTP {resp.status_code}")
            continue

        response_json = resp.json()
        predicted = extract_predicted_class(response_json)

        print(f"[CHECK] candidate #{pos}: predicted={predicted}")

        if predicted == "scanning":
            payload = {
                "sample_id": "scanning_01",
                "expected_class": "scanning",
                "description": "Demo sample for scanning behavior",
                "features": features,
            }

            output_path = DEMO_DIR / "scanning_01.json"
            with output_path.open("w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)

            print(f"[OK] scanning_01.json обновлен успешным sample-ом (candidate #{pos})")
            return

    raise RuntimeError("Не удалось найти ни одного кандидата, который модель предсказывает как scanning")


if __name__ == "__main__":
    main()