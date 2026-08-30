from __future__ import annotations

import json
from pathlib import Path
from typing import List

import joblib
import numpy as np
import requests


# Поменяй путь, если твоя старая рабочая копия называется иначе.
OLD_ROOT = Path(r"C:\Users\capar\Desktop\ATLAS-Gen")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "demo_samples"
FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"

API_URL = "http://127.0.0.1:8000/predict_flow"


def find_first_existing(paths: List[Path], label: str) -> Path:
    for p in paths:
        if p.exists():
            return p
    raise FileNotFoundError(f"Не найден {label}. Проверены пути: {paths}")


def extract_predicted_class(response_json: dict) -> str:
    ml = response_json.get("ml_prediction", {})
    is_attack = ml.get("is_attack", False)
    attack_class = ml.get("attack_class")

    if not is_attack:
        return "Benign"
    return attack_class or "UNKNOWN"


def main() -> None:
    # Ищем источники в старой рабочей копии
    x_test_path = find_first_existing(
        [
            OLD_ROOT / "ml_models" / "nfuq_multiclass" / "X_test.npy",
            OLD_ROOT / "ml_models" / "nfuq_compare" / "X_test.npy",
        ],
        "OLD X_test.npy",
    )

    y_test_path = find_first_existing(
        [
            OLD_ROOT / "ml_models" / "nfuq_multiclass" / "y_test.npy",
            OLD_ROOT / "ml_models" / "nfuq_compare" / "y_test.npy",
        ],
        "OLD y_test.npy",
    )

    old_encoder_path = find_first_existing(
        [
            OLD_ROOT / "ml_models" / "nfuq_multiclass" / "attack_encoder.pkl",
            OLD_ROOT / "ml_models" / "nfuq_compare" / "attack_encoder.pkl",
            OLD_ROOT / "ml_models" / "final_decision_tree" / "attack_encoder.joblib",
        ],
        "OLD attack_encoder",
    )

    X_test = np.load(x_test_path)
    y_test = np.load(y_test_path)
    old_encoder = joblib.load(old_encoder_path)
    feature_names: List[str] = joblib.load(FEATURE_NAMES_PATH)

    decoded_labels = old_encoder.inverse_transform(y_test)
    scanning_indices = np.where(decoded_labels == "scanning")[0]

    if len(scanning_indices) == 0:
        raise RuntimeError("В старой копии не найдено ни одного scanning-кандидата")

    print(f"[INFO] Найдено scanning-кандидатов в core: {len(scanning_indices)}")

    for pos, idx in enumerate(scanning_indices, start=1):
        vector = X_test[idx].tolist()

        resp = requests.post(API_URL, json={"features": vector}, timeout=180)
        if resp.status_code != 200:
            print(f"[SKIP] candidate #{pos}: HTTP {resp.status_code}")
            continue

        response_json = resp.json()
        predicted = extract_predicted_class(response_json)
        print(f"[CHECK] candidate #{pos}: predicted={predicted}")

        if predicted == "scanning":
            feature_dict = {
                str(name): float(value)
                for name, value in zip(feature_names, vector)
            }

            payload = {
                "sample_id": "scanning_01",
                "expected_class": "scanning",
                "description": "Demo sample for scanning behavior",
                "features": feature_dict,
            }

            output_path = DEMO_DIR / "scanning_01.json"
            with output_path.open("w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)

            print(f"[OK] scanning_01.json обновлен кандидатом #{pos}")
            return

    raise RuntimeError("Не удалось найти scanning-кандидата даже в старой рабочей core-копии")


if __name__ == "__main__":
    main()