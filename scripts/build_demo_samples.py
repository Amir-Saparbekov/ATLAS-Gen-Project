from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "demo_samples"
TEMP_SOURCE_DIR = PROJECT_ROOT / "temp_demo_source"


TARGET_CLASSES = [
    "Benign",
    "DDoS",
    "DoS",
    "Reconnaissance",
    "scanning",
    "password",
    "Brute Force",
    "Bot",
]

FILENAME_MAP = {
    "Benign": "benign_01.json",
    "DDoS": "ddos_01.json",
    "DoS": "dos_01.json",
    "Reconnaissance": "reconnaissance_01.json",
    "scanning": "scanning_01.json",
    "password": "password_01.json",
    "Brute Force": "bruteforce_01.json",
    "Bot": "bot_01.json",
}

DESCRIPTION_MAP = {
    "Benign": "Baseline benign flow sample",
    "DDoS": "Demo sample for DDoS behavior",
    "DoS": "Demo sample for DoS behavior",
    "Reconnaissance": "Demo sample for reconnaissance behavior",
    "scanning": "Demo sample for scanning behavior",
    "password": "Demo sample for password attack behavior",
    "Brute Force": "Demo sample for brute force behavior",
    "Bot": "Demo sample for bot-like traffic behavior",
}


def to_python_scalar(value):
    if isinstance(value, np.generic):
        return value.item()
    return value


def build_manifest(samples: List[Dict]) -> None:
    manifest_path = DEMO_DIR / "manifest.json"
    with manifest_path.open("w", encoding="utf-8") as f:
        json.dump(samples, f, ensure_ascii=False, indent=2)


def ensure_file(path: Path, kind: str) -> Path:
    if not path.exists():
        raise FileNotFoundError(f"Не найден файл для {kind}: {path}")
    return path


def main() -> None:
    DEMO_DIR.mkdir(parents=True, exist_ok=True)

    x_test_path = ensure_file(TEMP_SOURCE_DIR / "X_test.npy", "X_test")
    y_test_path = ensure_file(TEMP_SOURCE_DIR / "y_test.npy", "y_test")

    feature_names_path = ensure_file(
        PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib",
        "feature_names.joblib",
    )
    encoder_path = ensure_file(
        PROJECT_ROOT / "ml_models" / "final_decision_tree" / "attack_encoder.joblib",
        "attack_encoder.joblib",
    )

    X_test = np.load(x_test_path)
    y_test = np.load(y_test_path)
    feature_names = joblib.load(feature_names_path)
    encoder = joblib.load(encoder_path)

    if len(feature_names) != X_test.shape[1]:
        raise ValueError(
            f"Число признаков не совпадает: feature_names={len(feature_names)}, X_test.shape[1]={X_test.shape[1]}"
        )

    # Берем только те строки, чьи числовые метки допустимы для текущего финального encoder.
    valid_numeric_labels = set(range(len(encoder.classes_)))
    valid_mask = np.isin(y_test, list(valid_numeric_labels))

    X_valid = X_test[valid_mask]
    y_valid = y_test[valid_mask]

    if len(y_valid) == 0:
        raise ValueError("После фильтрации не осталось ни одной строки с валидными метками.")

    decoded_labels = encoder.inverse_transform(y_valid)
    available_classes = set(decoded_labels.tolist())

    missing_classes = [cls for cls in TARGET_CLASSES if cls not in available_classes]
    if missing_classes:
        raise ValueError(
            f"После фильтрации не найдены нужные классы: {missing_classes}. "
            f"Доступные классы: {sorted(available_classes)}"
        )

    manifest_items: List[Dict] = []

    for target_class in TARGET_CLASSES:
        indices = np.where(decoded_labels == target_class)[0]
        if len(indices) == 0:
            raise ValueError(f"Не найден sample для класса {target_class}")

        idx = int(indices[0])
        vector = X_valid[idx]

        features = {
            str(feature_name): to_python_scalar(value)
            for feature_name, value in zip(feature_names, vector)
        }

        filename = FILENAME_MAP[target_class]
        sample_id = filename.replace(".json", "")

        payload = {
            "sample_id": sample_id,
            "expected_class": target_class,
            "description": DESCRIPTION_MAP[target_class],
            "features": features,
        }

        output_path = DEMO_DIR / filename
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)

        manifest_items.append(
            {
                "sample_id": sample_id,
                "filename": filename,
                "expected_class": target_class,
                "description": DESCRIPTION_MAP[target_class],
            }
        )

        print(f"[OK] Создан sample: {output_path.name} (class={target_class})")

    build_manifest(manifest_items)
    print("\n[OK] Обновлен manifest.json")
    print(f"[OK] Demo samples сохранены в: {DEMO_DIR}")


if __name__ == "__main__":
    main()