from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "ml_models" / "final_decision_tree"
OUTPUT_DIR = PROJECT_ROOT / "demo_samples_v2"

MODEL_PATH = MODEL_DIR / "final_decision_tree.joblib"
FEATURE_NAMES_PATH = MODEL_DIR / "feature_names.joblib"
ENCODER_PATH = MODEL_DIR / "attack_encoder.joblib"

DATA_CANDIDATES = [
    PROJECT_ROOT / "ml_models" / "nfuq_multiclass",
    PROJECT_ROOT / "ml_models" / "nfuq_compare",
]


def load_first_existing(filename: str) -> Path:
    checked: List[Path] = []
    for base in DATA_CANDIDATES:
        path = base / filename
        checked.append(path)
        if path.exists():
            return path
    raise FileNotFoundError(f"Не найден файл {filename}. Проверенные пути: {checked}")


def load_numpy_arrays() -> Tuple[np.ndarray, np.ndarray]:
    x_path = load_first_existing("X_test.npy")
    y_path = load_first_existing("y_test.npy")
    x_test = np.load(x_path)
    y_test = np.load(y_path)
    return x_test, y_test


def sanitize_class_name(class_name: str) -> str:
    return class_name.lower().replace(" ", "").replace("/", "_")


def save_json(path: Path, data: Any) -> None:
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-class", type=int, default=3, help="Сколько разных sample собрать на каждый класс")
    args = parser.parse_args()

    if args.per_class < 1:
        raise ValueError("--per-class должен быть >= 1")

    model = joblib.load(MODEL_PATH)
    feature_names: List[str] = list(joblib.load(FEATURE_NAMES_PATH))
    encoder = joblib.load(ENCODER_PATH)

    x_test, y_test = load_numpy_arrays()

    num_classes = len(encoder.classes_)

    # фильтруем только валидные метки под текущий 8-классовый encoder
    valid_mask = (y_test >= 0) & (y_test < num_classes)
    x_valid = x_test[valid_mask]
    y_valid = y_test[valid_mask].astype(int)

    expected_classes = encoder.inverse_transform(y_valid)
    predicted_idx = model.predict(x_valid).astype(int)
    predicted_classes = encoder.inverse_transform(predicted_idx)
    predicted_proba = model.predict_proba(x_valid)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    manifest: List[Dict[str, Any]] = []
    summary: List[Dict[str, Any]] = []

    for class_name in encoder.classes_:
        good_indices = np.where(
            (expected_classes == class_name) & (predicted_classes == class_name)
        )[0]

        if len(good_indices) < args.per_class:
            raise RuntimeError(
                f"Для класса '{class_name}' найдено только {len(good_indices)} корректно предсказанных sample, "
                f"а нужно минимум {args.per_class}."
            )

        class_idx = int(np.where(encoder.classes_ == class_name)[0][0])
        confidences = predicted_proba[good_indices, class_idx]
        order = np.argsort(confidences)[::-1]
        selected = good_indices[order[: args.per_class]]

        safe_name = sanitize_class_name(str(class_name))

        for rank, idx in enumerate(selected, start=1):
            features = {
                feature_names[i]: float(x_valid[idx][i])
                for i in range(len(feature_names))
            }

            sample_id = f"{safe_name}_v2_{rank:02d}"
            filename = f"{sample_id}.json"
            output_path = OUTPUT_DIR / filename

            sample_payload = {
                "sample_id": sample_id,
                "expected_class": str(class_name),
                "predicted_class": str(predicted_classes[idx]),
                "prediction_confidence": float(predicted_proba[idx, class_idx]),
                "source_index_in_x_test": int(idx),
                "features": features,
            }

            save_json(output_path, sample_payload)

            manifest.append(
                {
                    "sample_id": sample_id,
                    "filename": filename,
                    "expected_class": str(class_name),
                    "description": f"Validation Pack v2 sample for class {class_name}",
                }
            )

            summary.append(
                {
                    "sample_id": sample_id,
                    "expected_class": str(class_name),
                    "predicted_class": str(predicted_classes[idx]),
                    "prediction_confidence": float(predicted_proba[idx, class_idx]),
                    "source_index_in_x_test": int(idx),
                }
            )

        print(f"[OK] {class_name}: selected {args.per_class} different sample(s)")

    save_json(OUTPUT_DIR / "manifest.json", manifest)
    save_json(OUTPUT_DIR / "summary.json", summary)

    print(f"\n[OK] Validation Pack v2 saved to: {OUTPUT_DIR}")
    print(f"[OK] Total samples: {len(manifest)}")
    print(f"[OK] Manifest: {OUTPUT_DIR / 'manifest.json'}")
    print(f"[OK] Summary: {OUTPUT_DIR / 'summary.json'}")


if __name__ == "__main__":
    main()