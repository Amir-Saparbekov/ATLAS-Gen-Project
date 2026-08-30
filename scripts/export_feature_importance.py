from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "ml_models" / "final_decision_tree"

MODEL_PATH = MODEL_DIR / "final_decision_tree.joblib"
FEATURE_NAMES_PATH = MODEL_DIR / "feature_names.joblib"

OUTPUT_JSON_PATH = MODEL_DIR / "feature_importance.json"
OUTPUT_CSV_PATH = MODEL_DIR / "feature_importance.csv"


def main() -> None:
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Не найдена модель: {MODEL_PATH}")
    if not FEATURE_NAMES_PATH.exists():
        raise FileNotFoundError(f"Не найден feature_names: {FEATURE_NAMES_PATH}")

    model = joblib.load(MODEL_PATH)
    feature_names = list(joblib.load(FEATURE_NAMES_PATH))

    if not hasattr(model, "feature_importances_"):
        raise ValueError("У модели нет feature_importances_")

    importances = model.feature_importances_

    if len(importances) != len(feature_names):
        raise ValueError(
            f"Несовпадение размеров: importances={len(importances)}, feature_names={len(feature_names)}"
        )

    rows = []
    for feature_name, importance in zip(feature_names, importances):
        rows.append(
            {
                "feature": feature_name,
                "importance": float(importance),
            }
        )

    df = pd.DataFrame(rows).sort_values("importance", ascending=False).reset_index(drop=True)

    with OUTPUT_JSON_PATH.open("w", encoding="utf-8") as f:
        json.dump(df.to_dict(orient="records"), f, ensure_ascii=False, indent=2)

    df.to_csv(OUTPUT_CSV_PATH, index=False, encoding="utf-8")

    print(f"[OK] JSON сохранен: {OUTPUT_JSON_PATH}")
    print(f"[OK] CSV сохранен:  {OUTPUT_CSV_PATH}")
    print("\nTop 10 features:")
    print(df.head(10).to_string(index=False))


if __name__ == "__main__":
    main()