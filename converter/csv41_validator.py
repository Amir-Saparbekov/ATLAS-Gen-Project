from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import joblib
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"


def load_feature_names() -> List[str]:
    return list(joblib.load(FEATURE_NAMES_PATH))


def validate_csv_columns(df: pd.DataFrame, feature_names: List[str]) -> None:
    missing = [col for col in feature_names if col not in df.columns]
    extra = [col for col in df.columns if col not in feature_names]

    if missing:
        raise ValueError(f"В CSV не хватает обязательных колонок: {missing}")

    if extra:
        print(f"[WARN] Лишние колонки будут проигнорированы: {extra}")


def load_and_prepare_csv(csv_path: str | Path) -> List[Dict[str, float]]:
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV файл не найден: {csv_path}")

    feature_names = load_feature_names()
    df = pd.read_csv(csv_path)

    validate_csv_columns(df, feature_names)

    df = df[feature_names].copy()

    for col in feature_names:
        df[col] = pd.to_numeric(df[col], errors="raise")

    records: List[Dict[str, float]] = []
    for _, row in df.iterrows():
        record = {col: float(row[col]) for col in feature_names}
        records.append(record)

    return records


if __name__ == "__main__":
    sample_path = PROJECT_ROOT / "demo_samples_csv" / "sample.csv"
    records = load_and_prepare_csv(sample_path)
    print(f"[OK] Загружено записей: {len(records)}")
    if records:
        print("[OK] Первая запись:")
        print(records[0])