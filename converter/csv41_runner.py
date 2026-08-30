from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import pandas as pd
import requests


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"
API_URL = "http://127.0.0.1:8000/predict_flow"

OPTIONAL_CONTEXT_COLUMNS = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "timestamp",
    "flow_id",
]


def load_feature_names() -> List[str]:
    return list(joblib.load(FEATURE_NAMES_PATH))


def build_context_from_row(row: pd.Series) -> Dict[str, Any]:
    context: Dict[str, Any] = {}

    for col in OPTIONAL_CONTEXT_COLUMNS:
        if col not in row.index:
            continue

        value = row[col]
        if pd.isna(value):
            continue

        if col in {"src_port", "dst_port", "protocol"}:
            context[col] = int(value)
        else:
            context[col] = str(value)

    return context


def extract_predicted_class(response_json: Dict[str, Any]) -> str:
    ml = response_json.get("ml_prediction", {})
    is_attack = ml.get("is_attack", False)
    attack_class = ml.get("attack_class")

    if not is_attack:
        return "Benign"
    return attack_class or "UNKNOWN"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="Path to input CSV")
    parser.add_argument("--output", required=True, help="Path to output JSON")
    args = parser.parse_args()

    input_csv = Path(args.input)
    output_json = Path(args.output)

    if not input_csv.exists():
        raise FileNotFoundError(f"CSV not found: {input_csv}")

    feature_names = load_feature_names()
    df = pd.read_csv(input_csv)

    missing = [col for col in feature_names if col not in df.columns]
    if missing:
        raise ValueError(f"Missing required feature columns: {missing}")

    results: List[Dict[str, Any]] = []

    for idx, row in df.iterrows():
        ordered_features = [float(row[name]) for name in feature_names]
        context = build_context_from_row(row)

        payload: Dict[str, Any] = {"features": ordered_features}
        if context:
            payload["context"] = context

        response = requests.post(API_URL, json=payload, timeout=180)
        response_json = response.json()

        result_item = {
            "row_index": int(idx),
            "row_id": row["row_id"] if "row_id" in row.index else None,
            "http_status": response.status_code,
            "predicted_class": extract_predicted_class(response_json) if response.status_code == 200 else None,
            "observed_context_returned": response_json.get("observed_context") if isinstance(response_json, dict) else None,
            "response": response_json,
        }

        results.append(result_item)

        print(
            f"[ROW {idx}] row_id={result_item['row_id']} "
            f"HTTP={response.status_code} predicted={result_item['predicted_class']}"
        )

    output_json.parent.mkdir(parents=True, exist_ok=True)
    with output_json.open("w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print(f"\n[OK] Results saved to: {output_json}")


if __name__ == "__main__":
    main()