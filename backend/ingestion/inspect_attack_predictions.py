from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

import joblib


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _default_feature_names_path() -> Path:
    return _project_root() / "ml_models" / "final_decision_tree" / "feature_names.joblib"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_feature_names(path: Path) -> List[str]:
    names = joblib.load(path)
    if not isinstance(names, list):
        raise TypeError(f"feature_names must be list, got {type(names)}")
    return names


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect attack predictions from PCAP batch response")
    parser.add_argument("--response", type=str, required=True, help="Path to pcap_batch_response.json")
    parser.add_argument("--payload", type=str, required=True, help="Path to pcap_batch_payload.json")
    parser.add_argument(
        "--feature-names",
        type=str,
        default=str(_default_feature_names_path()),
        help="Path to feature_names.joblib",
    )
    parser.add_argument("--save-json", type=str, default="", help="Optional output JSON path")
    args = parser.parse_args()

    response_path = Path(args.response).expanduser().resolve()
    payload_path = Path(args.payload).expanduser().resolve()
    feature_names_path = Path(args.feature_names).expanduser().resolve()

    if not response_path.exists():
        raise FileNotFoundError(f"Response not found: {response_path}")
    if not payload_path.exists():
        raise FileNotFoundError(f"Payload not found: {payload_path}")
    if not feature_names_path.exists():
        raise FileNotFoundError(f"feature_names not found: {feature_names_path}")

    response_data = load_json(response_path)
    payload_data = load_json(payload_path)
    feature_names = load_feature_names(feature_names_path)

    items: List[Dict[str, Any]] = response_data.get("items", [])
    rows: List[Dict[str, Any]] = payload_data.get("rows", [])

    suspicious: List[Dict[str, Any]] = []

    for item in items:
        predicted_class = item.get("predicted_class")
        if predicted_class in (None, "Benign"):
            continue

        row_index = item.get("row_index")
        if not isinstance(row_index, int) or not (0 <= row_index < len(rows)):
            continue

        row = rows[row_index]
        features = row.get("features", [])
        context = row.get("context", {}) or {}

        if len(features) != len(feature_names):
            raise ValueError(
                f"Feature length mismatch on row {row_index}: "
                f"{len(features)} != {len(feature_names)}"
            )

        feature_dict = {name: value for name, value in zip(feature_names, features)}

        suspicious.append(
            {
                "row_index": row_index,
                "predicted_class": predicted_class,
                "probability": item.get("probability"),
                "technique_id": item.get("technique_id"),
                "technique_name": item.get("technique_name"),
                "context": context,
                "feature_dict": feature_dict,
                "observed_context_backend": (
                    item.get("raw_response", {}).get("observed_context", {})
                ),
            }
        )

    result = {
        "attack_prediction_count": len(suspicious),
        "items": suspicious,
    }

    print(json.dumps(result, indent=2, ensure_ascii=False))

    if args.save_json:
        out_path = Path(args.save_json).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved to: {out_path}")


if __name__ == "__main__":
    main()