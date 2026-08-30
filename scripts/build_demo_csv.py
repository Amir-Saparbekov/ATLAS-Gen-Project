from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List

import joblib


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "demo_samples"
OUTPUT_DIR = PROJECT_ROOT / "demo_samples_csv"
FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"

CONTEXT_COLUMNS = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "timestamp",
    "flow_id",
]


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    sample_path = DEMO_DIR / "ddos_01.json"
    sample = load_json(sample_path)
    feature_dict: Dict[str, Any] = sample["features"]

    feature_names: List[str] = list(joblib.load(FEATURE_NAMES_PATH))

    output_path = OUTPUT_DIR / "sample.csv"

    row = {name: feature_dict[name] for name in feature_names}
    row.update(
        {
            "src_ip": "185.77.11.25",
            "dst_ip": "192.168.1.10",
            "src_port": 43210,
            "dst_port": 80,
            "protocol": 17,
            "timestamp": "2026-04-10T21:00:00",
            "flow_id": "demo-ddos-csv-001",
        }
    )

    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=feature_names + CONTEXT_COLUMNS)
        writer.writeheader()
        writer.writerow(row)

    print(f"[OK] CSV с context создан: {output_path}")


if __name__ == "__main__":
    main()