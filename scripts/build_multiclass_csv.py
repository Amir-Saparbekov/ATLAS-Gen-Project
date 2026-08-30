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
MANIFEST_PATH = DEMO_DIR / "manifest.json"

BASE_CONTEXT_MAP = {
    "Benign": {
        "src_ip": "10.0.0.25",
        "dst_ip": "192.168.1.15",
        "src_port": 51515,
        "dst_port": 443,
        "protocol": 6,
        "timestamp": "2026-04-10T21:30:00",
    },
    "DDoS": {
        "src_ip": "185.77.11.25",
        "dst_ip": "192.168.1.10",
        "src_port": 43210,
        "dst_port": 80,
        "protocol": 17,
        "timestamp": "2026-04-10T21:00:00",
    },
    "DoS": {
        "src_ip": "172.16.10.44",
        "dst_ip": "192.168.1.10",
        "src_port": 40122,
        "dst_port": 80,
        "protocol": 6,
        "timestamp": "2026-04-10T21:05:00",
    },
    "Reconnaissance": {
        "src_ip": "10.50.1.33",
        "dst_ip": "192.168.1.20",
        "src_port": 42562,
        "dst_port": 80,
        "protocol": 6,
        "timestamp": "2026-04-10T21:10:00",
    },
    "scanning": {
        "src_ip": "10.50.1.34",
        "dst_ip": "192.168.1.21",
        "src_port": 55528,
        "dst_port": 80,
        "protocol": 6,
        "timestamp": "2026-04-10T21:12:00",
    },
    "password": {
        "src_ip": "203.0.113.17",
        "dst_ip": "192.168.1.30",
        "src_port": 34318,
        "dst_port": 80,
        "protocol": 6,
        "timestamp": "2026-04-10T21:15:00",
    },
    "Brute Force": {
        "src_ip": "198.51.100.55",
        "dst_ip": "192.168.1.31",
        "src_port": 60852,
        "dst_port": 21,
        "protocol": 6,
        "timestamp": "2026-04-10T21:18:00",
    },
    "Bot": {
        "src_ip": "203.0.113.88",
        "dst_ip": "192.168.1.40",
        "src_port": 59705,
        "dst_port": 8080,
        "protocol": 6,
        "timestamp": "2026-04-10T21:20:00",
    },
}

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


def build_context(expected_class: str, repeat_idx: int) -> Dict[str, Any]:
    base = BASE_CONTEXT_MAP[expected_class].copy()
    base["src_ip"] = base["src_ip"]
    base["dst_ip"] = base["dst_ip"]
    base["src_port"] = int(base["src_port"]) + repeat_idx
    base["dst_port"] = int(base["dst_port"])
    base["protocol"] = int(base["protocol"])
    base["timestamp"] = base["timestamp"]
    safe_class = expected_class.lower().replace(" ", "_")
    base["flow_id"] = f"{safe_class}-rep-{repeat_idx + 1:02d}"
    return base


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    manifest = load_json(MANIFEST_PATH)
    feature_names: List[str] = list(joblib.load(FEATURE_NAMES_PATH))

    csv_path = OUTPUT_DIR / "all_classes_unlabeled.csv"
    ref_path = OUTPUT_DIR / "all_classes_reference.json"

    rows = []
    reference = []

    for item in manifest:
        sample_id = item["sample_id"]
        expected_class = item["expected_class"]
        sample_path = DEMO_DIR / item["filename"]
        sample = load_json(sample_path)
        feature_dict: Dict[str, Any] = sample["features"]

        for repeat_idx in range(5):
            row_id = f"{sample_id}_rep_{repeat_idx + 1:02d}"

            row = {"row_id": row_id}
            row.update({name: feature_dict[name] for name in feature_names})
            row.update(build_context(expected_class, repeat_idx))
            rows.append(row)

            reference.append(
                {
                    "row_id": row_id,
                    "expected_class": expected_class,
                }
            )

    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["row_id"] + feature_names + CONTEXT_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    with ref_path.open("w", encoding="utf-8") as f:
        json.dump(reference, f, ensure_ascii=False, indent=2)

    print(f"[OK] CSV created: {csv_path}")
    print(f"[OK] Reference created: {ref_path}")
    print(f"[OK] Rows written: {len(rows)}")


if __name__ == "__main__":
    main()