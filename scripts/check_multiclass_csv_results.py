from __future__ import annotations

import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
REF_PATH = PROJECT_ROOT / "demo_samples_csv" / "all_classes_reference.json"
RES_PATH = PROJECT_ROOT / "demo_samples_csv" / "all_classes_results.json"


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    ref = {item["row_id"]: item["expected_class"] for item in load_json(REF_PATH)}
    res = load_json(RES_PATH)

    matched = 0
    total = 0

    for item in res:
        row_id = item["row_id"]
        predicted = item["predicted_class"]
        expected = ref.get(row_id)

        ok = predicted == expected
        total += 1
        if ok:
            matched += 1

        print(f"{row_id}: expected={expected}, predicted={predicted}, match={ok}")

    print(f"\nMatched: {matched}/{total}")


if __name__ == "__main__":
    main()