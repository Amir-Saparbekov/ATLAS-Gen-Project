from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import requests


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "demo_samples"
MANIFEST_PATH = DEMO_DIR / "manifest.json"
FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"

API_URL = "http://127.0.0.1:8000/predict_flow"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def extract_predicted_class(response_json: Dict[str, Any]) -> str:
    ml = response_json.get("ml_prediction", {})
    is_attack = ml.get("is_attack", False)
    attack_class = ml.get("attack_class")

    if not is_attack:
        return "Benign"

    return attack_class or "UNKNOWN"


def main() -> None:
    manifest: List[Dict[str, Any]] = load_json(MANIFEST_PATH)
    feature_names: List[str] = joblib.load(FEATURE_NAMES_PATH)

    results: List[Dict[str, Any]] = []
    ok_count = 0

    for item in manifest:
        sample_path = DEMO_DIR / item["filename"]
        sample_payload = load_json(sample_path)

        feature_dict = sample_payload["features"]
        expected_class = item["expected_class"]

        # Критично: API ждет list, а не dict
        ordered_features = [feature_dict[name] for name in feature_names]

        try:
            resp = requests.post(API_URL, json={"features": ordered_features}, timeout=180)
            status_code = resp.status_code
            response_json = resp.json()
        except Exception as e:
            results.append(
                {
                    "sample_id": item["sample_id"],
                    "expected_class": expected_class,
                    "status": "ERROR",
                    "error": str(e),
                }
            )
            print(f"[ERROR] {item['sample_id']}: {e}")
            continue

        if status_code != 200:
            result = {
                "sample_id": item["sample_id"],
                "expected_class": expected_class,
                "http_status": status_code,
                "error_response": response_json,
            }
            results.append(result)

            print(f"[HTTP {status_code}] {item['sample_id']}")
            print(json.dumps(response_json, ensure_ascii=False, indent=2))
            print("-" * 60)
            continue

        predicted_class = extract_predicted_class(response_json)
        is_match = predicted_class == expected_class

        if is_match:
            ok_count += 1

        result = {
            "sample_id": item["sample_id"],
            "expected_class": expected_class,
            "predicted_class": predicted_class,
            "match": is_match,
            "http_status": status_code,
            "processing_time_ms": response_json.get("processing_time_ms"),
        }
        results.append(result)

        status = "OK" if is_match else "MISMATCH"
        print(
            f"[{status}] {item['sample_id']}: "
            f"expected={expected_class}, predicted={predicted_class}, http={status_code}"
        )

    summary = {
        "total": len(results),
        "matched": ok_count,
        "failed": len(results) - ok_count,
        "results": results,
    }

    output_path = DEMO_DIR / "validation_report.json"
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print("\n=== SUMMARY ===")
    print(f"Matched: {ok_count}/{len(results)}")
    print(f"Report saved to: {output_path}")


if __name__ == "__main__":
    main()