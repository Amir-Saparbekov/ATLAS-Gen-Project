from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import requests


PROJECT_ROOT = Path(__file__).resolve().parent.parent
API_URL = "http://127.0.0.1:8000"

REQUIRED_FILES = [
    PROJECT_ROOT / "ml_models" / "final_decision_tree" / "final_decision_tree.joblib",
    PROJECT_ROOT / "ml_models" / "final_decision_tree" / "attack_encoder.joblib",
    PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib",
    PROJECT_ROOT / "demo_samples" / "manifest.json",
    PROJECT_ROOT / "frontend" / "app.py",
    PROJECT_ROOT / "docker-compose.yml",
]


def check_files() -> List[str]:
    errors = []
    for path in REQUIRED_FILES:
        if not path.exists():
            errors.append(f"Missing file: {path}")
    return errors


def check_health() -> Dict[str, Any]:
    response = requests.get(f"{API_URL}/health", timeout=15)
    response.raise_for_status()
    return response.json()


def check_demo_validation() -> Dict[str, Any]:
    report_path = PROJECT_ROOT / "demo_samples" / "validation_report.json"
    if not report_path.exists():
        return {"ok": False, "reason": "validation_report.json not found"}

    with report_path.open("r", encoding="utf-8") as f:
        report = json.load(f)

    matched = report.get("matched")
    total = report.get("total")
    return {
        "ok": matched == total == 8,
        "matched": matched,
        "total": total,
    }


def check_context_result() -> Dict[str, Any]:
    result_path = PROJECT_ROOT / "ddos_context_result.json"
    if not result_path.exists():
        return {"ok": False, "reason": "ddos_context_result.json not found"}

    with result_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    predicted_class = data.get("ml_prediction", {}).get("attack_class")
    observed_context = data.get("observed_context")

    return {
        "ok": predicted_class == "DDoS" and observed_context is not None,
        "predicted_class": predicted_class,
        "has_context": observed_context is not None,
    }


def main() -> None:
    failed = False

    print("=== ATLAS-Gen startup check ===")

    file_errors = check_files()
    if file_errors:
        failed = True
        print("\n[FILES] FAILED")
        for err in file_errors:
            print(f" - {err}")
    else:
        print("\n[FILES] OK")

    try:
        health = check_health()
        health_ok = (
            health.get("status") == "ok"
            and health.get("ml_model_loaded") is True
            and health.get("neo4j_connected") is True
            and health.get("ollama_connected") is True
        )
        if health_ok:
            print("\n[HEALTH] OK")
            print(json.dumps(health, ensure_ascii=False, indent=2))
        else:
            failed = True
            print("\n[HEALTH] FAILED")
            print(json.dumps(health, ensure_ascii=False, indent=2))
    except Exception as e:
        failed = True
        print("\n[HEALTH] FAILED")
        print(f" - {e}")

    demo_check = check_demo_validation()
    if demo_check.get("ok"):
        print("\n[DEMO KIT] OK")
        print(json.dumps(demo_check, ensure_ascii=False, indent=2))
    else:
        failed = True
        print("\n[DEMO KIT] FAILED")
        print(json.dumps(demo_check, ensure_ascii=False, indent=2))

    context_check = check_context_result()
    if context_check.get("ok"):
        print("\n[CONTEXT TEST] OK")
        print(json.dumps(context_check, ensure_ascii=False, indent=2))
    else:
        failed = True
        print("\n[CONTEXT TEST] FAILED")
        print(json.dumps(context_check, ensure_ascii=False, indent=2))

    print("\n=== RESULT ===")
    if failed:
        print("ATLAS-Gen is NOT ready for demo.")
    else:
        print("ATLAS-Gen is READY for demo.")


if __name__ == "__main__":
    main()