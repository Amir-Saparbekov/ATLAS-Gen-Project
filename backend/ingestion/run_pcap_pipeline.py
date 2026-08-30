from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

import requests

from .flow_extractor_v1 import extract_ipv4_flows_v1
from .pcap_to_batch_json import build_batch_rows, load_feature_names
from .postprocess_pcap_response import (
    apply_guardrails,
    build_feature_dict,
)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_feature_names_path() -> Path:
    return project_root() / "ml_models" / "final_decision_tree" / "feature_names.joblib"


def call_health(base_url: str) -> Dict[str, Any]:
    url = base_url.rstrip("/") + "/health"
    resp = requests.get(url, timeout=30)
    resp.raise_for_status()
    try:
        return resp.json()
    except Exception:
        return {"status_code": resp.status_code, "text": resp.text}


def call_predict_batch(base_url: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    url = base_url.rstrip("/") + "/predict_batch"
    resp = requests.post(url, json={"rows": rows}, timeout=300)
    resp.raise_for_status()
    return resp.json()


def postprocess_response(
    response_data: Dict[str, Any],
    payload_data: Dict[str, Any],
    feature_names: List[str],
) -> Dict[str, Any]:
    items: List[Dict[str, Any]] = response_data.get("items", [])
    rows: List[Dict[str, Any]] = payload_data.get("rows", [])

    processed_items: List[Dict[str, Any]] = []
    suppressed_count = 0
    original_class_counts: Dict[str, int] = {}
    final_class_counts: Dict[str, int] = {}

    def inc(counter: Dict[str, int], key: str) -> None:
        counter[key] = counter.get(key, 0) + 1

    for item in items:
        row_index = item.get("row_index")
        enriched = dict(item)

        if not isinstance(row_index, int) or not (0 <= row_index < len(rows)):
            original_pred = item.get("predicted_class") or "Benign"
            enriched["original_predicted_class"] = original_pred
            enriched["final_predicted_class"] = original_pred
            enriched["suppressed_by_guardrail"] = False
            enriched["suppression_reason"] = None
            processed_items.append(enriched)
            inc(original_class_counts, str(original_pred))
            inc(final_class_counts, str(original_pred))
            continue

        row = rows[row_index]
        payload_context = row.get("context", {}) or {}
        features = row.get("features", [])
        feature_dict = build_feature_dict(features, feature_names)

        original_pred = item.get("predicted_class") or "Benign"
        final_pred = original_pred
        suppression_reason = None

        if original_pred != "Benign":
            suppression_reason = apply_guardrails(original_pred, payload_context, feature_dict)
            if suppression_reason:
                final_pred = "Benign"
                suppressed_count += 1

        enriched["payload_context"] = payload_context
        enriched["feature_dict"] = feature_dict
        enriched["original_predicted_class"] = original_pred
        enriched["final_predicted_class"] = final_pred
        enriched["suppressed_by_guardrail"] = suppression_reason is not None
        enriched["suppression_reason"] = suppression_reason

        processed_items.append(enriched)
        inc(original_class_counts, str(original_pred))
        inc(final_class_counts, str(final_pred))

    return {
        "summary": {
            "total_items": len(processed_items),
            "original_class_counts": original_class_counts,
            "final_class_counts": final_class_counts,
            "suppressed_count": suppressed_count,
        },
        "items": processed_items,
    }


def build_run_summary(
    pcap_path: Path,
    health_data: Dict[str, Any],
    flows_raw: List[Dict[str, Any]],
    batch_payload: Dict[str, Any],
    backend_response: Dict[str, Any],
    postprocessed_response: Dict[str, Any],
) -> Dict[str, Any]:
    payload_stats = batch_payload.get("stats", {}) or {}
    post_summary = postprocessed_response.get("summary", {}) or {}

    return {
        "pcap_path": str(pcap_path),
        "health": health_data,
        "flow_count_extracted": len(flows_raw),
        "model_ready_records": payload_stats.get("model_ready_records", 0),
        "unsupported_records": payload_stats.get("unsupported_records", 0),
        "l7_label_counts": payload_stats.get("l7_label_counts", {}),
        "backend_items": len(backend_response.get("items", [])),
        "postprocess_summary": post_summary,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run end-to-end PCAP pipeline for ATLAS-Gen")
    parser.add_argument("--pcap", type=str, required=True, help="Path to .pcap or .pcapng")
    parser.add_argument(
        "--base-url",
        type=str,
        default="http://127.0.0.1:8000",
        help="FastAPI base URL",
    )
    parser.add_argument(
        "--feature-names",
        type=str,
        default=str(default_feature_names_path()),
        help="Path to feature_names.joblib",
    )
    parser.add_argument(
        "--out-dir",
        type=str,
        required=True,
        help="Directory to save all artifacts",
    )
    args = parser.parse_args()

    pcap_path = Path(args.pcap).expanduser().resolve()
    feature_names_path = Path(args.feature_names).expanduser().resolve()
    out_dir = Path(args.out_dir).expanduser().resolve()

    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")
    if not feature_names_path.exists():
        raise FileNotFoundError(f"feature_names not found: {feature_names_path}")

    out_dir.mkdir(parents=True, exist_ok=True)

    feature_names = load_feature_names(feature_names_path)

    print("[1/5] Extracting flows from PCAP...")
    flows_raw = extract_ipv4_flows_v1(pcap_path)
    save_json(out_dir / "flows_raw.json", flows_raw)

    print("[2/5] Building batch payload...")
    batch_payload = build_batch_rows(flows_raw, feature_names)
    save_json(out_dir / "pcap_batch_payload.json", batch_payload)

    print("[3/5] Checking backend health...")
    health_data = call_health(args.base_url)
    save_json(out_dir / "health.json", health_data)

    print("[4/5] Sending model-ready rows to /predict_batch...")
    backend_response = call_predict_batch(args.base_url, batch_payload.get("rows", []))
    save_json(out_dir / "pcap_batch_response.json", backend_response)

    print("[5/5] Postprocessing response...")
    postprocessed_response = postprocess_response(
        response_data=backend_response,
        payload_data=batch_payload,
        feature_names=feature_names,
    )
    save_json(out_dir / "pcap_batch_response_postprocessed.json", postprocessed_response)

    run_summary = build_run_summary(
        pcap_path=pcap_path,
        health_data=health_data,
        flows_raw=flows_raw,
        batch_payload=batch_payload,
        backend_response=backend_response,
        postprocessed_response=postprocessed_response,
    )
    save_json(out_dir / "run_summary.json", run_summary)

    print(json.dumps(run_summary, indent=2, ensure_ascii=False))
    print(f"\nArtifacts saved to: {out_dir}")


if __name__ == "__main__":
    main()