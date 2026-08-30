from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def safe_get(d: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = d
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def analyze_response(
    response_data: Dict[str, Any],
    payload_data: Optional[Dict[str, Any]] = None,
    assume_benign: bool = False,
) -> Dict[str, Any]:
    items: List[Dict[str, Any]] = response_data.get("items", [])

    total_items = len(items)
    http_ok = 0
    error_items = 0
    benign_count = 0
    attack_count = 0

    predicted_class_counter: Counter[str] = Counter()
    technique_counter: Counter[str] = Counter()
    port_pair_counter: Counter[str] = Counter()
    protocol_counter: Counter[str] = Counter()

    attack_items: List[Dict[str, Any]] = []
    errors_preview: List[Dict[str, Any]] = []

    for item in items:
        row_index = item.get("row_index")
        http_status = item.get("http_status")
        predicted_class = item.get("predicted_class")
        probability = item.get("probability")
        technique_id = item.get("technique_id")
        technique_name = item.get("technique_name")
        error = item.get("error")

        raw_ctx = safe_get(item, "raw_response", "observed_context", default={}) or {}
        src_port = raw_ctx.get("src_port")
        dst_port = raw_ctx.get("dst_port")
        protocol = raw_ctx.get("protocol")

        payload_ctx = {}
        if payload_data and isinstance(payload_data.get("rows"), list):
            if isinstance(row_index, int) and 0 <= row_index < len(payload_data["rows"]):
                payload_ctx = payload_data["rows"][row_index].get("context", {}) or {}

        src_ip = payload_ctx.get("IPV4_SRC_ADDR")
        dst_ip = payload_ctx.get("IPV4_DST_ADDR")

        if http_status == 200:
            http_ok += 1
        else:
            error_items += 1

        if error:
            errors_preview.append(
                {
                    "row_index": row_index,
                    "http_status": http_status,
                    "error": error,
                }
            )

        if predicted_class is None or predicted_class == "Benign":
            benign_count += 1
            predicted_class_counter["Benign"] += 1
        else:
            attack_count += 1
            predicted_class_counter[str(predicted_class)] += 1

        if technique_id:
            technique_counter[f"{technique_id} | {technique_name or ''}".strip()] += 1

        if src_port is not None and dst_port is not None:
            port_pair_counter[f"{src_port}->{dst_port}"] += 1

        if protocol is not None:
            protocol_counter[str(protocol)] += 1

        if predicted_class not in (None, "Benign"):
            attack_items.append(
                {
                    "row_index": row_index,
                    "predicted_class": predicted_class,
                    "probability": probability,
                    "technique_id": technique_id,
                    "technique_name": technique_name,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                }
            )

    summary: Dict[str, Any] = {
        "total_items": total_items,
        "http_ok_items": http_ok,
        "error_items": error_items,
        "benign_predictions": benign_count,
        "attack_predictions": attack_count,
        "predicted_class_counts": dict(predicted_class_counter.most_common()),
        "technique_counts": dict(technique_counter.most_common()),
        "protocol_counts": dict(protocol_counter.most_common()),
        "top_port_pairs": dict(port_pair_counter.most_common(20)),
        "attack_preview": attack_items[:30],
        "errors_preview": errors_preview[:20],
    }

    if assume_benign:
        summary["assumed_false_positives"] = attack_count
        fp_by_class = Counter(item["predicted_class"] for item in attack_items)
        summary["false_positive_counts_by_class"] = dict(fp_by_class.most_common())
        summary["false_positive_preview"] = attack_items[:30]

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze ATLAS-Gen pcap batch response")
    parser.add_argument(
        "--response",
        type=str,
        required=True,
        help="Path to pcap_batch_response.json",
    )
    parser.add_argument(
        "--payload",
        type=str,
        default="",
        help="Optional path to original pcap_batch_payload.json for IP enrichment",
    )
    parser.add_argument(
        "--assume-benign",
        action="store_true",
        help="Treat any attack prediction as false positive",
    )
    parser.add_argument(
        "--save-json",
        type=str,
        default="",
        help="Optional path to save analysis summary",
    )
    args = parser.parse_args()

    response_path = Path(args.response).expanduser().resolve()
    if not response_path.exists():
        raise FileNotFoundError(f"Response file not found: {response_path}")

    payload_data = None
    if args.payload:
        payload_path = Path(args.payload).expanduser().resolve()
        if not payload_path.exists():
            raise FileNotFoundError(f"Payload file not found: {payload_path}")
        payload_data = load_json(payload_path)

    response_data = load_json(response_path)
    summary = analyze_response(
        response_data=response_data,
        payload_data=payload_data,
        assume_benign=args.assume_benign,
    )

    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.save_json:
        out_path = Path(args.save_json).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved analysis to: {out_path}")


if __name__ == "__main__":
    main()