from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import joblib

from .flow_extractor_v1 import extract_ipv4_flows_v1


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _default_feature_names_path() -> Path:
    return _project_root() / "ml_models" / "final_decision_tree" / "feature_names.joblib"


def load_feature_names(feature_names_path: Path) -> List[str]:
    names = joblib.load(feature_names_path)
    if not isinstance(names, list):
        raise TypeError(f"feature_names must be list, got {type(names)}")
    return names


def _normalize_warnings(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(x) for x in value]
    return [str(value)]


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except Exception:
        return default


def _build_feature_vector(
    feature_dict: Any,
    feature_names: List[str],
) -> tuple[List[float] | None, str | None, List[str]]:
    if not isinstance(feature_dict, dict) or not feature_dict:
        return None, "missing_feature_dict", []

    missing = [name for name in feature_names if name not in feature_dict]
    if missing:
        return None, "missing_features", missing[:20]

    features: List[float] = []
    bad_numeric: List[str] = []

    for name in feature_names:
        try:
            features.append(float(feature_dict[name]))
        except Exception:
            bad_numeric.append(name)

    if bad_numeric:
        return None, "non_numeric_features", bad_numeric[:20]

    return features, None, []


def _resolve_mapping_strategy(rec: Dict[str, Any], has_complete_vector: bool) -> str:
    raw = str(rec.get("mapping_strategy", "") or "").strip().lower()

    if raw in {"exact", "compat", "fallback"}:
        return raw

    if has_complete_vector:
        if rec.get("model_ready", False):
            return "exact"
        return "fallback"

    return "none"


def _resolve_l7_confidence(mapping_strategy: str, rec: Dict[str, Any]) -> str:
    raw = str(rec.get("l7_confidence", "") or "").strip().lower()

    if raw in {"high", "medium", "low"}:
        return raw

    if mapping_strategy == "exact":
        return "high"
    if mapping_strategy == "compat":
        return "medium"
    if mapping_strategy == "fallback":
        return "low"
    return "none"


def _resolve_row_status(mapping_strategy: str) -> str:
    if mapping_strategy == "exact":
        return "model_ready_exact"
    if mapping_strategy == "compat":
        return "model_ready_compat"
    if mapping_strategy == "fallback":
        return "model_ready_fallback"
    return "unsupported"


def build_batch_rows(records: List[Dict[str, Any]], feature_names: List[str]) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    unsupported: List[Dict[str, Any]] = []

    l7_counter: Counter[str] = Counter()
    row_status_counter: Counter[str] = Counter()
    mapping_strategy_counter: Counter[str] = Counter()
    l7_confidence_counter: Counter[str] = Counter()
    unsupported_reason_counter: Counter[str] = Counter()

    for rec in records:
        inferred = str(rec.get("l7_label_inferred", "unknown"))
        l7_counter[inferred] += 1

        warnings = _normalize_warnings(rec.get("warnings"))
        feature_dict = rec.get("feature_dict")
        features, vector_error, vector_error_details = _build_feature_vector(feature_dict, feature_names)

        has_complete_vector = features is not None
        mapping_strategy = _resolve_mapping_strategy(rec, has_complete_vector)
        l7_confidence = _resolve_l7_confidence(mapping_strategy, rec)
        row_status = _resolve_row_status(mapping_strategy)

        mapping_strategy_counter[mapping_strategy] += 1
        l7_confidence_counter[l7_confidence] += 1

        if not has_complete_vector:
            upstream_reason = str(
                rec.get("unsupported_reason")
                or rec.get("l7_mapping_reason")
                or vector_error
                or "unsupported"
            )
            unsupported_reason_counter[upstream_reason] += 1
            row_status_counter["unsupported"] += 1

            unsupported.append(
                {
                    "context": rec.get("context", {}),
                    "l7_label_inferred": inferred,
                    "reason": upstream_reason,
                    "warnings": warnings,
                    "mapping_strategy": mapping_strategy,
                    "l7_confidence": l7_confidence,
                    "vector_error_details": vector_error_details,
                    "has_feature_dict": isinstance(feature_dict, dict),
                    "feature_dict_size": len(feature_dict) if isinstance(feature_dict, dict) else 0,
                }
            )
            continue

        row_status_counter[row_status] += 1

        context = dict(rec.get("context", {}) or {})
        context["protocol"] = _safe_int(feature_dict.get("PROTOCOL", 0))
        context["src_port"] = _safe_int(feature_dict.get("L4_SRC_PORT", 0))
        context["dst_port"] = _safe_int(feature_dict.get("L4_DST_PORT", 0))
        context["l7_label_inferred"] = inferred
        context["l7_proto_mapped"] = _safe_int(feature_dict.get("L7_PROTO", 0))
        context["mapping_strategy"] = mapping_strategy
        context["l7_confidence"] = l7_confidence
        context["row_status"] = row_status

        rows.append(
            {
                "features": features,
                "context": context,
            }
        )

    return {
        "rows": rows,
        "stats": {
            "total_records": len(records),
            "model_ready_records": len(rows),
            "model_ready_exact": row_status_counter.get("model_ready_exact", 0),
            "model_ready_compat": row_status_counter.get("model_ready_compat", 0),
            "model_ready_fallback": row_status_counter.get("model_ready_fallback", 0),
            "unsupported_records": row_status_counter.get("unsupported", 0),
            "mapping_strategy_counts": dict(mapping_strategy_counter),
            "l7_confidence_counts": dict(l7_confidence_counter),
            "unsupported_reason_counts": dict(unsupported_reason_counter),
            "l7_label_counts": dict(l7_counter),
        },
        "unsupported_preview": unsupported[:50],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert PCAP-derived flows to ATLAS batch JSON")
    parser.add_argument("pcap", type=str, help="Path to PCAP")
    parser.add_argument(
        "--feature-names",
        type=str,
        default=str(_default_feature_names_path()),
        help="Path to feature_names.joblib",
    )
    parser.add_argument(
        "--save-json",
        type=str,
        required=True,
        help="Output path for batch JSON",
    )
    args = parser.parse_args()

    pcap_path = Path(args.pcap).expanduser().resolve()
    feature_names_path = Path(args.feature_names).expanduser().resolve()
    out_path = Path(args.save_json).expanduser().resolve()

    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")
    if not feature_names_path.exists():
        raise FileNotFoundError(f"feature_names not found: {feature_names_path}")

    feature_names = load_feature_names(feature_names_path)
    records = extract_ipv4_flows_v1(pcap_path)
    payload = build_batch_rows(records, feature_names)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps(payload["stats"], indent=2, ensure_ascii=False))
    print(f"\nSaved batch payload to: {out_path}")


if __name__ == "__main__":
    main()