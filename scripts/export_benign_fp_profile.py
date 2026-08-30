from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd


def safe_get(d: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = d
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def extract_file_summary(file_name: str, data: Dict[str, Any]) -> Dict[str, Any]:
    pcap_info = data.get("pcap_info", {}) or {}
    ingestion_summary = data.get("ingestion_summary", {}) or {}
    post = data.get("postprocess_summary", {}) or {}

    return {
        "file_name": file_name,
        "filename": pcap_info.get("filename"),
        "flow_count_extracted": pcap_info.get("flow_count_extracted"),
        "model_ready_flow_count": pcap_info.get("model_ready_flow_count"),
        "total_records": ingestion_summary.get("total_records"),
        "model_ready_records": ingestion_summary.get("model_ready_records"),
        "original_class_counts": json.dumps(post.get("original_class_counts", {}), ensure_ascii=False),
        "final_class_counts": json.dumps(post.get("final_class_counts", {}), ensure_ascii=False),
        "suppressed_count": post.get("suppressed_count"),
        "benign_dominant_applied": post.get("benign_dominant_applied"),
        "benign_dominant_reason": post.get("benign_dominant_reason"),
        "benign_noise_suppressed_count": post.get("benign_noise_suppressed_count"),
        "flood_uplift_applied": post.get("flood_uplift_applied"),
        "flood_like_verdict": post.get("flood_like_verdict"),
        "scan_uplift_applied": post.get("scan_uplift_applied"),
        "scan_like_verdict": post.get("scan_like_verdict"),
    }


def normalize_item(file_name: str, item: Dict[str, Any]) -> Dict[str, Any]:
    raw_ctx = safe_get(item, "raw_response", "observed_context", default={}) or {}
    payload_ctx = item.get("payload_context", {}) or {}
    raw_batch_item = item.get("raw_batch_item", {}) or {}
    batch_raw_ctx = safe_get(raw_batch_item, "raw_response", "observed_context", default={}) or {}

    src_ip = (
        item.get("src_ip")
        or raw_ctx.get("src_ip")
        or batch_raw_ctx.get("src_ip")
        or payload_ctx.get("IPV4_SRC_ADDR")
    )
    dst_ip = (
        item.get("dst_ip")
        or raw_ctx.get("dst_ip")
        or batch_raw_ctx.get("dst_ip")
        or payload_ctx.get("IPV4_DST_ADDR")
    )

    src_port = (
        raw_ctx.get("src_port")
        or batch_raw_ctx.get("src_port")
        or payload_ctx.get("src_port")
        or payload_ctx.get("L4_SRC_PORT")
    )
    dst_port = (
        raw_ctx.get("dst_port")
        or batch_raw_ctx.get("dst_port")
        or payload_ctx.get("dst_port")
        or payload_ctx.get("L4_DST_PORT")
    )
    protocol = (
        raw_ctx.get("protocol")
        or batch_raw_ctx.get("protocol")
        or payload_ctx.get("protocol")
        or payload_ctx.get("PROTOCOL")
    )
    l7_label = (
        raw_ctx.get("l7_label_inferred")
        or batch_raw_ctx.get("l7_label_inferred")
        or payload_ctx.get("l7_label_inferred")
    )
    l7_proto = (
        raw_ctx.get("l7_proto_mapped")
        or batch_raw_ctx.get("l7_proto_mapped")
        or payload_ctx.get("l7_proto_mapped")
        or payload_ctx.get("L7_PROTO")
    )

    return {
        "file_name": file_name,
        "row_index": item.get("row_index"),
        "original_class": item.get("original_predicted_class", item.get("predicted_class")),
        "final_class": item.get("final_predicted_class", item.get("predicted_class")),
        "predicted_probability": item.get("predicted_probability", item.get("probability")),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "l7_label": l7_label,
        "l7_proto": l7_proto,
        "suppressed": item.get("suppressed_by_guardrail", False),
        "suppression_reason": item.get("suppression_reason"),
    }


def build_fp_profile(input_paths: List[Path], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    file_summaries: List[Dict[str, Any]] = []
    all_rows: List[Dict[str, Any]] = []

    for input_path in input_paths:
        file_name = input_path.stem.replace("_full", "")
        data = load_json(input_path)

        file_summaries.append(extract_file_summary(file_name, data))

        items = data.get("items", []) or []
        for item in items:
            all_rows.append(normalize_item(file_name, item))

    df_all = pd.DataFrame(all_rows)
    df_file_summary = pd.DataFrame(file_summaries)

    if df_all.empty:
        raise RuntimeError("No items found in input JSON files.")

    df_suspicious = df_all[df_all["final_class"].fillna("Benign") != "Benign"].copy()
    df_changed = df_all[
        df_all["final_class"].fillna("") != df_all["original_class"].fillna("")
    ].copy()

    def grouped_count(df: pd.DataFrame, cols: List[str], out_name: str) -> None:
        if df.empty:
            pd.DataFrame(columns=cols + ["count"]).to_csv(out_dir / out_name, index=False, encoding="utf-8-sig")
            return
        g = (
            df.groupby(cols, dropna=False)
            .size()
            .reset_index(name="count")
            .sort_values("count", ascending=False)
        )
        g.to_csv(out_dir / out_name, index=False, encoding="utf-8-sig")

    # Сохраняем базовые таблицы
    df_file_summary.to_csv(out_dir / "benign_file_summaries.csv", index=False, encoding="utf-8-sig")
    df_all.to_csv(out_dir / "benign_all_rows.csv", index=False, encoding="utf-8-sig")
    df_suspicious.to_csv(out_dir / "benign_fp_rows.csv", index=False, encoding="utf-8-sig")
    df_changed.to_csv(out_dir / "benign_changed_rows.csv", index=False, encoding="utf-8-sig")

    # Группировки для поиска паттернов FP
    grouped_count(df_suspicious, ["file_name", "final_class"], "fp_by_file_and_class.csv")
    grouped_count(df_suspicious, ["final_class", "l7_label"], "fp_by_class_and_l7.csv")
    grouped_count(df_suspicious, ["final_class", "protocol"], "fp_by_class_and_protocol.csv")
    grouped_count(df_suspicious, ["final_class", "dst_port"], "fp_by_class_and_dst_port.csv")
    grouped_count(df_suspicious, ["final_class", "protocol", "dst_port", "l7_label"], "fp_patterns.csv")

    # Короткий JSON-summary
    summary_payload = {
        "files_processed": [p.name for p in input_paths],
        "total_rows": int(len(df_all)),
        "suspicious_rows": int(len(df_suspicious)),
        "changed_rows": int(len(df_changed)),
        "suspicious_ratio": float(len(df_suspicious) / len(df_all)) if len(df_all) else 0.0,
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("\n=== BENIGN FP PROFILE READY ===")
    print(f"Rows total:        {len(df_all)}")
    print(f"Suspicious rows:   {len(df_suspicious)}")
    print(f"Changed rows:      {len(df_changed)}")
    print(f"Suspicious ratio:  {len(df_suspicious) / len(df_all):.4f}")
    print(f"\nSaved to: {out_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Export benign false-positive profile from backend JSON responses")
    parser.add_argument(
        "--inputs",
        nargs="+",
        required=True,
        help="Paths to *_full.json backend responses",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Directory for output CSV/JSON files",
    )
    args = parser.parse_args()

    input_paths = [Path(x).expanduser().resolve() for x in args.inputs]
    out_dir = Path(args.out_dir).expanduser().resolve()

    for p in input_paths:
        if not p.exists():
            raise FileNotFoundError(f"Input not found: {p}")

    build_fp_profile(input_paths, out_dir)


if __name__ == "__main__":
    main()