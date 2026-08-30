from __future__ import annotations

import argparse
import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np


def load_batch_payload(path: Path) -> dict[str, Any]:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            json_names = [n for n in zf.namelist() if n.lower().endswith(".json")]
            if not json_names:
                raise FileNotFoundError("В zip-архиве не найден JSON-файл.")
            with zf.open(json_names[0]) as f:
                return json.load(f)

    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline batch prediction without API/RAG/Ollama")
    parser.add_argument("batch_json", type=str, help="Path to batch JSON or ZIP")
    parser.add_argument(
        "--model-dir",
        type=str,
        default=r"D:\ATLAS-Gen product\ml_models\final_decision_tree",
        help="Path to final_decision_tree directory",
    )
    parser.add_argument(
        "--save-json",
        type=str,
        default="",
        help="Optional path to save summary JSON",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=20,
        help="How many example rows to keep",
    )
    args = parser.parse_args()

    batch_path = Path(args.batch_json).expanduser().resolve()
    model_dir = Path(args.model_dir).expanduser().resolve()

    if not batch_path.exists():
        raise FileNotFoundError(f"Batch file not found: {batch_path}")
    if not model_dir.exists():
        raise FileNotFoundError(f"Model dir not found: {model_dir}")

    model = joblib.load(model_dir / "final_decision_tree.joblib")
    label_encoder = joblib.load(model_dir / "attack_encoder.joblib")
    feature_names = joblib.load(model_dir / "feature_names.joblib")

    payload = load_batch_payload(batch_path)
    rows = payload.get("rows", [])

    if not rows:
        raise ValueError("В batch-файле нет rows.")

    X = np.array([row["features"] for row in rows], dtype=float)
    X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)

    if X.shape[1] != len(feature_names):
        raise ValueError(
            f"Число признаков не совпадает: batch={X.shape[1]}, model={len(feature_names)}"
        )

    pred_ids = model.predict(X)
    probas = model.predict_proba(X)
    class_names = list(label_encoder.classes_)

    predicted_labels = [class_names[int(i)] for i in pred_ids]
    max_probas = probas.max(axis=1)

    class_counter = Counter(predicted_labels)

    mapping_counter = Counter()
    l7_conf_counter = Counter()
    l7_proto_counter = Counter()
    protocol_counter = Counter()
    dst_port_counter = Counter()

    examples: list[dict[str, Any]] = []

    for idx, (row, pred_label, pred_prob) in enumerate(zip(rows, predicted_labels, max_probas)):
        ctx = row.get("context", {}) or {}
        mapping_counter[str(ctx.get("mapping_strategy", "unknown"))] += 1
        l7_conf_counter[str(ctx.get("l7_confidence", "unknown"))] += 1
        l7_proto_counter[str(ctx.get("l7_proto_mapped", "unknown"))] += 1
        protocol_counter[str(ctx.get("protocol", "unknown"))] += 1
        dst_port_counter[str(ctx.get("dst_port", "unknown"))] += 1

        if len(examples) < args.top:
            examples.append(
                {
                    "row_index": idx,
                    "predicted_class": pred_label,
                    "probability": float(pred_prob),
                    "src_ip": ctx.get("IPV4_SRC_ADDR") or ctx.get("src_ip"),
                    "dst_ip": ctx.get("IPV4_DST_ADDR") or ctx.get("dst_ip"),
                    "protocol": ctx.get("protocol"),
                    "src_port": ctx.get("src_port"),
                    "dst_port": ctx.get("dst_port"),
                    "l7_label_inferred": ctx.get("l7_label_inferred"),
                    "l7_proto_mapped": ctx.get("l7_proto_mapped"),
                    "mapping_strategy": ctx.get("mapping_strategy"),
                    "l7_confidence": ctx.get("l7_confidence"),
                }
            )

    summary = {
        "batch_file": str(batch_path),
        "row_count": len(rows),
        "feature_count": int(X.shape[1]),
        "class_counts": dict(class_counter),
        "mapping_strategy_counts": dict(mapping_counter),
        "l7_confidence_counts": dict(l7_conf_counter),
        "l7_proto_counts_top10": dict(l7_proto_counter.most_common(10)),
        "protocol_counts_top10": dict(protocol_counter.most_common(10)),
        "dst_port_counts_top10": dict(dst_port_counter.most_common(10)),
        "examples": examples,
    }

    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.save_json:
        out_path = Path(args.save_json).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved summary to: {out_path}")


if __name__ == "__main__":
    main()