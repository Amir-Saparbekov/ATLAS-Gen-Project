from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPLAIN_DIR = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "local_explanations"
OUTPUT_SUMMARY_JSON = EXPLAIN_DIR / "local_explanations_summary.json"
OUTPUT_FEATURE_FREQ_CSV = EXPLAIN_DIR / "local_explanations_feature_frequency.csv"
OUTPUT_SAMPLE_SUMMARY_CSV = EXPLAIN_DIR / "local_explanations_sample_summary.csv"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    if not EXPLAIN_DIR.exists():
        raise FileNotFoundError(f"Directory not found: {EXPLAIN_DIR}")

    files = sorted(EXPLAIN_DIR.glob("*_explanation.json"))
    if not files:
        raise FileNotFoundError("No explanation JSON files found.")

    feature_counter = Counter()
    sample_rows: List[Dict[str, Any]] = []
    all_data: List[Dict[str, Any]] = []

    for path in files:
        data = load_json(path)
        all_data.append(data)

        sample_id = data.get("sample_id")
        expected_class = data.get("expected_class")
        predicted_class = data.get("predicted_class")
        leaf_id = data.get("leaf_id")
        probability = data.get("prediction_probability")
        used_features = data.get("used_features_in_path", [])
        rules = data.get("decision_rules", [])

        for feat in used_features:
            feature_counter[feat] += 1

        sample_rows.append(
            {
                "sample_id": sample_id,
                "expected_class": expected_class,
                "predicted_class": predicted_class,
                "leaf_id": leaf_id,
                "prediction_probability": probability,
                "rule_count": len(rules),
                "used_feature_count": len(used_features),
                "used_features": ", ".join(used_features),
            }
        )

    feature_rows = [
        {"feature": feature, "frequency_across_samples": count}
        for feature, count in feature_counter.most_common()
    ]

    sample_df = pd.DataFrame(sample_rows).sort_values("rule_count", ascending=False).reset_index(drop=True)
    feature_df = pd.DataFrame(feature_rows)

    summary = {
        "num_samples": len(sample_rows),
        "most_common_features": feature_rows,
        "samples": sample_rows,
    }

    with OUTPUT_SUMMARY_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    sample_df.to_csv(OUTPUT_SAMPLE_SUMMARY_CSV, index=False, encoding="utf-8")
    feature_df.to_csv(OUTPUT_FEATURE_FREQ_CSV, index=False, encoding="utf-8")

    print(f"[OK] Summary JSON: {OUTPUT_SUMMARY_JSON}")
    print(f"[OK] Sample summary CSV: {OUTPUT_SAMPLE_SUMMARY_CSV}")
    print(f"[OK] Feature frequency CSV: {OUTPUT_FEATURE_FREQ_CSV}")

    print("\nTop repeated features across 8 samples:")
    print(feature_df.head(15).to_string(index=False))

    print("\nSample path lengths:")
    print(sample_df[['sample_id', 'expected_class', 'rule_count', 'used_feature_count']].to_string(index=False))


if __name__ == "__main__":
    main()