from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "ml_models" / "final_decision_tree"
DEMO_DIR = PROJECT_ROOT / "demo_samples"
MANIFEST_PATH = DEMO_DIR / "manifest.json"

MODEL_PATH = MODEL_DIR / "final_decision_tree.joblib"
FEATURE_NAMES_PATH = MODEL_DIR / "feature_names.joblib"
ENCODER_PATH = MODEL_DIR / "attack_encoder.joblib"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def explain_sample(sample_id: str, model, feature_names: List[str], encoder) -> Dict[str, Any]:
    sample_path = DEMO_DIR / f"{sample_id}.json"
    if not sample_path.exists():
        raise FileNotFoundError(f"Sample not found: {sample_path}")

    sample = load_json(sample_path)
    feature_dict = sample["features"]

    ordered_features = np.array(
        [float(feature_dict[name]) for name in feature_names],
        dtype=float
    ).reshape(1, -1)

    predicted_idx = int(model.predict(ordered_features)[0])
    predicted_class = str(encoder.classes_[predicted_idx])

    probabilities = model.predict_proba(ordered_features)[0]
    class_probabilities = {
        str(encoder.classes_[i]): float(probabilities[i])
        for i in range(len(encoder.classes_))
    }

    leaf_id = int(model.apply(ordered_features)[0])

    node_indicator = model.decision_path(ordered_features)
    node_index = node_indicator.indices[node_indicator.indptr[0]: node_indicator.indptr[1]]

    tree = model.tree_

    decision_rules: List[Dict[str, Any]] = []
    used_features: List[str] = []

    for node_id in node_index:
        if tree.feature[node_id] == -2:
            continue

        feature_idx = int(tree.feature[node_id])
        feature_name = feature_names[feature_idx]
        threshold = float(tree.threshold[node_id])
        sample_value = float(ordered_features[0, feature_idx])

        if sample_value <= threshold:
            operator = "<="
            direction = "left"
        else:
            operator = ">"
            direction = "right"

        decision_rules.append(
            {
                "node_id": int(node_id),
                "feature": feature_name,
                "sample_value": sample_value,
                "threshold": threshold,
                "operator_taken": operator,
                "direction": direction,
            }
        )

        if feature_name not in used_features:
            used_features.append(feature_name)

    return {
        "sample_id": sample_id,
        "expected_class": sample.get("expected_class"),
        "predicted_class": predicted_class,
        "prediction_probability": class_probabilities.get(predicted_class),
        "leaf_id": leaf_id,
        "used_features_in_path": used_features,
        "decision_rules": decision_rules,
        "class_probabilities": class_probabilities,
    }


def main() -> None:
    model = joblib.load(MODEL_PATH)
    feature_names = list(joblib.load(FEATURE_NAMES_PATH))
    encoder = joblib.load(ENCODER_PATH)
    manifest = load_json(MANIFEST_PATH)

    output_dir = MODEL_DIR / "local_explanations"
    output_dir.mkdir(parents=True, exist_ok=True)

    for item in manifest:
        sample_id = item["sample_id"]
        result = explain_sample(sample_id, model, feature_names, encoder)

        output_path = output_dir / f"{sample_id}_explanation.json"
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

        print(
            f"[OK] {sample_id}: expected={result['expected_class']}, "
            f"predicted={result['predicted_class']}, "
            f"rules={len(result['decision_rules'])}"
        )


if __name__ == "__main__":
    main()