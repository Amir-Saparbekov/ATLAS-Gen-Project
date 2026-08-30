from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
EXPLANATIONS_DIR = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "local_explanations"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def get_available_explanations() -> List[Path]:
    if not EXPLANATIONS_DIR.exists():
        return []
    return sorted(EXPLANATIONS_DIR.glob("*_explanation.json"))


def main() -> None:
    st.set_page_config(page_title="ATLAS-Gen | Local Explainability", layout="wide")
    st.title("Local Explainability of the Model")
    st.caption("Local Interpretation of the Decision Path for Individual Samples")

    explanation_files = get_available_explanations()
    if not explanation_files:
        st.error("Файлы локальной интерпретации не найдены.")
        return

    options = {p.stem: p for p in explanation_files}
    selected_name = st.selectbox("Выберите explanation для sample", list(options.keys()))
    selected_path = options[selected_name]

    data: Dict[str, Any] = load_json(selected_path)

    st.subheader("Сводка предсказания")
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Sample ID", data.get("sample_id", "N/A"))
    with col2:
        st.metric("Ожидаемый класс", data.get("expected_class", "N/A"))
    with col3:
        st.metric("Предсказанный класс", data.get("predicted_class", "N/A"))
    with col4:
        prob = data.get("prediction_probability")
        st.metric("Вероятность", f"{prob:.4f}" if isinstance(prob, (int, float)) else "N/A")

    st.write(f"**Leaf ID:** {data.get('leaf_id', 'N/A')}")

    st.subheader("Признаки, использованные в пути решения")
    used_features = data.get("used_features_in_path", [])
    if used_features:
        st.write(", ".join(used_features))
    else:
        st.info("Использованные признаки не найдены.")

    st.subheader("Правила решения")
    rules = data.get("decision_rules", [])
    if rules:
        rules_df = pd.DataFrame(rules)
        st.dataframe(rules_df, width="stretch")

        st.markdown("### Путь решения в читаемом виде")
        for i, rule in enumerate(rules, start=1):
            st.write(
                f"{i}. `{rule['feature']}` {rule['operator_taken']} "
                f"`{rule['threshold']:.6f}` "
                f"(sample_value=`{rule['sample_value']:.6f}`, direction=`{rule['direction']}`)"
            )
    else:
        st.info("Правила решения не найдены.")

    st.subheader("Пояснения к интерпретации")
    st.markdown(
        """
- Это **локальная интерпретация** для одного sample.
- Она показывает точный путь, по которому sample прошел в Decision Tree.
- Эти правила объясняют, **как модель дошла до leaf**, а не причинную природу атаки.
- Более длинный путь обычно означает, что класс пришлось отделять от похожих классов по большему числу условий.
"""
    )



if __name__ == "__main__":
    main()
