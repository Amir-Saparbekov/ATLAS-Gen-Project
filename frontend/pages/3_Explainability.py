from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
IMPORTANCE_JSON_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_importance.json"
IMPORTANCE_CSV_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_importance.csv"


@st.cache_data
def load_importance_df() -> pd.DataFrame:
    if IMPORTANCE_CSV_PATH.exists():
        return pd.read_csv(IMPORTANCE_CSV_PATH)

    if IMPORTANCE_JSON_PATH.exists():
        with IMPORTANCE_JSON_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return pd.DataFrame(data)

    raise FileNotFoundError("Не найдены feature_importance.csv или feature_importance.json")


def main() -> None:
    st.set_page_config(page_title="ATLAS-Gen | Explainability", layout="wide")
    st.title("Global Explainability of the Model")
    st.caption("Global Feature Importance for the Final Decision Tree Model")

    df = load_importance_df().copy()
    df = df.sort_values("importance", ascending=False).reset_index(drop=True)

    top_n = st.slider("Сколько top-признаков показать", min_value=5, max_value=41, value=10, step=1)

    st.subheader("Наиболее важные признаки")
    st.dataframe(df.head(top_n), width="stretch")

    st.subheader("График важности признаков")
    chart_df = df.head(top_n).set_index("feature")
    st.bar_chart(chart_df["importance"])

    st.subheader("Пояснения к интерпретации")
    st.markdown(
        """
- Это **глобальная интерпретация**, а не объяснение отдельного sample.
- Она показывает, на какие признаки финальная Decision Tree чаще всего опирается в целом.
- Высокая важность означает, что признак часто влияет на разбиения дерева.
- Это **не объясняет**, почему один конкретный sample был классифицирован как DDoS или scanning.
"""
    )

    st.subheader("Полная таблица важности признаков")
    st.dataframe(df, width="stretch")

    csv_data = df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Скачать CSV с важностью признаков",
        data=csv_data,
        file_name="feature_importance.csv",
        mime="text/csv",
    )


if __name__ == "__main__":
    main()
