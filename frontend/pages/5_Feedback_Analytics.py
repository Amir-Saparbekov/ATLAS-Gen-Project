from __future__ import annotations

from typing import Any, Dict, List, Optional

import pandas as pd
import requests
import streamlit as st


REVIEWS_API_URL = "http://127.0.0.1:8000/reviews"

VERDICT_LABELS = {
    "All": "Все",
    "confirmed_attack": "Подтвержденная атака",
    "false_positive": "Ложное срабатывание",
    "needs_review": "Требует проверки",
}

SOURCE_LABELS = {
    "All": "Все источники",
    "app_single": "Single Flow / app",
    "csv_batch": "CSV Batch",
}


def fetch_reviews(
    limit: int,
    verdict: Optional[str] = None,
    predicted_class: Optional[str] = None,
    review_source: Optional[str] = None,
) -> Dict[str, Any]:
    params: Dict[str, Any] = {"limit": limit}

    if verdict and verdict != "All":
        params["verdict"] = verdict
    if predicted_class and predicted_class != "All":
        params["predicted_class"] = predicted_class
    if review_source and review_source != "All":
        params["review_source"] = review_source

    response = requests.get(REVIEWS_API_URL, params=params, timeout=30)
    response.raise_for_status()
    return response.json()


def safe_value_counts(df: pd.DataFrame, col: str, out_col_1: str, out_col_2: str) -> pd.DataFrame:
    if col not in df.columns or df.empty:
        return pd.DataFrame(columns=[out_col_1, out_col_2])
    return df[col].fillna("UNKNOWN").value_counts().rename_axis(out_col_1).reset_index(name=out_col_2)


def main() -> None:
    st.set_page_config(page_title="ATLAS-Gen Feedback Analytics", layout="wide")
    st.title("ATLAS-Gen Feedback Analytics")
    st.caption("Слой аналитической обратной связи для analyst-in-the-loop решений")

    limit = st.sidebar.slider(
        "Максимум отзывов для загрузки",
        min_value=10,
        max_value=2000,
        value=200,
        step=10,
    )

    # Сначала грузим без фильтров, чтобы построить опции фильтрации
    try:
        raw_payload = fetch_reviews(limit=limit)
    except requests.HTTPError as e:
        st.error(f"Reviews API returned HTTP error: {e}")
        return
    except Exception as e:
        st.error(f"Не удалось загрузить отзывы: {e}")
        return

    raw_items = raw_payload.get("items", [])
    if not raw_items:
        st.warning("Записи отзывов в SQLite пока не найдены.")
        return

    raw_df = pd.DataFrame(raw_items)

    if "saved_at" in raw_df.columns:
        raw_df["saved_at"] = pd.to_datetime(raw_df["saved_at"], errors="coerce")

    verdict_options = ["All"] + sorted(
        [v for v in raw_df.get("verdict", pd.Series(dtype=str)).dropna().unique().tolist()]
    )
    class_options = ["All"] + sorted(
        [v for v in raw_df.get("predicted_class", pd.Series(dtype=str)).dropna().unique().tolist()]
    )
    source_options = ["All"] + sorted(
        [v for v in raw_df.get("review_source", pd.Series(dtype=str)).dropna().unique().tolist()]
    )

    selected_verdict = st.sidebar.selectbox(
        "Фильтр по вердикту",
        verdict_options,
        format_func=lambda x: VERDICT_LABELS.get(x, x),
    )
    selected_class = st.sidebar.selectbox(
        "Фильтр по предсказанному классу",
        class_options,
    )
    selected_source = st.sidebar.selectbox(
        "Фильтр по источнику отзыва",
        source_options,
        format_func=lambda x: SOURCE_LABELS.get(x, x),
    )

    # Повторно грузим уже с фильтрами, чтобы backend отдавал сразу нужную выборку
    try:
        payload = fetch_reviews(
            limit=limit,
            verdict=selected_verdict,
            predicted_class=selected_class,
            review_source=selected_source,
        )
    except requests.HTTPError as e:
        st.error(f"Reviews API returned HTTP error after filters: {e}")
        return
    except Exception as e:
        st.error(f"Не удалось загрузить отзывы после фильтрации: {e}")
        return

    reviews = payload.get("items", [])
    total_from_backend = int(payload.get("total", len(reviews)))

    if not reviews:
        st.warning("По выбранным фильтрам записи не найдены.")
        return

    df = pd.DataFrame(reviews)

    if "saved_at" in df.columns:
        df["saved_at"] = pd.to_datetime(df["saved_at"], errors="coerce")
        df = df.sort_values("saved_at", ascending=False)

    if "verdict" in df.columns:
        df["verdict_ru"] = df["verdict"].map(VERDICT_LABELS).fillna(df["verdict"])

    if "review_source" in df.columns:
        df["review_source_ru"] = df["review_source"].map(SOURCE_LABELS).fillna(df["review_source"])

    total_reviews = len(df)
    confirmed_count = int((df["verdict"] == "confirmed_attack").sum()) if "verdict" in df.columns else 0
    false_positive_count = int((df["verdict"] == "false_positive").sum()) if "verdict" in df.columns else 0
    needs_review_count = int((df["verdict"] == "needs_review").sum()) if "verdict" in df.columns else 0

    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        st.metric("Всего в выборке", total_reviews)
    with col2:
        st.metric("Всего по backend", total_from_backend)
    with col3:
        st.metric("Подтвержденные атаки", confirmed_count)
    with col4:
        st.metric("Ложные срабатывания", false_positive_count)
    with col5:
        st.metric("Требуют проверки", needs_review_count)

    st.subheader("Распределение по источнику отзыва")
    source_counts = safe_value_counts(df, "review_source_ru", "Источник", "Количество")
    if not source_counts.empty:
        st.dataframe(source_counts, width="stretch")
        st.bar_chart(source_counts.set_index("Источник")["Количество"])
    else:
        st.info("Данные по источникам отзывов отсутствуют.")

    st.subheader("Распределение вердиктов")
    verdict_counts = safe_value_counts(df, "verdict_ru", "Вердикт", "Количество")
    if not verdict_counts.empty:
        st.dataframe(verdict_counts, width="stretch")
        st.bar_chart(verdict_counts.set_index("Вердикт")["Количество"])
    else:
        st.info("Данные по вердиктам отсутствуют.")

    st.subheader("Распределение предсказанных классов")
    class_counts = safe_value_counts(df, "predicted_class", "Класс", "Количество")
    if not class_counts.empty:
        st.dataframe(class_counts, width="stretch")
        st.bar_chart(class_counts.set_index("Класс")["Количество"])
    else:
        st.info("Данные по предсказанным классам отсутствуют.")

    st.subheader("Записи отзывов")
    display_columns = [
        col
        for col in [
            "saved_at",
            "review_source_ru",
            "page_name",
            "sample_id",
            "batch_signature",
            "row_index",
            "flow_id",
            "predicted_class",
            "probability",
            "technique_id",
            "src_ip",
            "dst_ip",
            "verdict_ru",
            "analyst_comment",
        ]
        if col in df.columns
    ]
    st.dataframe(df[display_columns], width="stretch")

    csv_data = df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Скачать отфильтрованные отзывы в CSV",
        data=csv_data,
        file_name="review_feedback.csv",
        mime="text/csv",
    )

    st.subheader("Почему это важно")
    st.markdown(
        """
- `confirmed_attack` усиливает доверие к текущим детекциям.
- `false_positive` показывает, где система переоценивает угрозу.
- `needs_review` указывает на неоднозначные и пограничные случаи.
- `review_source` позволяет разделять отзывы из single-flow и CSV Batch.
- Со временем этот feedback можно использовать для настройки порогов, улучшения prompt и последующего дообучения.
"""
    )


if __name__ == "__main__":
    main()