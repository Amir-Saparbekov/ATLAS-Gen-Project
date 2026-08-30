from __future__ import annotations

import streamlit as st


def main() -> None:
    pages = [
        st.Page("pages/7_Live_Monitoring.py", title="Live-мониторинг"),
        st.Page("pages/8_Incident_Review.py", title="Расследование инцидента"),
        st.Page("pages/9_SOC_Incident_Inbox.py", title="Центр SOC-инцидентов"),
        st.Page("pages/6_PCAP_Analysis.py", title="Анализ PCAP"),
        st.Page("pages/2_CSV_Batch.py", title="Пакетный анализ CSV"),
        st.Page("pages/3_Explainability.py", title="Explainability"),
        st.Page("pages/4_Local_Explainability.py", title="Local Explainability"),
    ]

    navigation = st.navigation(pages)
    navigation.run()


if __name__ == "__main__":
    main()
