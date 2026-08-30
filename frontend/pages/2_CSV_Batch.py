from __future__ import annotations

import hashlib
import html
import json
from io import StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import pandas as pd
import requests
import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
FEATURE_NAMES_PATH = PROJECT_ROOT / "ml_models" / "final_decision_tree" / "feature_names.joblib"

BATCH_API_URL = "http://127.0.0.1:8000/predict_batch"
BATCH_LLM_API_URL = "http://127.0.0.1:8000/predict_batch_llm_summary"
HEALTH_URL = "http://127.0.0.1:8000/health"
REVIEWS_API_URL = "http://127.0.0.1:8000/reviews"

DEFAULT_OLLAMA_MODEL = "t-tech/T-lite-it-2.1:q5_0"

OPTIONAL_CONTEXT_COLUMNS = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "timestamp",
    "flow_id",
]


@st.cache_data
def load_feature_names() -> List[str]:
    return list(joblib.load(FEATURE_NAMES_PATH))


def init_state() -> None:
    defaults = {
        "csv_input_signature": None,
        "csv_last_llm_model": None,
        "csv_batch_response": None,
        "csv_llm_summary": None,
        "csv_health": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def reset_all_analysis_state(new_signature: str | None = None, llm_model_name: str | None = None) -> None:
    st.session_state["csv_input_signature"] = new_signature
    st.session_state["csv_last_llm_model"] = llm_model_name
    st.session_state["csv_batch_response"] = None
    st.session_state["csv_llm_summary"] = None


def reset_llm_state_only(llm_model_name: str | None = None) -> None:
    st.session_state["csv_last_llm_model"] = llm_model_name
    st.session_state["csv_llm_summary"] = None


def sync_state_for_inputs(file_signature: str, llm_model_name: str) -> None:
    prev_file_signature = st.session_state.get("csv_input_signature")
    prev_llm_model = st.session_state.get("csv_last_llm_model")

    if prev_file_signature != file_signature:
        reset_all_analysis_state(new_signature=file_signature, llm_model_name=llm_model_name)
        return

    if prev_llm_model != llm_model_name:
        reset_llm_state_only(llm_model_name=llm_model_name)


def render_styles() -> None:
    st.markdown(
        """
        <style>
        .ag-card {
            border: 1px solid rgba(255,255,255,0.10);
            border-radius: 18px;
            padding: 16px 18px;
            background: rgba(255,255,255,0.02);
            min-height: 96px;
        }
        .ag-card-label {
            font-size: 0.9rem;
            opacity: 0.72;
            margin-bottom: 8px;
        }
        .ag-card-value {
            font-size: 1.55rem;
            font-weight: 700;
            line-height: 1.2;
        }
        .ag-box {
            border: 1px solid rgba(255,255,255,0.10);
            border-radius: 18px;
            padding: 18px 20px;
            background: rgba(255,255,255,0.02);
        }
        .ag-box-title {
            font-size: 1rem;
            font-weight: 700;
            margin-bottom: 10px;
        }
        .ag-pill {
            display: inline-block;
            margin: 4px 8px 4px 0;
            padding: 8px 12px;
            border-radius: 999px;
            border: 1px solid rgba(255,255,255,0.14);
            background: rgba(255,255,255,0.03);
            font-size: 0.92rem;
        }
        .ag-subtle {
            font-size: 0.92rem;
            opacity: 0.75;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_metric_card(label: str, value: str) -> None:
    st.markdown(
        f"""
        <div class="ag-card">
            <div class="ag-card-label">{html.escape(label)}</div>
            <div class="ag-card-value">{html.escape(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_text_box(title: str, text: str) -> None:
    safe_text = html.escape(text or "").replace("\n", "<br>")
    st.markdown(
        f"""
        <div class="ag-box">
            <div class="ag-box-title">{html.escape(title)}</div>
            <div>{safe_text}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_pills_with_counts(mapping: Dict[str, int], empty_text: str = "Нет данных") -> None:
    if not mapping:
        st.info(empty_text)
        return

    pills = []
    for key, value in mapping.items():
        pills.append(
            f'<span class="ag-pill">{html.escape(str(key))}: {html.escape(str(value))}</span>'
        )
    st.markdown("".join(pills), unsafe_allow_html=True)


def build_file_signature(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()


def _normalize_for_signature(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _normalize_for_signature(value[key])
            for key in sorted(value.keys(), key=lambda x: str(x))
        }
    if isinstance(value, list):
        return [_normalize_for_signature(item) for item in value]
    if isinstance(value, tuple):
        return [_normalize_for_signature(item) for item in value]
    if isinstance(value, float):
        return float(value)
    if isinstance(value, (int, str, bool)) or value is None:
        return value
    return str(value)


def build_request_signature(namespace: str, payload: Any) -> str:
    normalized = {
        "namespace": namespace,
        "payload": _normalize_for_signature(payload),
    }
    raw = json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_csv(df: pd.DataFrame, feature_names: List[str]) -> List[str]:
    return [col for col in feature_names if col not in df.columns]


def build_context_from_row(row: pd.Series) -> Dict[str, Any]:
    context: Dict[str, Any] = {}

    for col in OPTIONAL_CONTEXT_COLUMNS:
        if col not in row.index:
            continue

        value = row[col]
        if pd.isna(value):
            continue

        if col in {"src_port", "dst_port", "protocol"}:
            context[col] = int(value)
        else:
            context[col] = str(value)

    return context


def build_batch_rows(df: pd.DataFrame, feature_names: List[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []

    for _, row in df.iterrows():
        features = [float(row[name]) for name in feature_names]
        context = build_context_from_row(row)

        item: Dict[str, Any] = {"features": features}
        if context:
            item["context"] = context

        rows.append(item)

    return rows


def build_results_df(results: List[Dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for idx, item in enumerate(results):
        rows.append(
            {
                "_item_idx": idx,
                "row_index": item.get("row_index"),
                "http_status": item.get("http_status"),
                "predicted_class": item.get("predicted_class"),
                "probability": item.get("probability"),
                "technique_id": extract_technique_id(item),
                "src_ip": item.get("src_ip"),
                "dst_ip": item.get("dst_ip"),
                "flow_id": item.get("flow_id"),
                "error": item.get("error"),
            }
        )
    return pd.DataFrame(rows)


def _to_int_mapping(mapping: Any) -> Dict[str, int]:
    if not isinstance(mapping, dict):
        return {}

    normalized: Dict[str, int] = {}
    for key, value in mapping.items():
        if key is None:
            continue
        try:
            count = int(value)
        except Exception:
            continue
        if count <= 0:
            continue
        normalized[str(key)] = count
    return normalized


def _format_count_mapping(mapping: Any, limit: Optional[int] = None) -> str:
    normalized = _to_int_mapping(mapping)
    if not normalized:
        return "нет данных"

    items = sorted(normalized.items(), key=lambda kv: (-kv[1], kv[0]))
    if limit is not None:
        items = items[:limit]

    return ", ".join(f"{key} — {count}" for key, count in items)

ATTACK_CLASS_DISPLAY = {
    "DDoS": "DDoS",
    "DoS": "DoS",
    "Reconnaissance": "Разведка",
    "scanning": "Сканирование",
    "password": "Подбор пароля SSH",
    "Brute Force": "Brute Force SSH",
    "Bot": "Bot",
    "Benign": "Benign",
}

MITRE_MAPPED_ATTACK_CLASSES = {
    "DDoS",
    "DoS",
    "Reconnaissance",
    "scanning",
    "password",
    "Brute Force",
}


MITRE_TECHNIQUE_BY_CLASS = {
    "DDoS": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
    },
    "DoS": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
    },
    "Reconnaissance": {
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
    },
    "scanning": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "password": {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
    },
    "Brute Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
}

MITRE_NEXT_STEPS_BY_CLASS = {
    "password": [
        {
            "step_id": "T1078",
            "step_name": "Valid Accounts",
            "reason": "После попыток подбора пароля нужно проверить, не появились ли успешные входы и новые сессии.",
            "priority": "Средний",
        }
    ],
    "Brute Force": [
        {
            "step_id": "T1078",
            "step_name": "Valid Accounts",
            "reason": "После brute-force активности нужно проверить успешные входы, новые сессии и легитимность источника.",
            "priority": "Высокий",
        }
    ],
    "scanning": [
        {
            "step_id": "T1190",
            "step_name": "Exploit Public-Facing Application",
            "reason": "После обнаружения сетевых сервисов возможны попытки эксплуатации доступных web/app-сервисов.",
            "priority": "Средний",
        },
        {
            "step_id": "T1133",
            "step_name": "External Remote Services",
            "reason": "После discovery нужно проверить попытки подключения к найденным удалённым сервисам.",
            "priority": "Средний",
        },
    ],
    "Reconnaissance": [
        {
            "step_id": "T1046",
            "step_name": "Network Service Discovery",
            "reason": "После активной разведки возможна детализация доступных сетевых сервисов и портов.",
            "priority": "Средний",
        },
        {
            "step_id": "T1190",
            "step_name": "Exploit Public-Facing Application",
            "reason": "После внешнего сканирования возможны попытки эксплуатации найденных публичных сервисов.",
            "priority": "Средний",
        },
    ],
}


def _display_attack_class_name(value: Any) -> str:
    text = str(value).strip()
    return ATTACK_CLASS_DISPLAY.get(text, text or "—")


def build_mitre_rows_from_summary(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    class_distribution = _to_int_mapping(summary.get("attack_class_distribution", {}) or {})
    rows: List[Dict[str, Any]] = []

    for class_name, count in class_distribution.items():
        info = MITRE_TECHNIQUE_BY_CLASS.get(class_name)
        if not info:
            continue

        rows.append(
            {
                "class_name": _display_attack_class_name(class_name),
                "technique_id": info["technique_id"],
                "technique_name": info["technique_name"],
                "count": count,
            }
        )

    return rows


def build_safe_mitre_coverage_text(summary: Dict[str, Any]) -> str:
    attack_rows = int(summary.get("attack_rows", 0) or 0)
    class_distribution = _to_int_mapping(summary.get("attack_class_distribution", {}) or {})

    if attack_rows <= 0 or not class_distribution:
        return "MITRE ATT&CK не применяется: атакующие классы в CSV не обнаружены."

    mapped_rows = build_mitre_rows_from_summary(summary)
    mapped_total = sum(int(row.get("count", 0) or 0) for row in mapped_rows)

    mapped_parts = [
        f"{row['technique_id']} ({row['technique_name']}) — {row['count']}"
        for row in mapped_rows
    ]

    unmapped = {
        class_name: count
        for class_name, count in class_distribution.items()
        if class_name not in MITRE_TECHNIQUE_BY_CLASS
    }

    parts = [
        f"MITRE покрытие сформировано для {mapped_total} из {attack_rows} атакующих строк."
    ]

    if mapped_parts:
        parts.append("Покрытые техники: " + "; ".join(mapped_parts) + ".")

    if unmapped:
        parts.append(
            "Не сопоставлены с MITRE в текущей mapping-логике: "
            + _format_attack_class_mapping(unmapped)
            + "."
        )

    return "\n\n".join(parts)

def build_next_step_rows_from_summary(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    class_distribution = _to_int_mapping(summary.get("attack_class_distribution", {}) or {})
    rows: List[Dict[str, Any]] = []

    for class_name, count in class_distribution.items():
        current = MITRE_TECHNIQUE_BY_CLASS.get(class_name)
        next_steps = MITRE_NEXT_STEPS_BY_CLASS.get(class_name, [])

        if not current or not next_steps:
            continue

        for step in next_steps:
            rows.append(
                {
                    "source_class": _display_attack_class_name(class_name),
                    "current_technique": current["technique_id"],
                    "step_id": step["step_id"],
                    "step_name": step["step_name"],
                    "source_count": count,
                    "priority": step["priority"],
                    "reason": step["reason"],
                }
            )

    return rows


def build_safe_next_steps_text(summary: Dict[str, Any]) -> str:
    rows = build_next_step_rows_from_summary(summary)

    if not rows:
        return (
            "Связанные техники / возможное развитие не определены для текущего набора классов. "
            "Это не отменяет MITRE-покрытие текущих атак."
        )

    parts = []
    for row in rows:
        parts.append(
            f"{row['source_class']} ({row['current_technique']}) → "
            f"{row['step_id']} ({row['step_name']}): {row['reason']}"
        )

    return "\n\n".join(parts)


def _format_attack_class_mapping(mapping: Any, limit: Optional[int] = None) -> str:
    normalized = _to_int_mapping(mapping)
    if not normalized:
        return "нет данных"

    items = sorted(normalized.items(), key=lambda kv: (-kv[1], kv[0]))
    if limit is not None:
        items = items[:limit]

    return ", ".join(
        f"{_display_attack_class_name(key)} — {count}"
        for key, count in items
    )


def _has_tied_attack_leaders(summary: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(summary, dict):
        return False

    class_distribution = _to_int_mapping(summary.get("attack_class_distribution", {}) or {})
    if len(class_distribution) < 2:
        return False

    max_count = max(class_distribution.values())
    return sum(1 for count in class_distribution.values() if count == max_count) > 1


def build_mitre_mapping_note(summary: Dict[str, Any]) -> str:
    class_distribution = _to_int_mapping(summary.get("attack_class_distribution", {}) or {})
    attack_rows = int(summary.get("attack_rows", 0) or 0)

    if not class_distribution or attack_rows <= 0:
        return ""

    unmapped = {
        class_name: count
        for class_name, count in class_distribution.items()
        if class_name not in MITRE_MAPPED_ATTACK_CLASSES
    }

    if not unmapped:
        return ""

    unmapped_total = sum(unmapped.values())
    mapped_total = max(attack_rows - unmapped_total, 0)

    return (
        f"MITRE покрытие сформировано для {mapped_total} из {attack_rows} атакующих строк. "
        f"Не сопоставлены с MITRE в текущей mapping-логике: "
        f"{_format_attack_class_mapping(unmapped)}."
    )


def _dominance_text(class_distribution: Any) -> str:
    classes = _to_int_mapping(class_distribution)
    if not classes:
        return "Доминирующий класс не определён."

    max_count = max(classes.values())
    leaders = [name for name, count in classes.items() if count == max_count]

    if len(leaders) == 1:
        return f"Доминирующий класс: {leaders[0]} — {max_count} строк."

    leaders_text = ", ".join(
        _display_attack_class_name(name)
        for name in sorted(leaders)
    )
    return (
        f"Единственной доминирующей атаки нет: несколько классов имеют одинаковый максимум "
        f"({leaders_text} — по {max_count} строк). Это mixed/multi-attack сценарий."
    )


def build_short_overview_text(summary: Dict[str, Any]) -> str:
    attack_rows = int(summary.get("attack_rows", 0) or 0)
    total_rows = int(summary.get("total_rows", 0) or 0)
    ratio = float(summary.get("attack_ratio", 0.0) or 0.0)
    class_distribution = summary.get("attack_class_distribution", {}) or {}
    top_dst_ports = summary.get("top_dst_ports", {}) or {}
    top_dst_ips = summary.get("top_dst_ips", {}) or {}

    if total_rows == 0:
        return "CSV не содержит строк для анализа."

    if attack_rows == 0:
        return (
            f"В загруженном CSV обработано {total_rows} строк. "
            "Атакующие классы не обнаружены, преобладает benign-трафик."
        )

    return (
        f"Обработано строк: {total_rows}. Атакующие строки: {attack_rows} из {total_rows} "
        f"({ratio * 100:.1f}%).\n"
        f"Распределение атакующих классов: {_format_attack_class_mapping(class_distribution)}.\n"
        f"{_dominance_text(class_distribution)}\n"
        f"Наиболее частые целевые узлы: {_format_count_mapping(top_dst_ips, limit=6)}.\n"
        f"Наиболее частые целевые порты: {_format_count_mapping(top_dst_ports, limit=6)}."
    )


def build_safe_plain_interpretation(summary: Dict[str, Any]) -> str:
    total_rows = int(summary.get("total_rows", 0) or 0)
    attack_rows = int(summary.get("attack_rows", 0) or 0)
    ratio = float(summary.get("attack_ratio", 0.0) or 0.0)
    class_distribution = summary.get("attack_class_distribution", {}) or {}
    top_dst_ips = summary.get("top_dst_ips", {}) or {}
    top_dst_ports = summary.get("top_dst_ports", {}) or {}

    if total_rows == 0:
        return "CSV не содержит строк для анализа."

    if attack_rows == 0:
        return (
            f"В CSV обработано {total_rows} строк. Атакующие классы не обнаружены; "
            "это benign-like набор данных."
        )

    return (
        f"В загруженном CSV обработано {total_rows} строк. {attack_rows} строк "
        f"классифицированы как атакующие, что составляет {ratio * 100:.1f}%.\n"
        f"Распределение атакующих классов: {_format_attack_class_mapping(class_distribution)}.\n"
        f"{_dominance_text(class_distribution)}\n"
        f"Наиболее часто затронутые цели: {_format_count_mapping(top_dst_ips, limit=6)}.\n"
        f"Основные целевые порты: {_format_count_mapping(top_dst_ports, limit=6)}."
    )


def build_safe_manual_validation(summary: Dict[str, Any]) -> str:
    checks: List[str] = []
    top_dst_ips = _to_int_mapping(summary.get("top_dst_ips", {}) or {})
    top_dst_ports = _to_int_mapping(summary.get("top_dst_ports", {}) or {})
    class_distribution = _to_int_mapping(summary.get("attack_class_distribution", {}) or {})

    if top_dst_ips:
        top_ip, top_ip_count = sorted(top_dst_ips.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        checks.append(
            f"Проверить {top_ip} как наиболее часто затронутую цель: {top_ip_count} записей."
        )

    if top_dst_ports:
        checks.append(
            f"Сопоставить активность по целевым портам ({_format_count_mapping(top_dst_ports, limit=6)}) "
            "с журналами firewall, web/FTP/SSH и SIEM."
        )

    if class_distribution:
        counts = set(class_distribution.values())
        if len(counts) == 1 and len(class_distribution) > 1:
            checks.append(
                "Проверить, что равномерное распределение классов не является следствием "
                "тестовой/синтетической структуры CSV."
            )
        else:
            checks.append(
                "Проверить классы с наибольшим числом строк и подтвердить их по журналам инфраструктуры."
            )

    checks.append(
        "Рассматривать predicted next steps как гипотезы MITRE-графа, а не как подтверждённые события."
    )

    return "\n".join(f"{idx}. {point}" for idx, point in enumerate(checks, start=1))


def build_safe_confirmed_findings(summary: Dict[str, Any]) -> str:
    total_rows = int(summary.get("total_rows", 0) or 0)
    attack_rows = int(summary.get("attack_rows", 0) or 0)
    ratio = float(summary.get("attack_ratio", 0.0) or 0.0)

    parts = [
        (
            f"В CSV обработано {total_rows} строк. Из них {attack_rows} строк "
            f"классифицированы как атакующие ({ratio * 100:.1f}%)."
        ),
        (
            "Распределение атакующих классов: "
            f"{_format_attack_class_mapping(summary.get('attack_class_distribution', {}) or {})}."
        ),
        f"Частые цели: {_format_count_mapping(summary.get('top_dst_ips', {}) or {}, limit=8)}.",
        f"Частые целевые порты: {_format_count_mapping(summary.get('top_dst_ports', {}) or {}, limit=8)}.",
    ]

    mitre_note = build_mitre_mapping_note(summary)
    if mitre_note:
        parts.append(mitre_note)

    return "\n\n".join(parts)


def _text_block_value(value: Any) -> str:
    """
    Safely converts LLM/backend text blocks to plain string.

    Backend/LLM may return:
    - string
    - list of strings
    - dict-like structured payload
    - None

    UI must not crash on any of these.
    """
    if value is None:
        return ""

    if isinstance(value, str):
        return value.strip()

    if isinstance(value, list):
        return "\n".join(
            str(item).strip()
            for item in value
            if str(item).strip()
        )

    if isinstance(value, dict):
        parts: List[str] = []
        for key, item in value.items():
            if item is None:
                continue
            if isinstance(item, list):
                joined = "; ".join(str(x).strip() for x in item if str(x).strip())
                if joined:
                    parts.append(joined)
            else:
                text = str(item).strip()
                if text:
                    parts.append(text)
        return "\n".join(parts)

    return str(value).strip()

def sanitize_batch_llm_text(value: Any, summary: Optional[Dict[str, Any]] = None) -> str:
    text = _text_block_value(value)

    replacements = {
        "MITRE coverage": "Покрытие MITRE ATT&CK",
        "Прогнозируемые следующие шаги": "Связанные техники / возможное развитие",
        "прогнозируемые следующие шаги": "связанные техники / возможное развитие",
        "Это прогноз, а не подтвержденный факт по текущему CSV.": (
            "Это прогноз по MITRE-графу, а не подтверждённое действие в текущем CSV."
        ),
        "Это прогноз, а не подтверждённый факт по текущему CSV.": (
            "Это прогноз по MITRE-графу, а не подтверждённое действие в текущем CSV."
        ),
        "злоумышленник проверяет": "источник активности проверяет",
        "дальнейшие шаги злоумышленника": "возможные дальнейшие действия источника активности",
    }

    if _has_tied_attack_leaders(summary):
        replacements.update(
            {
                "Наиболее частая атака — DDoS": (
                    "Единственной доминирующей атаки нет: несколько классов имеют одинаковое количество записей"
                ),
                "наиболее частая атака — DDoS": (
                    "единственной доминирующей атаки нет: несколько классов имеют одинаковое количество записей"
                ),
                "Наиболее часто встречается DDoS": (
                    "Единственной доминирующей атаки нет: несколько классов имеют одинаковое количество записей"
                ),
                "наиболее часто встречается DDoS": (
                    "единственной доминирующей атаки нет: несколько классов имеют одинаковое количество записей"
                ),
                "Наиболее часто встречаются DDoS-атаки": (
                    "Единственной доминирующей атаки нет: несколько классов имеют одинаковое количество записей"
                ),
                "наиболее часто встречаются DDoS-атаки": (
                    "единственной доминирующей атаки нет: несколько классов имеют одинаковое количество записей"
                ),
            }
        )

    for old, new in replacements.items():
        text = text.replace(old, new)

    return text.strip()

def call_backend_health() -> Optional[Dict[str, Any]]:
    try:
        response = requests.get(HEALTH_URL, timeout=10)
        response.raise_for_status()
        return response.json()
    except Exception:
        return None


def call_backend_predict_batch(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    request_signature = build_request_signature(
        namespace="frontend_predict_batch_request_v1",
        payload={
            "endpoint": "predict_batch",
            "rows": rows,
        },
    )

    response = requests.post(
        BATCH_API_URL,
        json={
            "rows": rows,
            "request_signature": request_signature,
        },
        timeout=300,
    )
    response.raise_for_status()

    result = response.json()
    if isinstance(result, dict):
        result["_frontend_request_signature"] = request_signature
    return result


def call_backend_predict_batch_llm_summary(
    narrative_payload: Dict[str, Any],
    model_name: str,
    timeout: int = 240,
) -> Dict[str, Any]:
    request_signature = build_request_signature(
        namespace="frontend_predict_batch_llm_summary_request_v1",
        payload={
            "endpoint": "predict_batch_llm_summary",
            "model_name": model_name,
            "narrative_payload": narrative_payload,
        },
    )

    response = requests.post(
        BATCH_LLM_API_URL,
        json={
            "narrative_payload": narrative_payload,
            "model_name": model_name,
            "timeout": timeout,
            "request_signature": request_signature,
        },
        timeout=timeout + 30,
    )
    response.raise_for_status()
    return response.json()


REVIEW_VERDICT_OPTIONS = {
    "Подтвержденная атака": "confirmed_attack",
    "Ложное срабатывание": "false_positive",
    "Требует проверки": "needs_review",
}


def extract_technique_id(item: Dict[str, Any]) -> Optional[str]:
    direct_keys = [
        "technique_id",
        "mitre_technique_id",
        "mitre_short_id",
        "short_id",
    ]
    for key in direct_keys:
        value = item.get(key)
        if value:
            return str(value)

    nested_candidates = [
        item.get("technique"),
        item.get("mitre"),
        item.get("mitre_technique"),
        item.get("primary_technique"),
        item.get("technique_info"),
    ]

    raw_response = item.get("raw_response")
    if isinstance(raw_response, dict):
        nested_candidates.extend(
            [
                raw_response.get("technique_info"),
                raw_response.get("technique"),
                raw_response.get("mitre"),
                raw_response.get("mitre_technique"),
                raw_response.get("primary_technique"),
            ]
        )

    for obj in nested_candidates:
        if isinstance(obj, dict):
            for key in ["short_id", "technique_id", "id"]:
                value = obj.get(key)
                if value:
                    return str(value)

    return None


def build_row_option_label(item: Dict[str, Any], fallback_idx: int) -> str:
    row_index = item.get("row_index")
    predicted_class = item.get("predicted_class") or "UNKNOWN"
    flow_id = item.get("flow_id") or "no-flow-id"
    src_ip = item.get("src_ip") or "no-src"
    dst_ip = item.get("dst_ip") or "no-dst"

    if row_index is None:
        row_part = f"row ? / item {fallback_idx}"
    else:
        row_part = f"row {row_index}"

    return f"{row_part} | {predicted_class} | {src_ip} → {dst_ip} | {flow_id}"


def save_csv_batch_review(review_payload: Dict[str, Any]) -> Dict[str, Any]:
    response = requests.post(
        REVIEWS_API_URL,
        json=review_payload,
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def render_backend_health(health: Optional[Dict[str, Any]]) -> None:
    st.markdown("## Статус сервисов")

    if not health:
        st.error("Backend недоступен. Проверь, что FastAPI запущен и отвечает на /health.")
        return

    ml_loaded = bool(health.get("ml_model_loaded", False))
    neo4j_connected = bool(health.get("neo4j_connected", False))
    ollama_connected = bool(health.get("ollama_connected", False))
    batch_llm_ready = bool(health.get("batch_llm_service_ready", False))

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("ML model", "OK" if ml_loaded else "OFF")
    with c2:
        render_metric_card("Neo4j", "OK" if neo4j_connected else "OFF")
    with c3:
        render_metric_card("Ollama", "OK" if ollama_connected else "OFF")
    with c4:
        render_metric_card("Batch LLM", "OK" if batch_llm_ready else "OFF")

    if not ml_loaded:
        st.error("ML-модель не загружена в backend. Batch-анализ не сможет работать.")
    elif not neo4j_connected:
        st.warning("Neo4j недоступен. Основной batch-анализ будет работать, но часть расширенной логики может быть ограничена.")
    elif not ollama_connected:
        st.warning("Ollama недоступна. Batch-анализ будет работать, но общая LLM-сводка может не сформироваться.")


def render_backend_cache_status(prefix: str, payload: Dict[str, Any]) -> None:
    cache_meta = payload.get("_cache", {}) if isinstance(payload, dict) else {}
    hit = bool(cache_meta.get("hit", False))
    source = str(cache_meta.get("source", "") or "").strip()

    if hit and source:
        st.success(f"{prefix} загружен из backend-кэша ({source}).")
    elif hit:
        st.success(f"{prefix} загружен из backend-кэша.")
    else:
        st.success(f"{prefix} успешно получен от backend.")


def render_batch_state_messages(summary: Dict[str, Any]) -> None:
    total_rows = int(summary.get("total_rows", 0))
    attack_rows = int(summary.get("attack_rows", 0))
    benign_rows = int(summary.get("benign_rows", 0))
    error_rows = int(summary.get("error_rows", 0))

    if total_rows == 0:
        st.warning("CSV обработан, но в результате нет строк. Проверь содержимое файла.")
        return

    if error_rows > 0 and error_rows < total_rows:
        st.warning(
            f"Частичная обработка: {error_rows} строк не удалось обработать, "
            f"но остальные строки были проанализированы."
        )
    elif error_rows == total_rows:
        st.error("Ни одна строка не была обработана успешно. Проверь структуру CSV и доступность backend.")
        return

    if attack_rows == 0 and benign_rows > 0:
        st.info(
            "Атакующие классы не обнаружены. "
            "В текущем CSV преобладает benign-трафик, поэтому общая LLM-сводка не требуется."
        )


def render_primary_overview(summary: Dict[str, Any], llm_summary: Optional[Dict[str, Any]]) -> None:
    st.markdown("## Основной результат")

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Всего строк", str(summary.get("total_rows", 0)))
    with c2:
        render_metric_card("Атакующие строки", str(summary.get("attack_rows", 0)))
    with c3:
        render_metric_card("Доля атакующего трафика", f"{summary.get('attack_ratio', 0.0) * 100:.1f}%")
    with c4:
        render_metric_card("Найденные классы атак", str(len(summary.get("detected_attack_classes", []))))

    st.markdown("### Короткий вывод")
    render_text_box("Сводка по CSV", build_short_overview_text(summary))

    # Основной экран показывает детерминированную сводку из backend summary.
    # Raw LLM executive_summary не выводится здесь, чтобы не дублировать и не конфликтовать
    # с подтверждёнными числовыми данными CSV.

    st.markdown("### Найденные классы угроз")
    render_pills_with_counts(
        summary.get("attack_class_distribution", {}),
        empty_text="Атакующие классы не обнаружены.",
    )


def render_recommendations_first(llm_summary: Optional[Dict[str, Any]], summary: Dict[str, Any]) -> None:
    st.markdown("## Рекомендации")

    if llm_summary and llm_summary.get("recommendation_text_ru"):
        render_text_box(
        "Рекомендации по всему CSV",
        sanitize_batch_llm_text(llm_summary.get("recommendation_text_ru", ""), summary=summary),
    )
        return

    actions = summary.get("batch_conclusion", {}).get("recommended_actions", [])
    if actions:
        render_text_box(
            "Приоритетные действия",
            "\n".join([f"{i}. {x}" for i, x in enumerate(actions, start=1)]),
        )
    else:
        st.info("Рекомендации пока не сформированы.")


def render_llm_batch_summary(
    narrative_payload: Dict[str, Any],
    llm_model_name: str,
    llm_available: bool,
    attack_rows: int,
    summary: Dict[str, Any],
) -> None:
    st.markdown("## Интеллектуальная сводка ATLAS-Gen")
    st.caption("Единая аналитическая интерпретация по результатам пакетного анализа CSV")

    if attack_rows == 0:
        st.info("В этом CSV атакующие классы не обнаружены, поэтому формировать общую LLM-сводку не требуется.")
        return

    if not llm_available:
        st.warning("Ollama или backend LLM service недоступны. Общая LLM-сводка временно не может быть сформирована.")
        return

    if st.button(
        "Сформировать LLM-сводку по всему CSV",
        type="primary",
        key="csv_batch_llm_button",
    ):
        try:
            with st.spinner("Backend формирует общую LLM-сводку по CSV..."):
                llm_summary = call_backend_predict_batch_llm_summary(
                    narrative_payload=narrative_payload,
                    model_name=llm_model_name,
                    timeout=240,
                )
            st.session_state["csv_llm_summary"] = llm_summary
        except requests.HTTPError as e:
            st.error(f"Backend LLM returned HTTP error: {e}")
            return
        except Exception as e:
            st.error(f"Не удалось получить общую LLM-сводку: {e}")
            return

    llm_summary = st.session_state.get("csv_llm_summary")
    if not llm_summary:
        st.info("Нажми кнопку выше, чтобы получить единый LLM-вывод по всему CSV.")
        return

    render_backend_cache_status("LLM-сводка", llm_summary)

    if not llm_summary.get("ok", False):
        st.warning("LLM ответила, но часть содержания была восстановлена безопасными шаблонами.")

    tab1, tab2 = st.tabs(["Что это значит", "Подтверждено данными"])

    with tab1:
        col1, col2 = st.columns(2)
        with col1:
            render_text_box("Простая интерпретация", build_safe_plain_interpretation(summary))
        with col2:
            render_text_box("Что нужно проверить вручную", build_safe_manual_validation(summary))

    with tab2:
        col3, col4 = st.columns(2)
        with col3:
            render_text_box("Подтверждено данными", build_safe_confirmed_findings(summary))
            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
            render_text_box(
                "Покрытие MITRE ATT&CK",
                build_safe_mitre_coverage_text(summary),
            )
        with col4:
            render_text_box(
                "Связанные техники / возможное развитие",
                build_safe_next_steps_text(summary),
            )


def render_key_entities(tables: Dict[str, Any], summary: Dict[str, Any]) -> None:
    st.markdown("## Ключевые сущности")

    top_src_df = pd.DataFrame(tables.get("src_ip_df", []))
    top_dst_df = pd.DataFrame(tables.get("dst_ip_df", []))
    top_port_df = pd.DataFrame(tables.get("dst_port_df", []))

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("**Частые источники src_ip**")
        if not top_src_df.empty:
            st.dataframe(top_src_df, width="stretch", hide_index=True)
        else:
            st.info("Нет данных.")
    with c2:
        st.markdown("**Частые цели dst_ip**")
        if not top_dst_df.empty:
            st.dataframe(top_dst_df, width="stretch", hide_index=True)
        else:
            st.info("Нет данных.")
    with c3:
        st.markdown("**Частые целевые порты**")
        if not top_port_df.empty:
            st.dataframe(top_port_df, width="stretch", hide_index=True)
        else:
            st.info("Нет данных.")

    t1, t2 = st.tabs(["Покрытие MITRE ATT&CK", "Связанные техники / возможное развитие"])

    with t1:
        mitre_df = pd.DataFrame(tables.get("mitre_df", []))

        if mitre_df.empty:
            mitre_df = pd.DataFrame(build_mitre_rows_from_summary(summary))

        if not mitre_df.empty:
            display_cols = [
                col for col in ["class_name", "technique_id", "technique_name", "count"]
                if col in mitre_df.columns
            ]

            st.dataframe(
                mitre_df[display_cols].rename(
                    columns={
                        "class_name": "Класс атаки",
                        "technique_id": "Техника",
                        "technique_name": "Название",
                        "count": "Кол-во",
                    }
                ),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("MITRE ATT&CK техники по этому CSV не были определены.")

    with t2:
        next_steps_df = pd.DataFrame(tables.get("next_steps_df", []))

        if next_steps_df.empty:
            next_steps_df = pd.DataFrame(build_next_step_rows_from_summary(summary))

        if not next_steps_df.empty:
            display_cols = [
                col for col in [
                    "source_class",
                    "current_technique",
                    "step_id",
                    "step_name",
                    "source_count",
                    "priority",
                    "reason",
                ]
                if col in next_steps_df.columns
            ]

            st.dataframe(
                next_steps_df[display_cols].rename(
                    columns={
                        "source_class": "Текущий класс",
                        "current_technique": "Текущая техника",
                        "step_id": "Связанная техника",
                        "step_name": "Название",
                        "source_count": "Строк текущего класса",
                        "priority": "Приоритет проверки",
                        "reason": "Что проверить",
                    }
                ),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("Связанные техники / возможное развитие по текущему CSV не определены.")


def render_deterministic_summary(summary: Dict[str, Any]) -> None:
    conclusion = summary.get("batch_conclusion", {}) or {}
    total_rows = int(summary.get("total_rows", 0) or 0)
    attack_rows = int(summary.get("attack_rows", 0) or 0)
    attack_ratio = float(summary.get("attack_ratio", 0.0) or 0.0)

    with st.expander("Техническая агрегированная сводка", expanded=False):
        c1, c2, c3 = st.columns(3)
        with c1:
            render_metric_card("Уровень риска", str(conclusion.get("risk_level", "не определен")))
        with c2:
            render_metric_card("Атакующие строки", f"{attack_rows} из {total_rows}")
        with c3:
            render_metric_card("Доля атакующего трафика", f"{attack_ratio * 100:.1f}%")

        render_text_box(
            "Распределение классов",
            _format_count_mapping(summary.get("attack_class_distribution", {}) or {}),
        )

        tab1, tab2 = st.tabs(["Backend-сводка", "Контекст"])
        with tab1:
            render_text_box(
                "Исполнительная сводка",
                sanitize_batch_llm_text(conclusion.get("executive_summary", "Нет итогового вывода."), summary=summary),
            )
        with tab2:
            render_text_box(
                "Операционный контекст",
                sanitize_batch_llm_text(
                    conclusion.get("operational_context", "Нет данных."),
                    summary=summary,
                ),
            )

            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)

            render_text_box(
                "MITRE ATT&CK",
                build_safe_mitre_coverage_text(summary),
            )

            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)

            render_text_box(
                "Связанные техники / возможное развитие",
                build_safe_next_steps_text(summary),
            )


def render_drilldown(results: List[Dict[str, Any]], batch_signature: Optional[str]) -> None:
    st.markdown("## Детальный drill-down")

    results_df = build_results_df(results)
    if results_df.empty:
        st.info("Нет результатов для отображения.")
        return

    left, right = st.columns([2, 1])
    with left:
        class_options = ["Все"] + sorted(results_df["predicted_class"].dropna().unique().tolist())
        selected_class = st.selectbox(
            "Фильтр по классу",
            class_options,
            key="csv_batch_drilldown_class_filter",
        )

    with right:
        view_mode = st.selectbox(
            "Показать строки",
            ["Только атакующие", "Все строки", "Только ошибки"],
            index=0,
            key="csv_batch_drilldown_view_mode",
        )

    filtered_df = results_df.copy()

    if view_mode == "Только атакующие":
        filtered_df = filtered_df[
            ~filtered_df["predicted_class"].isin(["Benign", "ERROR", "HTTP_ERROR", "UNKNOWN"])
        ]
    elif view_mode == "Только ошибки":
        filtered_df = filtered_df[
            (filtered_df["http_status"].isna()) | (filtered_df["predicted_class"].isin(["ERROR", "HTTP_ERROR"]))
        ]

    if selected_class != "Все":
        filtered_df = filtered_df[filtered_df["predicted_class"] == selected_class]

    if filtered_df.empty:
        st.info("По текущим фильтрам строки не найдены.")
        return

    visible_df = filtered_df.drop(columns=["_item_idx"], errors="ignore")
    st.dataframe(visible_df, width="stretch", hide_index=True)

    csv_bytes = visible_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Скачать текущую таблицу в CSV",
        data=csv_bytes,
        file_name="csv_batch_filtered_results.csv",
        mime="text/csv",
        key="csv_batch_filtered_results_download",
    )



def main() -> None:
    st.set_page_config(page_title="ATLAS-Gen | Пакетный анализ CSV", layout="wide")
    render_styles()
    init_state()

    st.title("Пакетный анализ CSV")
    st.caption("Пакетный анализ CSV-файлов с 41 Flow-признаком через backend pipeline.")

    feature_names = load_feature_names()

    llm_model_name = DEFAULT_OLLAMA_MODEL

    health = call_backend_health()
    st.session_state["csv_health"] = health

    uploaded_file = st.file_uploader(
        "Загрузите CSV-файл",
        type=["csv"],
        key="csv_batch_file_uploader",
    )

    render_backend_health(health)
    st.caption(f"LLM model (Ollama): {llm_model_name}")
    st.markdown("---")

    if uploaded_file is None:
        st.info("Загрузите CSV-файл, чтобы начать пакетный анализ.")
        return

    file_bytes = uploaded_file.getvalue()
    input_signature = build_file_signature(file_bytes)
    sync_state_for_inputs(input_signature, llm_model_name)

    try:
        content = file_bytes.decode("utf-8")
        df = pd.read_csv(StringIO(content))
    except UnicodeDecodeError:
        st.error("Не удалось декодировать CSV как UTF-8. Сохрани файл в UTF-8 и попробуй снова.")
        return
    except Exception as e:
        st.error(f"Не удалось прочитать CSV: {e}")
        return

    if df.empty:
        st.warning("CSV загружен, но не содержит строк для анализа.")
        return

    with st.expander("Предпросмотр CSV", expanded=False):
        st.dataframe(df.head(), width="stretch", hide_index=True)

    missing = validate_csv(df, feature_names)
    if missing:
        st.error(f"Отсутствуют обязательные feature-колонки: {missing}")
        return

    extra_cols = [col for col in df.columns if col not in feature_names + OPTIONAL_CONTEXT_COLUMNS]
    if extra_cols:
        st.warning(f"Лишние колонки будут проигнорированы моделью: {extra_cols}")

    backend_ready = bool(health and health.get("ml_model_loaded", False))

    if st.button(
        "Запустить пакетный анализ",
        type="primary",
        key="csv_batch_run_button",
        disabled=not backend_ready,
    ):
        try:
            rows = build_batch_rows(df, feature_names)
            with st.spinner("Backend анализирует CSV через /predict_batch..."):
                response_json = call_backend_predict_batch(rows)

            st.session_state["csv_batch_response"] = response_json
            st.session_state["csv_llm_summary"] = None
        except requests.HTTPError as e:
            st.error(f"Backend returned HTTP error: {e}")
            return
        except Exception as e:
            st.error(f"Не удалось выполнить batch-анализ: {e}")
            return

    batch_response = st.session_state.get("csv_batch_response")
    if not batch_response:
        return

    items = batch_response.get("items", []) or []
    summary = batch_response.get("summary", {}) or {}
    tables = batch_response.get("tables", {}) or {}
    narrative_payload = batch_response.get("narrative_payload", {}) or {}
    llm_summary = st.session_state.get("csv_llm_summary")

    render_backend_cache_status("Batch-анализ", batch_response)
    render_batch_state_messages(summary)

    render_primary_overview(summary, llm_summary)
    st.markdown("---")

    llm_available = bool(
        health
        and health.get("ollama_connected", False)
        and health.get("batch_llm_service_ready", False)
    )

    render_recommendations_first(llm_summary, summary)
    st.markdown("---")

    render_llm_batch_summary(
        narrative_payload=narrative_payload,
        llm_model_name=llm_model_name,
        llm_available=llm_available,
        attack_rows=int(summary.get("attack_rows", 0)),
        summary=summary,
    )
    st.markdown("---")

    render_key_entities(tables, summary)
    st.markdown("---")

    render_deterministic_summary(summary)
    st.markdown("---")

    render_drilldown(
    results=items,
    batch_signature=batch_response.get("_frontend_request_signature"),
)


if __name__ == "__main__":
    main()
