import os
import requests
import time
import json
from typing import Any, Dict, List, Tuple

import pandas as pd
import streamlit as st

# === ATLAS-GEN FRONTEND PRODUCT UI HELPERS START ===
def _atlas_frontend_debug_enabled() -> bool:
    """Hide raw developer diagnostics unless explicitly enabled."""
    try:
        env_value = str(os.getenv("ATLAS_FRONTEND_DEBUG", "")).strip().lower()
        return env_value in {"1", "true", "yes", "on"} or bool(st.session_state.get("atlas_frontend_debug", False))
    except Exception:
        return False


def _atlas_dev_json(title: str, data) -> None:
    if not _atlas_frontend_debug_enabled():
        return
    with st.expander(title or "Developer diagnostics", expanded=False):
        st.json(data)


def _atlas_dev_code(title: str, value: str, language: str = "text") -> None:
    if not _atlas_frontend_debug_enabled():
        return
    with st.expander(title or "Developer diagnostics", expanded=False):
        st.code(value, language=language)
# === ATLAS-GEN FRONTEND PRODUCT UI HELPERS END ===

import re
from time_display_utils import format_kz_datetime
from soc_llm_report_ui import render_soc_llm_report as _render_canonical_soc_llm_report


def _inject_soc_frontend_polish_css() -> None:
    st.markdown(
        """
        <style>
        /* Не обрезать значения st.metric */
        div[data-testid="stMetricValue"] {
            white-space: normal !important;
            overflow: visible !important;
            text-overflow: unset !important;
            line-height: 1.15 !important;
            word-break: break-word !important;
        }

        div[data-testid="stMetricValue"] > div {
            white-space: normal !important;
            overflow: visible !important;
            text-overflow: unset !important;
            word-break: break-word !important;
        }

        div[data-testid="stMetricLabel"] {
            white-space: normal !important;
            overflow: visible !important;
            text-overflow: unset !important;
        }

        /* Общая читаемость */
        .soc-muted {
            color: #9ca3af;
            font-size: 0.92rem;
            line-height: 1.45;
        }

        .soc-evidence {
            white-space: normal;
            word-break: break-word;
            line-height: 1.45;
        }

        .soc-full-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.92rem;
            line-height: 1.35;
            margin-top: 0.5rem;
            margin-bottom: 1rem;
        }

        .soc-full-table th {
            text-align: left;
            padding: 8px 10px;
            border-bottom: 1px solid #374151;
            background: #1f2937;
            color: #d1d5db;
            vertical-align: top;
            white-space: normal;
        }

        .soc-full-table td {
            padding: 8px 10px;
            border-bottom: 1px solid #1f2937;
            vertical-align: top;
            white-space: normal;
            word-break: break-word;
        }

        .soc-full-table tr:hover td {
            background: rgba(255, 255, 255, 0.03);
        }

        .soc-critical {
            border-left: 4px solid #ef4444;
            padding-left: 12px;
        }

        .soc-warning {
            border-left: 4px solid #f59e0b;
            padding-left: 12px;
        }

        .soc-ok {
            border-left: 4px solid #10b981;
            padding-left: 12px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )




def _ru_bool(value) -> str:
    return "Да" if bool(value) else "Нет"


def _ru_attack_label(value) -> str:
    mapping = {
        "Benign": "Нормальный трафик",
        "Mixed attack-like traffic": "Смешанная атакующая активность",
        "No confirmed attack-like traffic": "Нормальный трафик",
        "No processed model-ready windows": "Недостаточно данных для итоговой сводки",
        "DDoS": "DDoS",
        "DoS": "DoS",
        "scanning": "Сканирование",
        "Reconnaissance": "Разведка",
        "password": "Подбор пароля",
        "Brute Force": "Brute Force SSH",
    }
    return mapping.get(str(value), str(value))


def _ru_pattern_label(value) -> str:
    mapping = {
        "many_source_or_spoofed_flood": "Много источников / возможный spoofed traffic",
        "single_source_service_pressure": "Один источник / service pressure",
        "inbound_flood": "Входящий flood-трафик",
        "inbound_port_scan": "Сканирование портов",
        "ssh_bruteforce": "SSH Brute Force",
        "ssh_password_guessing": "Подбор пароля SSH",
        "outbound_response_fanout": "Исходящий response fan-out",
    }
    return mapping.get(str(value), str(value))






# === ATLAS-GEN FINAL SOC UI HELPERS START ===



def _soc_safe_text(value, default: str = "—") -> str:
    if value is None:
        return default
    value = str(value).strip()
    return value if value else default


def _soc_safe_int(value, default: int = 0) -> int:
    try:
        return int(float(str(value).replace(" ", "").replace(",", ".")))
    except Exception:
        return default


def _soc_percent(value) -> str:
    try:
        return f"{float(value) * 100:.1f}%"
    except Exception:
        return "—"


def _soc_ru_bool(value) -> str:
    if isinstance(value, str):
        return "Да" if value.strip().lower() in {"true", "yes", "1", "да"} else "Нет"
    return "Да" if bool(value) else "Нет"


def _soc_status_ru(value) -> str:
    mapping = {
        "running": "Идёт захват",
        "stopped": "Остановлена",
        "starting": "Запускается",
        "stopping": "Останавливается",
        "error": "Ошибка",
    }
    return mapping.get(str(value).lower(), _soc_safe_text(value))


def _soc_attack_ru(value) -> str:
    mapping = {
        "Benign": "Нормальный трафик",
        "Mixed attack-like traffic": "Смешанная атакующая активность",
        "No confirmed attack-like traffic": "Нормальный трафик",
        "No processed model-ready windows": "Недостаточно данных для итоговой сводки",
        "DDoS": "DDoS",
        "DoS": "DoS",
        "scanning": "Сканирование",
        "Reconnaissance": "Разведка",
        "password": "Подбор пароля",
        "Brute Force": "Brute Force SSH",
        "Bot": "Bot-like / C2-like beaconing",
        "Bot-like / C2-like beaconing": "Bot-like / C2-like beaconing",
    }
    return mapping.get(str(value), _soc_safe_text(value))


def _soc_pattern_ru(value) -> str:
    mapping = {
        "many_source_or_spoofed_flood": "Много источников / возможный spoofed traffic",
        "single_source_service_pressure": "Один источник / service pressure",
        "inbound_flood": "Входящий flood-трафик",
        "inbound_port_scan": "Сканирование портов",
        "outbound_response_fanout": "Исходящий response fan-out",
        "ssh_bruteforce": "Brute Force SSH",
        "ssh_password_guessing": "Подбор пароля SSH",
        "aggressive_reconnaissance": "Интенсивная разведка",
        "confirmed_bot_like_beaconing": "Bot-like / C2-like beaconing",
        "slowlorris_like_dos": "DoS / service pressure",
        "—": "—",
        "-": "—",
    }
    return mapping.get(str(value), _soc_safe_text(value))


def _soc_severity_ru(value) -> str:
    mapping = {
        "high": "Высокая",
        "medium": "Средняя",
        "low": "Низкая",
        "critical": "Критическая",
    }
    return mapping.get(str(value).lower(), _soc_safe_text(value))


def _soc_category_ru(value) -> str:
    mapping = {
        "availability": "Доступность",
        "reconnaissance": "Разведка",
        "credential_access": "Доступ к учётным данным",
        "multi_attack": "Мультиатака",
    }
    return mapping.get(str(value).lower(), _soc_safe_text(value))


def _soc_proto_label_patch23(value) -> str:
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    return text if text else "—"


def _soc_clean_text_patch23(value) -> str:
    import re

    text = str(value if value is not None else "")

    def _auth_repl(match):
        src = match.group("src")
        dst = match.group("dst")
        port = match.group("port")
        proto_raw = match.group("proto")
        proto = "TCP" if proto_raw == "6" else "UDP" if proto_raw == "17" else proto_raw
        return f"{src} → {dst}:{port} / {proto}"

    text = re.sub(
        r"auth:ssh:(?P<src>[^\s>]+)->(?P<dst>[^:\s]+):(?P<port>\d+):(?P<proto>\d+)",
        _auth_repl,
        text,
    )

    text = text.replace("proto 6", "TCP")
    text = text.replace("proto 17", "UDP")
    text = text.replace("/ proto 6 /", "/ TCP /")
    text = text.replace("/ proto 17 /", "/ UDP /")
    text = text.replace("credential_access", "Доступ к учётным данным")
    text = text.replace("source ports", "исходных портов")
    text = text.replace("unique source ports", "уникальных исходных портов")
    text = text.replace("уникальных source ports", "уникальных исходных портов")
    text = text.replace("login-rate", "частоту входа")
    text = text.replace("ограничить ограничения частоты входа", "ограничить частоту входа")
    return text


def _soc_types_text(value) -> str:
    if isinstance(value, list):
        items = [x for x in value if str(x).strip()]
    elif isinstance(value, str):
        items = [x.strip() for x in value.split(",") if x.strip()]
    else:
        return "—"

    labels = []
    seen = set()
    for item in items:
        label = _soc_attack_ru(item)
        key = str(label).strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        labels.append(label)

    return ", ".join(labels) or "—"


def _soc_target_from_window(window: Dict[str, Any]) -> str:
    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(window):
        return _atlas_bot_ui_target_p1c(window)

    auth_target = _atlas_auth_ui_p2_target_label(window, None) if "_atlas_auth_ui_p2_target_label" in globals() else None
    if auth_target:
        return _soc_clean_text_patch23(auth_target)

    pattern = _soc_safe_text(window.get("attack_pattern_type"), "")
    detected = _soc_types_text(window.get("detected_attack_types"))

    if "Сканирование" in detected or pattern == "inbound_port_scan":
        pair = window.get("top_scan_pair") if isinstance(window.get("top_scan_pair"), dict) else {}
        src = pair.get("src_ip") or "—"
        dst = pair.get("dst_ip") or "—"
        proto = _soc_proto_label_patch23(pair.get("protocol") or "—")
        ports = pair.get("unique_dst_ports") or "—"
        samples = pair.get("sample_dst_ports") or []
        sample_txt = ", ".join(str(x) for x in samples[:12]) if isinstance(samples, list) and samples else "—"
        return f"{src} → {dst} / {proto} / целевых портов={ports} / пример портов={sample_txt}"

    target = window.get("top_flood_target") if isinstance(window.get("top_flood_target"), dict) else {}
    dst = target.get("dst_ip") or "—"
    port = target.get("dst_port") or "—"
    proto = _soc_proto_label_patch23(target.get("protocol") or "—")
    flows = target.get("flow_count") or window.get("flow_count_extracted") or "—"
    share = _soc_percent(target.get("target_share"))
    return f"{dst}:{port} / {proto} / flow={flows} / доля цели={share}"




def _rename_soc_columns(df):
    try:
        if not isinstance(df, pd.DataFrame):
            df = pd.DataFrame(df)
        mapping = {
            "received_at": "Время получения",
            "created_at": "Время создания",
            "updated_at": "Время обновления",
            "flows": "Flow-потоки",
            "flow_count": "Flow-потоки",
            "model_ready": "Готово для модели",
            "verdict": "Вердикт",
            "risk": "Риск",
            "risk_level": "Риск",
            "primary_attack": "Основная атака",
            "multi_attack": "Мультиатака",
            "detected_types": "Обнаруженные типы",
            "attack_pattern": "Паттерн атаки",
            "pattern_type": "Паттерн атаки",
            "reason": "Причина / evidence",
            "evidence": "Доказательство",
            "target_or_pair": "Цель / пара",
            "top_flood_target": "Главная flood-цель",
            "top_scan_pair": "Главная scan-пара",
            "severity": "Критичность",
            "status": "Статус",
            "category": "Категория",
            "title": "Название",
            "summary": "Краткое описание",
            "target_key": "Ключ цели",
            "alerts_count": "Кол-во alerts",
            "windows_count": "Кол-во окон",
            "src_ip": "Source IP",
            "dst_ip": "Destination IP",
            "dst_port": "Destination port",
            "unique_src_ips": "Уникальные source IP",
            "unique_dst_ips": "Уникальные destination IP",
            "unique_dst_ports": "Уникальные destination ports",
            "score": "Score",
        }
        df = df.rename(columns={c: mapping.get(c, c) for c in df.columns})

        if "Вердикт" in df.columns:
            df["Вердикт"] = df["Вердикт"].apply(_soc_attack_ru)
        if "Основная атака" in df.columns:
            df["Основная атака"] = df["Основная атака"].apply(_soc_attack_ru)
        if "Паттерн атаки" in df.columns:
            df["Паттерн атаки"] = df["Паттерн атаки"].apply(_soc_pattern_ru)
        if "Мультиатака" in df.columns:
            df["Мультиатака"] = df["Мультиатака"].apply(_soc_ru_bool)
        if "Критичность" in df.columns:
            df["Критичность"] = df["Критичность"].apply(_soc_severity_ru)
        if "Категория" in df.columns:
            df["Категория"] = df["Категория"].apply(_soc_category_ru)
        if "Статус" in df.columns:
            df["Статус"] = df["Статус"].apply(lambda x: "Новый" if str(x).lower() == "new" else _soc_status_ru(x))
        if "Обнаруженные типы" in df.columns:
            df["Обнаруженные типы"] = df["Обнаруженные типы"].apply(_soc_types_text)
        return df
    except Exception:
        return df





# === ATLAS-GEN RECON UI DISPLAY HELPERS START ===
def _atlas_ui_safe_text_v1(value, default="—"):
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _atlas_ui_proto_v1(value):
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    return text if text else "—"


def _atlas_ui_first_pattern_v1(obj):
    if not isinstance(obj, dict):
        return {}, {}

    patterns = obj.get("attack_patterns_detected")
    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), dict) else {}

    if not isinstance(patterns, list) or not patterns:
        patterns = evidence.get("attack_patterns_detected")

    if isinstance(patterns, list) and patterns:
        selected = None
        for p in patterns:
            if isinstance(p, dict) and (
                str(p.get("pattern_type") or "") == "aggressive_reconnaissance"
                or str(p.get("verdict") or "") == "Reconnaissance"
                or str((p.get("details") or {}).get("scan_depth") or "") == "aggressive_reconnaissance"
            ):
                selected = p
                break

        if selected is None:
            selected = patterns[0] if isinstance(patterns[0], dict) else {}

        details = selected.get("details") if isinstance(selected.get("details"), dict) else {}
        return selected, details

    pattern = {
        "pattern_type": obj.get("attack_pattern_type"),
        "verdict": obj.get("final_file_verdict") or obj.get("dominant_verdict") or obj.get("verdict"),
    }
    details = obj.get("attack_pattern_details") if isinstance(obj.get("attack_pattern_details"), dict) else {}
    return pattern, details


def _atlas_ui_is_recon_v1(obj):
    if not isinstance(obj, dict):
        return False

    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), dict) else {}
    pattern, details = _atlas_ui_first_pattern_v1(obj)

    values = [
        obj.get("final_file_verdict"),
        obj.get("dominant_verdict"),
        obj.get("verdict"),
        obj.get("attack_class_for_mitre"),
        obj.get("current_technique_id"),
        obj.get("current_technique_name"),
        obj.get("title"),
        obj.get("summary"),
        obj.get("target_key"),
        evidence.get("final_file_verdict"),
        evidence.get("scan_like_verdict"),
        evidence.get("primary_attack_verdict"),
        pattern.get("pattern_type"),
        pattern.get("verdict"),
        details.get("scan_depth"),
    ]

    joined = " ".join(str(v or "") for v in values).lower()

    return (
        "reconnaissance" in joined
        or "active scanning" in joined
        or "aggressive_reconnaissance" in joined
        or "t1595" in joined
        or joined.startswith("recon:")
    )


def _atlas_ui_target_label_v1(obj, fallback="—"):
    auth_target = _atlas_auth_ui_p2_target_label(obj, None) if "_atlas_auth_ui_p2_target_label" in globals() else None
    if auth_target:
        return auth_target
    if not isinstance(obj, dict):
        return fallback

    pattern, details = _atlas_ui_first_pattern_v1(obj)

    if _atlas_ui_is_recon_v1(obj) and isinstance(details, dict) and details:
        src = _atlas_ui_safe_text_v1(details.get("src_ip"))
        dst = _atlas_ui_safe_text_v1(details.get("dst_ip"))
        proto = _atlas_ui_proto_v1(details.get("protocol"))
        ports = details.get("unique_dst_ports")
        flows = details.get("flow_count")

        parts = [f"{src} → {dst}", proto]

        if ports not in [None, ""]:
            parts.append(f"портов={ports}")
        if flows not in [None, ""]:
            parts.append(f"flow={flows}")

        return " / ".join(parts)

    return fallback or _atlas_ui_safe_text_v1(obj.get("target_key"))


def _atlas_ui_alert_title_v1(alert):
    if _atlas_ui_is_recon_v1(alert):
        return "Обнаружена активная разведка"
    title = _atlas_ui_safe_text_v1(alert.get("title"), "")
    if "_soc_alert_title_ru" in globals() and callable(globals().get("_soc_alert_title_ru")):
        return globals()["_soc_alert_title_ru"](title)
    return title or "Оповещение"


def _atlas_ui_incident_title_v1(incident):
    if _atlas_ui_is_recon_v1(incident):
        return "Разведка / Active Scanning — активное сканирование инфраструктуры"
    title = _atlas_ui_safe_text_v1(incident.get("title"), "")
    if "_soc_incident_title_ru" in globals() and callable(globals().get("_soc_incident_title_ru")):
        return globals()["_soc_incident_title_ru"](title)
    return title or "Инцидент"
# === ATLAS-GEN RECON UI DISPLAY HELPERS END ===


def _soc_response_hint(window: Dict[str, Any]) -> str:
    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(window):
        return _atlas_bot_ui_action_p1c(window)
    auth_action = _atlas_auth_ui_p2_action(window) if "_atlas_auth_ui_p2_action" in globals() else None
    if auth_action:
        return auth_action
    types = _soc_types_text(window.get("detected_attack_types"))
    pattern = _soc_safe_text(window.get("attack_pattern_type"), "")
    if _atlas_ui_is_recon_v1(window):
        return "Проверить источник разведки, глубину сканирования, затронутые порты/сервисы и наличие последующих попыток эксплуатации."
    if "DDoS" in types:
        return "Проверить перегрузку сервиса, PPS/flow rate, rate limiting и firewall/upstream filtering. Не блокировать один IP без PCAP-валидации: возможны spoofed/random-source источники."
    if "DoS" in types or "service_pressure" in pattern:
        return "Проверить количество соединений, логи сервиса, лимиты подключений и доступность целевого порта."
    if "Сканирование" in types or "scanning" in types or pattern == "inbound_port_scan":
        return "Проверить источник сканирования, список затронутых портов и разрешённость активности. При неподтверждённой легитимности ограничить доступ источника."
    return "Сопоставить evidence с PCAP/Wireshark, firewall-логами и журналами целевого хоста."






















# === ATLAS-GEN FINAL SOC UI HELPERS END ===

# === ATLAS-GEN FINAL READABILITY OVERRIDES START ===
# Этот блок переопределяет часть UI-helper'ов выше без удаления старого кода.
# Цель: убрать мелкий серый текст, обрезания, англоязычные заголовки и сделать страницу удобной для SOC-аналитика.

def _soc_html(value: Any) -> str:
    import html
    if value is None:
        return "—"
    return html.escape(str(value), quote=True)


def _soc_final_css() -> None:
    st.markdown(
        """
        <style>
        .block-container {
            max-width: 1720px;
            padding-top: 1.25rem;
            padding-bottom: 2.5rem;
        }

        h1 { font-size: 2.45rem !important; line-height: 1.15 !important; }
        h2 { font-size: 1.75rem !important; margin-top: 1.35rem !important; }
        h3 { font-size: 1.35rem !important; }

        /* Streamlit caption по умолчанию слишком мелкий и серый. Для SOC-страницы делаем его читаемым. */
        div[data-testid="stCaptionContainer"],
        div[data-testid="stCaptionContainer"] p,
        div[data-testid="stCaptionContainer"] span {
            font-size: 1.00rem !important;
            line-height: 1.55 !important;
            color: #cbd5e1 !important;
            opacity: 1 !important;
        }

        div[data-testid="stMarkdownContainer"],
        div[data-testid="stMarkdownContainer"] p,
        div[data-testid="stMarkdownContainer"] li {
            font-size: 1.00rem;
            line-height: 1.55;
        }

        div[data-testid="stMetricValue"],
        div[data-testid="stMetricValue"] > div,
        div[data-testid="stMetricLabel"] {
            white-space: normal !important;
            overflow: visible !important;
            text-overflow: unset !important;
            word-break: break-word !important;
            opacity: 1 !important;
        }

        .soc-note {
            border: 1px solid #334155;
            border-left: 5px solid #38bdf8;
            border-radius: 12px;
            padding: 12px 14px;
            margin: 10px 0 14px 0;
            background: rgba(15, 23, 42, 0.82);
            color: #e5e7eb;
            font-size: 1.00rem;
            line-height: 1.55;
        }

        .soc-kpi-grid {
            display: grid;
            grid-template-columns: repeat(5, minmax(180px, 1fr));
            gap: 12px;
            margin: 0.75rem 0 1rem 0;
        }

        @media (max-width: 1300px) {
            .soc-kpi-grid { grid-template-columns: repeat(2, minmax(220px, 1fr)); }
        }

        .soc-kpi-card {
            border: 1px solid #374151;
            border-radius: 14px;
            padding: 14px 16px;
            background: rgba(17, 24, 39, 0.88);
            min-height: 104px;
        }

        .soc-kpi-label {
            color: #cbd5e1;
            font-size: 0.95rem;
            font-weight: 650;
            margin-bottom: 7px;
        }

        .soc-kpi-value {
            color: #ffffff;
            font-size: 1.70rem;
            font-weight: 750;
            line-height: 1.18;
            word-break: break-word;
        }

        .soc-kpi-danger { border-left: 5px solid #ef4444; }
        .soc-kpi-warning { border-left: 5px solid #f59e0b; }
        .soc-kpi-ok { border-left: 5px solid #10b981; }

        .soc-card {
            border: 1px solid #475569;
            border-radius: 14px;
            padding: 16px 18px;
            margin: 12px 0 16px 0;
            background: rgba(15, 23, 42, 0.92);
            box-shadow: 0 2px 10px rgba(0,0,0,0.18);
        }

        .soc-card-high { border-left: 6px solid #ef4444; }
        .soc-card-medium { border-left: 6px solid #f59e0b; }
        .soc-card-low { border-left: 6px solid #10b981; }

        .soc-card-title {
            font-size: 1.08rem;
            font-weight: 800;
            margin-bottom: 0.60rem;
            color: #ffffff;
            line-height: 1.35;
        }

        .soc-chip {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 999px;
            border: 1px solid #64748b;
            background: #0f172a;
            margin-right: 7px;
            margin-bottom: 7px;
            font-size: 0.92rem;
            color: #e5e7eb;
        }

        .soc-muted {
            color: #cbd5e1;
            font-size: 0.98rem;
            line-height: 1.55;
            opacity: 1;
        }

        .soc-evidence {
            color: #f8fafc;
            font-size: 1.00rem;
            line-height: 1.55;
            white-space: normal;
            word-break: break-word;
            margin-top: 4px;
        }

        .soc-action {
            color: #fef3c7;
            font-size: 1.00rem;
            line-height: 1.55;
            margin-top: 4px;
        }

        .soc-table-wrap { overflow-x: auto; width: 100%; }
        table.soc-full-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.95rem;
            line-height: 1.45;
            margin-top: 0.5rem;
            margin-bottom: 1rem;
            table-layout: fixed;
        }
        table.soc-full-table th {
            text-align: left;
            padding: 10px 11px;
            border-bottom: 1px solid #475569;
            background: #1e293b;
            color: #f8fafc;
            vertical-align: top;
            white-space: normal;
            word-break: keep-all;
        }
        table.soc-full-table td {
            padding: 10px 11px;
            border-bottom: 1px solid #334155;
            vertical-align: top;
            color: #f8fafc;
            white-space: normal;
            word-break: break-word;
        }
        table.soc-full-table tr:hover td { background: rgba(255, 255, 255, 0.045); }

        /* Узкие таблицы Streamlit/HTML не должны превращать слова в вертикальный текст. */
        table.soc-full-table th:nth-child(2), table.soc-full-table td:nth-child(2),
        table.soc-full-table th:nth-child(3), table.soc-full-table td:nth-child(3),
        table.soc-full-table th:nth-child(4), table.soc-full-table td:nth-child(4),
        table.soc-full-table th:nth-child(5), table.soc-full-table td:nth-child(5) {
            min-width: 92px;
            word-break: normal;
            overflow-wrap: anywhere;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _display_full_text_table(data, *, max_html_rows: int = 80, **kwargs) -> None:
    """Таблица без обрезания текста. Для больших таблиц — безопасный fallback на st.dataframe."""
    try:
        df = data if isinstance(data, pd.DataFrame) else pd.DataFrame(data)
        if df.empty:
            st.info("Нет данных для отображения.")
            return
        if len(df) <= max_html_rows:
            html = df.to_html(index=False, escape=True, classes="soc-full-table", border=0)
            st.markdown(f'<div class="soc-table-wrap">{html}</div>', unsafe_allow_html=True)
            return
        st.dataframe(df, width="stretch", **{k: v for k, v in kwargs.items() if k != "hide_index"})
    except Exception as exc:
        st.warning(f"Не удалось отобразить таблицу без обрезания: {exc}")
        st.write(data)



# === ATLAS-GEN RECON UI DISPLAY HELPERS V2 START ===
def _atlas_ui_text_v2(value, default="—"):
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _atlas_ui_proto_v2(value):
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    return text if text else "—"


def _atlas_ui_evidence_v2(obj):
    if isinstance(obj, dict) and isinstance(obj.get("evidence"), dict):
        return obj.get("evidence") or {}
    return {}


def _atlas_ui_patterns_v2(obj):
    if not isinstance(obj, dict):
        return []

    evidence = _atlas_ui_evidence_v2(obj)

    for value in [
        obj.get("attack_patterns_detected"),
        evidence.get("attack_patterns_detected"),
    ]:
        if isinstance(value, list) and value:
            return [x for x in value if isinstance(x, dict)]

    pattern_type = obj.get("attack_pattern_type")
    details = obj.get("attack_pattern_details") if isinstance(obj.get("attack_pattern_details"), dict) else {}

    if pattern_type or details:
        return [{
            "pattern_type": pattern_type,
            "verdict": obj.get("final_file_verdict") or obj.get("dominant_verdict") or obj.get("verdict"),
            "details": details,
        }]

    return []


def _atlas_ui_first_recon_pattern_v2(obj):
    patterns = _atlas_ui_patterns_v2(obj)

    for p in patterns:
        details = p.get("details") if isinstance(p.get("details"), dict) else {}
        if (
            str(p.get("pattern_type") or "") == "aggressive_reconnaissance"
            or str(p.get("verdict") or "") == "Reconnaissance"
            or str(details.get("scan_depth") or "") == "aggressive_reconnaissance"
        ):
            return p, details

    if patterns:
        p = patterns[0]
        details = p.get("details") if isinstance(p.get("details"), dict) else {}
        return p, details

    return {}, {}


def _atlas_ui_is_recon_v2(obj):
    if not isinstance(obj, dict):
        return False

    evidence = _atlas_ui_evidence_v2(obj)
    pattern, details = _atlas_ui_first_recon_pattern_v2(obj)

    values = [
        obj.get("title"),
        obj.get("summary"),
        obj.get("final_file_verdict"),
        obj.get("dominant_verdict"),
        obj.get("primary_attack_verdict"),
        obj.get("attack_class_for_mitre"),
        obj.get("dominant_attack_class_for_mitre"),
        obj.get("current_technique_id"),
        obj.get("current_technique_name"),
        obj.get("target_key"),
        evidence.get("final_file_verdict"),
        evidence.get("scan_like_verdict"),
        evidence.get("primary_attack_verdict"),
        evidence.get("final_file_reason"),
        pattern.get("pattern_type"),
        pattern.get("verdict"),
        details.get("scan_depth"),
    ]

    joined = " ".join(str(v or "") for v in values).lower()

    return (
        "reconnaissance" in joined
        or "active scanning" in joined
        or "aggressive_reconnaissance" in joined
        or "t1595" in joined
    )




def _atlas_ui_alert_title_v2(alert):
    if _atlas_ui_is_recon_v2(alert):
        return "Обнаружена активная разведка"

    raw = _atlas_ui_text_v2(alert.get("title"), "")
    if "_soc_alert_title_ru" in globals() and callable(globals().get("_soc_alert_title_ru")):
        return globals()["_soc_alert_title_ru"](raw)
    return raw or "Оповещение"


def _atlas_ui_incident_title_v2(incident):
    if _atlas_ui_is_recon_v2(incident):
        return "Разведка / Active Scanning — активное сканирование инфраструктуры"

    raw = _atlas_ui_text_v2(incident.get("title"), "")
    if "_soc_incident_title_ru" in globals() and callable(globals().get("_soc_incident_title_ru")):
        return globals()["_soc_incident_title_ru"](raw)
    return raw or "Инцидент"
# === ATLAS-GEN RECON UI DISPLAY HELPERS V2 END ===


# === ATLAS-GEN RU EVIDENCE DISPLAY V3 START ===
def _atlas_ru_text_v3(value, default="—"):
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _atlas_ru_proto_v3(value):
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    return text if text else "—"


def _atlas_ru_pct_v3(value):
    try:
        return f"{float(value) * 100:.1f}%"
    except Exception:
        return "—"


def _atlas_ru_candidate_payloads_v3(obj):
    if not isinstance(obj, dict):
        return []

    payloads = [obj]

    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), dict) else {}
    latest = evidence.get("latest_evidence") if isinstance(evidence.get("latest_evidence"), dict) else {}

    postprocess = obj.get("postprocess_summary") if isinstance(obj.get("postprocess_summary"), dict) else {}

    for item in [latest, evidence, postprocess]:
        if isinstance(item, dict) and item:
            payloads.append(item)

    return payloads


def _atlas_ru_patterns_v3(obj):
    patterns = []

    for payload in _atlas_ru_candidate_payloads_v3(obj):
        value = payload.get("attack_patterns_detected")
        if isinstance(value, list):
            patterns.extend([x for x in value if isinstance(x, dict)])

        pattern_type = payload.get("attack_pattern_type")
        details = payload.get("attack_pattern_details") if isinstance(payload.get("attack_pattern_details"), dict) else {}

        if pattern_type or details:
            patterns.append({
                "pattern_type": pattern_type,
                "verdict": payload.get("final_file_verdict") or payload.get("primary_attack_verdict"),
                "details": details,
                "reason": payload.get("final_file_reason"),
            })

    return patterns


def _atlas_ru_first_pattern_v3(obj, wanted=None):
    for pattern in _atlas_ru_patterns_v3(obj):
        details = pattern.get("details") if isinstance(pattern.get("details"), dict) else {}
        ptype = str(pattern.get("pattern_type") or "")
        verdict = str(pattern.get("verdict") or "")
        depth = str(details.get("scan_depth") or "")

        if wanted == "recon" and (
            ptype == "aggressive_reconnaissance"
            or verdict == "Reconnaissance"
            or depth == "aggressive_reconnaissance"
        ):
            return pattern, details

        if wanted == "scan" and (
            ptype == "inbound_port_scan"
            or verdict == "scanning"
            or depth == "basic_port_scan"
        ):
            return pattern, details

        if wanted == "flood" and (
            "flood" in ptype
            or verdict in {"DDoS", "DoS"}
        ):
            return pattern, details

    patterns = _atlas_ru_patterns_v3(obj)
    if patterns:
        p = patterns[0]
        d = p.get("details") if isinstance(p.get("details"), dict) else {}
        return p, d

    return {}, {}


def _atlas_ru_payload_value_v3(obj, key):
    for payload in _atlas_ru_candidate_payloads_v3(obj):
        if key in payload and payload.get(key) not in [None, ""]:
            return payload.get(key)
    return None


def _atlas_ru_is_recon_v3(obj):
    values = []

    if isinstance(obj, dict):
        values.extend([
            obj.get("title"),
            obj.get("summary"),
            obj.get("final_file_verdict"),
            obj.get("dominant_verdict"),
            obj.get("primary_attack_verdict"),
            obj.get("attack_class_for_mitre"),
            obj.get("dominant_attack_class_for_mitre"),
            obj.get("current_technique_id"),
            obj.get("current_technique_name"),
            obj.get("target_key"),
        ])

    for payload in _atlas_ru_candidate_payloads_v3(obj):
        values.extend([
            payload.get("final_file_verdict"),
            payload.get("scan_like_verdict"),
            payload.get("primary_attack_verdict"),
            payload.get("final_file_reason"),
        ])

    for pattern in _atlas_ru_patterns_v3(obj):
        details = pattern.get("details") if isinstance(pattern.get("details"), dict) else {}
        values.extend([
            pattern.get("pattern_type"),
            pattern.get("verdict"),
            pattern.get("reason"),
            details.get("scan_depth"),
        ])

    joined = " ".join(str(v or "") for v in values).lower()

    return (
        "reconnaissance" in joined
        or "active scanning" in joined
        or "aggressive_reconnaissance" in joined
        or "t1595" in joined
    )


def _atlas_ru_is_scan_v3(obj):
    if _atlas_ru_is_recon_v3(obj):
        return False

    values = []

    if isinstance(obj, dict):
        values.extend([
            obj.get("title"),
            obj.get("summary"),
            obj.get("final_file_verdict"),
            obj.get("dominant_verdict"),
            obj.get("primary_attack_verdict"),
            obj.get("attack_class_for_mitre"),
            obj.get("current_technique_id"),
            obj.get("current_technique_name"),
        ])

    for payload in _atlas_ru_candidate_payloads_v3(obj):
        values.extend([
            payload.get("final_file_verdict"),
            payload.get("scan_like_verdict"),
            payload.get("primary_attack_verdict"),
            payload.get("final_file_reason"),
        ])

    for pattern in _atlas_ru_patterns_v3(obj):
        details = pattern.get("details") if isinstance(pattern.get("details"), dict) else {}
        values.extend([
            pattern.get("pattern_type"),
            pattern.get("verdict"),
            details.get("scan_depth"),
        ])

    joined = " ".join(str(v or "") for v in values).lower()

    return (
        "scanning" in joined
        or "port scan" in joined
        or "inbound_port_scan" in joined
        or "t1046" in joined
    )


def _atlas_ru_top_scan_v3(obj):
    for payload in _atlas_ru_candidate_payloads_v3(obj):
        value = payload.get("top_scan_pair")
        if isinstance(value, dict) and value:
            return value
    return {}


def _atlas_ru_top_flood_v3(obj):
    for payload in _atlas_ru_candidate_payloads_v3(obj):
        value = payload.get("top_flood_target")
        if isinstance(value, dict) and value:
            return value
    return {}


def _atlas_ui_parse_target_key_v3(value):
    text = str(value or "").strip()
    result = {"kind": "", "src_ip": "", "dst_ip": "", "dst_port": "", "protocol": ""}
    if not text:
        return result

    auth = re.match(
        r"^auth:ssh:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<port>\d+):(?P<proto>[^:]+)$",
        text,
        re.IGNORECASE,
    )
    if auth:
        result.update({
            "kind": "auth",
            "src_ip": auth.group("src"),
            "dst_ip": auth.group("dst"),
            "dst_port": auth.group("port"),
            "protocol": _atlas_ru_proto_v3(auth.group("proto")),
        })
        return result

    scan = re.match(r"^(?:scan|scanning|recon):(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<proto>[^:]+)$", text, re.IGNORECASE)
    if scan:
        result.update({
            "kind": "scan",
            "src_ip": scan.group("src"),
            "dst_ip": scan.group("dst"),
            "protocol": _atlas_ru_proto_v3(scan.group("proto")),
        })
        return result

    service = re.match(
        r"^(?P<kind>flood|dos):(?P<dst>[^:]+):(?P<port>\d+):(?P<proto>[^:]+)$",
        text,
        re.IGNORECASE,
    )
    if service:
        result.update({
            "kind": service.group("kind").lower(),
            "dst_ip": service.group("dst"),
            "dst_port": service.group("port"),
            "protocol": _atlas_ru_proto_v3(service.group("proto")),
        })
    return result


def _atlas_ui_attack_family_v3(obj, parsed=None):
    parsed = parsed or {}
    text = " ".join(str(v or "") for v in [
        obj.get("title") if isinstance(obj, dict) else "",
        obj.get("summary") if isinstance(obj, dict) else "",
        obj.get("final_file_verdict") if isinstance(obj, dict) else "",
        obj.get("dominant_verdict") if isinstance(obj, dict) else "",
        obj.get("primary_attack_verdict") if isinstance(obj, dict) else "",
        obj.get("attack_class_for_mitre") if isinstance(obj, dict) else "",
        obj.get("target_key") if isinstance(obj, dict) else "",
        parsed.get("kind"),
    ]).lower()

    if "flood" in text or "ddos" in text:
        return "ddos"
    if "dos" in text:
        return "dos"
    if "password" in text or "brute" in text or "auth:ssh" in text or "ssh" in text:
        return "auth"
    if "recon" in text or "развед" in text:
        return "recon"
    if "scan" in text or "скан" in text:
        return "scan"
    return ""


def _atlas_ui_count_v3(value):
    if value in [None, "", [], {}, "—", "-"]:
        return None
    if isinstance(value, list):
        return len(value)
    try:
        return int(float(value))
    except Exception:
        return None


def _atlas_ui_source_v3(obj):
    if not isinstance(obj, dict):
        return "—"

    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(obj):
        data = _atlas_bot_ui_data_p1c(obj)
        return _atlas_ru_text_v3(data.get("src_ip"))

    parsed = _atlas_ui_parse_target_key_v3(obj.get("target_key"))
    family = _atlas_ui_attack_family_v3(obj, parsed)
    unique_sources = _atlas_ui_count_v3(
        obj.get("unique_src_ips")
        or obj.get("unique_sources")
        or obj.get("unique_source_ips")
    )
    source_pattern = str(obj.get("source_pattern") or obj.get("src_pattern") or "").lower()
    src = (
        obj.get("src_ip")
        or obj.get("source_ip")
        or obj.get("source")
        or obj.get("attacker_ip")
        or parsed.get("src_ip")
    )

    if family == "ddos":
        if (unique_sources is not None and unique_sources > 1) or any(x in source_pattern for x in ["many", "spoof", "random"]):
            return "множественные источники"
        if unique_sources == 1 and src:
            return str(src)
        return "множественные источники"

    if family in {"dos", "auth", "scan", "recon"} and src:
        return str(src)

    return "—"


def _atlas_ui_target_v3(obj, fallback="—"):
    if not isinstance(obj, dict):
        return fallback or "—"

    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(obj):
        return _atlas_bot_ui_target_p1c(obj)

    parsed_key = _atlas_ui_parse_target_key_v3(obj.get("target_key"))
    explicit_dst = obj.get("dst_ip") or obj.get("target_ip") or obj.get("destination_ip")
    explicit_port = obj.get("dst_port") or obj.get("target_port") or obj.get("port")
    explicit_proto = obj.get("protocol") or obj.get("proto") or obj.get("protocol_label")
    dst = explicit_dst or parsed_key.get("dst_ip")
    port = explicit_port or parsed_key.get("dst_port")
    proto = _atlas_ru_proto_v3(explicit_proto or parsed_key.get("protocol"))
    family = _atlas_ui_attack_family_v3(obj, parsed_key)

    if parsed_key.get("kind") == "auth" and parsed_key.get("src_ip") and dst and port:
        return f"{parsed_key.get('src_ip')} → {dst}:{port}/{proto}"

    if dst and port:
        return f"{dst}:{port}/{proto}"

    if _atlas_ru_is_recon_v3(obj):
        _, details = _atlas_ru_first_pattern_v3(obj, "recon")
        scan = _atlas_ru_top_scan_v3(obj)

        src = details.get("src_ip") or scan.get("src_ip") or parsed_key.get("src_ip")
        dst = details.get("dst_ip") or scan.get("dst_ip") or dst
        proto = details.get("protocol") or scan.get("protocol")
        ports = details.get("unique_dst_ports") or scan.get("unique_dst_ports")
        flows = details.get("flow_count") or scan.get("flow_count")

        return (
            f"{_atlas_ru_text_v3(src)} → {_atlas_ru_text_v3(dst)} / "
            f"{_atlas_ru_proto_v3(proto)} / портов={_atlas_ru_text_v3(ports)} / flow={_atlas_ru_text_v3(flows)}"
        )

    if _atlas_ru_is_scan_v3(obj):
        _, details = _atlas_ru_first_pattern_v3(obj, "scan")
        scan = _atlas_ru_top_scan_v3(obj)

        src = details.get("src_ip") or scan.get("src_ip") or parsed_key.get("src_ip")
        dst = details.get("dst_ip") or scan.get("dst_ip") or dst
        proto = details.get("protocol") or scan.get("protocol")
        ports = details.get("unique_dst_ports") or scan.get("unique_dst_ports")
        flows = details.get("flow_count") or scan.get("flow_count")

        return (
            f"{_atlas_ru_text_v3(src)} → {_atlas_ru_text_v3(dst)} / "
            f"{_atlas_ru_proto_v3(proto)} / портов={_atlas_ru_text_v3(ports)} / flow={_atlas_ru_text_v3(flows)}"
        )

    if family in {"scan", "recon"} and parsed_key.get("src_ip") and dst:
        ports = obj.get("scanned_ports_count") or obj.get("unique_dst_ports") or obj.get("port_count")
        ports_txt = f" / {ports} портов" if ports not in [None, "", "—", "-"] else f"/{proto}"
        return f"{parsed_key.get('src_ip')} → {dst}{ports_txt}"

    if dst:
        return str(dst)

    fallback_text = str(fallback or "").strip()
    if re.match(r"^(flood|dos|auth:ssh|scan|scanning|recon):", fallback_text, re.IGNORECASE):
        return "—"
    return fallback_text or "—"




# === ATLAS-GEN AUTH UI POLISH PATCH2 START ===
# Presentation-only helpers for SSH password / brute-force events.
# This block intentionally does not change detection, retention, backend API, LLM or Telegram transport.

def _atlas_auth_ui_p2_text(value, default="—"):
    try:
        text = str(value if value is not None else "").strip()
    except Exception:
        text = ""
    return text if text else default


def _atlas_auth_ui_p2_proto(value):
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    return text or "TCP"


def _atlas_auth_ui_p2_parse_target_key(value):
    text = str(value or "").strip()
    if not text.startswith("auth:ssh:"):
        return {}

    rest = text[len("auth:ssh:"):]
    try:
        src, right = rest.split("->", 1)
        parts = right.rsplit(":", 2)
        if len(parts) == 3:
            dst, port, proto = parts
        else:
            dst, port, proto = right, "22", "6"
        return {
            "src_ip": src.strip(),
            "dst_ip": dst.strip(),
            "dst_port": port.strip() or "22",
            "protocol": proto.strip() or "6",
            "service": "SSH",
        }
    except Exception:
        return {"raw": text, "service": "SSH"}


def _atlas_auth_ui_p2_nested_dict(value):
    return value if isinstance(value, dict) else {}


def _atlas_auth_ui_p2_details(obj):
    if not isinstance(obj, dict):
        return {}

    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), dict) else {}

    candidates = [
        obj.get("auth_attack_details"),
        obj.get("attack_pattern_details"),
        evidence.get("auth_attack_details"),
        evidence.get("attack_pattern_details"),
    ]

    patterns = obj.get("attack_patterns_detected") or evidence.get("attack_patterns_detected") or []
    if isinstance(patterns, list):
        for p in patterns:
            if not isinstance(p, dict):
                continue
            if str(p.get("pattern_type") or "") in {"ssh_bruteforce", "ssh_password_guessing"}:
                candidates.append(p.get("details"))

    details = {}
    for c in candidates:
        if isinstance(c, dict) and c:
            details = dict(c)
            break

    parsed = _atlas_auth_ui_p2_parse_target_key(
        obj.get("target_key")
        or evidence.get("target_key")
        or details.get("target_key")
    )
    if parsed:
        details.update({k: v for k, v in parsed.items() if v not in [None, ""]})

    joined = " ".join(str(v or "") for v in [
        obj.get("final_file_verdict"),
        obj.get("dominant_verdict"),
        obj.get("verdict"),
        obj.get("attack_class_for_mitre"),
        obj.get("current_technique_id"),
        obj.get("current_technique_name"),
        obj.get("title"),
        obj.get("summary"),
        obj.get("target_key"),
        obj.get("attack_pattern_type"),
        evidence.get("final_file_verdict"),
        evidence.get("attack_class_for_mitre"),
    ]).lower()

    pattern_type = str(obj.get("attack_pattern_type") or evidence.get("attack_pattern_type") or details.get("pattern_type") or "")
    is_auth = (
        bool(parsed)
        or pattern_type in {"ssh_bruteforce", "ssh_password_guessing"}
        or "ssh_bruteforce" in joined
        or "ssh_password_guessing" in joined
        or "t1110" in joined
        or "brute force" in joined
        or "password" in joined
        or "Доступ к учётным данным" in joined
    )

    if not is_auth:
        return {}

    verdict = str(
        obj.get("final_file_verdict")
        or obj.get("dominant_verdict")
        or obj.get("attack_class_for_mitre")
        or evidence.get("final_file_verdict")
        or ""
    )

    if "brute" in verdict.lower() or "ssh_bruteforce" in pattern_type:
        details["verdict_ru"] = "Brute Force SSH"
        details["kind"] = "bruteforce"
    elif "password" in verdict.lower() or "ssh_password_guessing" in pattern_type:
        details["verdict_ru"] = "Подбор пароля SSH"
        details["kind"] = "password"
    else:
        details["verdict_ru"] = "Подбор учётных данных SSH"
        details["kind"] = "auth"

    # Parse counts from summary if they were stored there.
    import re
    summary_text = " ".join(str(v or "") for v in [
        obj.get("summary"),
        obj.get("final_file_reason"),
        evidence.get("summary"),
        evidence.get("final_file_reason"),
    ])

    if not details.get("flow_count"):
        m = re.search(r"flows\s*=\s*(\d+)", summary_text, flags=re.IGNORECASE)
        if m:
            details["flow_count"] = m.group(1)

    if not details.get("unique_src_ports"):
        m = re.search(r"unique_src_ports\s*=\s*(\d+)", summary_text, flags=re.IGNORECASE)
        if m:
            details["unique_src_ports"] = m.group(1)

    if not details.get("avg_duration_ms"):
        m = re.search(r"avg_duration_ms\s*=\s*([0-9.]+)", summary_text, flags=re.IGNORECASE)
        if m:
            details["avg_duration_ms"] = m.group(1).rstrip(".")

    details.setdefault("dst_port", "22")
    details.setdefault("protocol", "6")
    details.setdefault("service", "SSH")

    return details


def _atlas_auth_ui_p2_is_auth(obj):
    return bool(_atlas_auth_ui_p2_details(obj))


def _atlas_auth_ui_p2_target_label(obj, fallback="—"):
    d = _atlas_auth_ui_p2_details(obj)
    if not d:
        return fallback

    src = _atlas_auth_ui_p2_text(d.get("src_ip"))
    dst = _atlas_auth_ui_p2_text(d.get("dst_ip"))
    port = _atlas_auth_ui_p2_text(d.get("dst_port"), "22")
    proto = _atlas_auth_ui_p2_proto(d.get("protocol"))

    if src == "—" or dst == "—":
        return fallback

    flows = d.get("flow_count")
    if flows in [None, "", "—"] and isinstance(obj, dict):
        flows = obj.get("flow_count_extracted") or obj.get("model_ready_flow_count")

    label = f"{src} → {dst}:{port}/{proto}"

    if flows not in [None, "", "—"]:
        label += f" / попыток={flows}"

    return label

def _atlas_auth_ui_p2_summary(obj, fallback="—"):
    d = _atlas_auth_ui_p2_details(obj)
    if not d:
        return fallback

    src = _atlas_auth_ui_p2_text(d.get("src_ip"))
    dst = _atlas_auth_ui_p2_text(d.get("dst_ip"))
    port = _atlas_auth_ui_p2_text(d.get("dst_port"), "22")
    proto = _atlas_auth_ui_p2_proto(d.get("protocol"))
    flows = _atlas_auth_ui_p2_text(d.get("flow_count"))
    unique_ports = _atlas_auth_ui_p2_text(d.get("unique_src_ports"))
    avg_ms = _atlas_auth_ui_p2_text(d.get("avg_duration_ms"))

    if d.get("kind") == "bruteforce":
        return (
            f"Зафиксирован SSH Brute Force: источник {src} выполнял частые короткие "
            f"подключения к {dst}:{port}/{proto}; flow-потоков: {flows}, "
            f"уникальных исходных портов: {unique_ports}, средняя длительность flow: {avg_ms} мс."
        )

    return (
        f"Зафиксирован подбор пароля SSH: источник {src} выполнял повторные подключения "
        f"к {dst}:{port}/{proto}; flow-потоков: {flows}, уникальных исходных портов: {unique_ports}, "
        f"средняя длительность flow: {avg_ms} мс."
    )


def _atlas_auth_ui_p2_action(obj):
    d = _atlas_auth_ui_p2_details(obj)
    if not d:
        return None

    if d.get("kind") == "bruteforce":
        return (
            "Проверить журналы SSH/OpenSSH на целевом хосте, количество неуспешных входов, "
            "учётную запись, источник подключения и ограничения частоты входа."
        )

    return (
        "Сопоставить PCAP с журналами SSH/OpenSSH, проверить успешность входа и целевую "
        "учётную запись. При неподтверждённой легитимности усилить ограничения на вход."
    )
# === ATLAS-GEN AUTH UI POLISH PATCH2 END ===


def _atlas_bot_ui_payloads_p1c(obj):
    if not isinstance(obj, dict):
        return []
    payloads = [obj]
    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), dict) else {}
    latest = evidence.get("latest_evidence") if isinstance(evidence.get("latest_evidence"), dict) else {}
    postprocess = obj.get("postprocess_summary") if isinstance(obj.get("postprocess_summary"), dict) else {}
    for payload in (latest, evidence, postprocess):
        if isinstance(payload, dict) and payload:
            payloads.append(payload)
    return payloads


def _atlas_bot_ui_ports_p1c(value):
    raw_values = value if isinstance(value, list) else [value]
    ports = set()
    for item in raw_values:
        try:
            port = int(float(item))
        except Exception:
            continue
        if 0 < port <= 65535:
            ports.add(port)
    return sorted(ports)


def _atlas_bot_ui_confirmed_pattern_p1c(obj):
    for payload in _atlas_bot_ui_payloads_p1c(obj):
        if (
            str(payload.get("pattern_type") or "") == "confirmed_bot_like_beaconing"
            and str(payload.get("detection_stage") or "").lower() == "confirmed"
        ):
            return payload

        patterns = payload.get("attack_patterns_detected")
        if isinstance(patterns, list):
            for pattern in patterns:
                if not isinstance(pattern, dict):
                    continue
                details = pattern.get("details") if isinstance(pattern.get("details"), dict) else {}
                if (
                    str(pattern.get("pattern_type") or "") == "confirmed_bot_like_beaconing"
                    and str(pattern.get("detection_stage") or details.get("detection_stage") or "").lower() == "confirmed"
                ):
                    merged = {**details, **pattern}
                    if "dst_ports" not in merged and details.get("dst_ports") is not None:
                        merged["dst_ports"] = details.get("dst_ports")
                    return merged
    return {}


def _atlas_bot_ui_is_confirmed_p1c(obj):
    if _atlas_bot_ui_confirmed_pattern_p1c(obj):
        return True
    if not isinstance(obj, dict):
        return False
    target_key = str(obj.get("target_key") or "").strip()
    if target_key.startswith("bot_like:"):
        return True
    values = [
        obj.get("title"),
        obj.get("summary"),
        obj.get("final_file_verdict"),
        obj.get("dominant_verdict"),
        obj.get("attack_class_for_mitre"),
        obj.get("dominant_attack_class_for_mitre"),
    ]
    return "bot-like / c2-like beaconing" in " ".join(str(v or "") for v in values).lower()


def _atlas_bot_ui_session_has_confirmed_p1d_c3(summary_payload=None, alerts=None, incidents=None):
    summary_payload = summary_payload if isinstance(summary_payload, dict) else {}
    if _soc_safe_int(summary_payload.get("bot_like_confirmed_count"), 0) > 0:
        return True

    for row in (alerts if isinstance(alerts, list) else []):
        if _atlas_bot_ui_is_confirmed_p1c(row):
            return True

    for row in (incidents if isinstance(incidents, list) else []):
        if _atlas_bot_ui_is_confirmed_p1c(row):
            return True

    return False


def _atlas_bot_ui_candidate_windows_p1d_c3(incident, existing_windows_count=None):
    data = _atlas_bot_ui_data_p1c(incident)

    candidate_windows = data.get("candidate_windows")
    if candidate_windows not in (None, "", [], {}):
        return _atlas_ru_text_v3(candidate_windows)

    evidence_window_ids = data.get("evidence_window_ids")
    if isinstance(evidence_window_ids, (list, tuple, set)) and evidence_window_ids:
        return str(len(evidence_window_ids))

    if existing_windows_count not in (None, "", [], {}):
        try:
            count = int(existing_windows_count)
            if count > 0:
                return str(count)
        except Exception:
            return _atlas_ru_text_v3(existing_windows_count)

    return "—"


def _atlas_bot_ui_parse_target_key_p1c(value):
    text = str(value or "").strip()
    match = re.match(
        r"^bot_like:(?P<src>[^-]+)->(?P<dst>[^:]+):tcp:(?P<ports>.+)$",
        text,
        re.IGNORECASE,
    )
    if not match:
        return {}
    return {
        "src_ip": match.group("src").strip(),
        "dst_ip": match.group("dst").strip(),
        "protocol": "TCP",
        "dst_ports": _atlas_bot_ui_ports_p1c(match.group("ports").split(",")),
    }


def _atlas_bot_ui_data_p1c(obj):
    pattern = _atlas_bot_ui_confirmed_pattern_p1c(obj)
    parsed = _atlas_bot_ui_parse_target_key_p1c(obj.get("target_key") if isinstance(obj, dict) else "")
    top_level = {}
    if isinstance(obj, dict):
        for key in (
            "src_ip",
            "dst_ip",
            "protocol",
            "dst_ports",
            "candidate_windows",
            "total_candidate_flows",
            "median_interval_sec",
            "span_seconds",
            "interval_jitter_sec",
            "total_bytes",
            "total_pkts",
        ):
            value = obj.get(key)
            if value not in (None, "", [], {}):
                top_level[key] = value
    data = {**parsed, **top_level, **pattern}
    if "dst_ports" in parsed or "dst_ports" in top_level or "dst_ports" in pattern:
        data["dst_ports"] = _atlas_bot_ui_ports_p1c(
            pattern.get("dst_ports") or top_level.get("dst_ports") or parsed.get("dst_ports")
        )
    return data


def _atlas_bot_ui_target_p1c(obj):
    data = _atlas_bot_ui_data_p1c(obj)
    src = _atlas_ru_text_v3(data.get("src_ip"))
    dst = _atlas_ru_text_v3(data.get("dst_ip"))
    ports = _atlas_bot_ui_ports_p1c(data.get("dst_ports"))
    ports_text = ", ".join(str(port) for port in ports) if ports else "—"
    return f"{src} → {dst} / TCP, порты={ports_text}"


def _atlas_bot_ui_summary_p1c(obj):
    data = _atlas_bot_ui_data_p1c(obj)
    src = _atlas_ru_text_v3(data.get("src_ip"))
    dst = _atlas_ru_text_v3(data.get("dst_ip"))
    ports = _atlas_bot_ui_ports_p1c(data.get("dst_ports"))
    ports_text = ", ".join(str(port) for port in ports) if ports else "—"
    windows = _atlas_ru_text_v3(data.get("candidate_windows"))
    flows = _atlas_ru_text_v3(data.get("total_candidate_flows"))
    interval = _atlas_ru_text_v3(data.get("median_interval_sec"))
    span = _atlas_ru_text_v3(data.get("span_seconds"))
    return (
        f"Зафиксирован Bot-like / C2-like beaconing: {src} → {dst} / TCP, порты={ports_text}. "
        f"Окна-кандидаты: {windows}; flow-потоки: {flows}; медианный интервал: {interval} сек.; период наблюдения: {span} сек. "
        "Это network-flow evidence и не является доказательством компрометации хоста."
    )


def _atlas_bot_ui_action_p1c(obj):
    return (
        "Проверить процесс-источник, endpoint logs, firewall/proxy logs и легитимность соединения; "
        "изолировать источник только при подтверждении host evidence."
    )


def _atlas_bot_ui_status_label_p1d_b(value):
    mapping = {
        "new": "Новый",
        "open": "Открыт",
        "closed": "Закрыт",
        "cooldown": "Открыт",
    }
    return mapping.get(str(value or "").strip().lower(), _soc_status_ru(value))


def _atlas_bot_ui_category_label_p1d_b(value):
    if str(value or "").strip().lower() == "command_control":
        return "Command and Control / C2"
    return _soc_category_ru(value)


def _atlas_ui_summary_ru_v3(obj, fallback="—"):
    if _atlas_bot_ui_is_confirmed_p1c(obj):
        return _atlas_bot_ui_summary_p1c(obj)
    auth_summary = _atlas_auth_ui_p2_summary(obj, None)
    if auth_summary:
        return auth_summary
    if _atlas_ru_is_recon_v3(obj):
        _, details = _atlas_ru_first_pattern_v3(obj, "recon")
        scan = _atlas_ru_top_scan_v3(obj)

        src = details.get("src_ip") or scan.get("src_ip")
        dst = details.get("dst_ip") or scan.get("dst_ip")
        proto = details.get("protocol") or scan.get("protocol")
        ports = details.get("unique_dst_ports") or scan.get("unique_dst_ports")
        flows = details.get("flow_count") or scan.get("flow_count")

        return (
            f"Зафиксирована активная разведка: источник {_atlas_ru_text_v3(src)} обращался к "
            f"{_atlas_ru_text_v3(dst)} по {_atlas_ru_text_v3(ports)} портам в "
            f"{_atlas_ru_text_v3(flows)} flow-потоках / {_atlas_ru_proto_v3(proto)}. "
            f"Паттерн соответствует интенсивной разведке: широкий перебор портов и сбор информации о цели."
        )

    if _atlas_ru_is_scan_v3(obj):
        _, details = _atlas_ru_first_pattern_v3(obj, "scan")
        scan = _atlas_ru_top_scan_v3(obj)

        src = details.get("src_ip") or scan.get("src_ip")
        dst = details.get("dst_ip") or scan.get("dst_ip")
        proto = details.get("protocol") or scan.get("protocol")
        ports = details.get("unique_dst_ports") or scan.get("unique_dst_ports")
        flows = details.get("flow_count") or scan.get("flow_count")

        return (
            f"Зафиксировано сканирование портов: источник {_atlas_ru_text_v3(src)} обращался к "
            f"{_atlas_ru_text_v3(dst)} по {_atlas_ru_text_v3(ports)} портам в "
            f"{_atlas_ru_text_v3(flows)} flow-потоках / {_atlas_ru_proto_v3(proto)}."
        )

    flood = _atlas_ru_top_flood_v3(obj)
    verdict = str(_atlas_ru_payload_value_v3(obj, "final_file_verdict") or "")
    if flood or verdict in {"DDoS", "DoS"}:
        dst = flood.get("dst_ip")
        port = flood.get("dst_port")
        proto = flood.get("protocol")
        flows = flood.get("flow_count")
        unique_src = flood.get("unique_src_ips")
        share = flood.get("target_share")

        attack_name = "DDoS-активность" if verdict == "DDoS" else "DoS-активность"

        return (
            f"Зафиксирована {attack_name}: нагрузка направлена на "
            f"{_atlas_ru_text_v3(dst)}:{_atlas_ru_text_v3(port)} / {_atlas_ru_proto_v3(proto)}; "
            f"flow-потоков: {_atlas_ru_text_v3(flows)}, уникальных источников: {_atlas_ru_text_v3(unique_src)}, "
            f"доля цели: {_atlas_ru_pct_v3(share)}."
        )

    return _atlas_ru_text_v3(fallback)


def _atlas_ui_alert_title_v3(alert):
    if _atlas_bot_ui_is_confirmed_p1c(alert):
        return "Bot-like / C2-like beaconing"
    if _atlas_auth_ui_p2_is_auth(alert):
        d = _atlas_auth_ui_p2_details(alert)
        return "Обнаружен Brute Force SSH" if d.get("kind") == "bruteforce" else "Обнаружен подбор пароля SSH"
    if _atlas_ru_is_recon_v3(alert):
        return "Обнаружена активная разведка"
    if _atlas_ru_is_scan_v3(alert):
        return "Обнаружено возможное сканирование портов"

    raw = _atlas_ru_text_v3(alert.get("title"), "")
    if "_soc_alert_title_ru" in globals() and callable(globals().get("_soc_alert_title_ru")):
        return globals()["_soc_alert_title_ru"](raw)
    return raw or "Оповещение"


def _atlas_ui_incident_title_v3(incident):
    if _atlas_bot_ui_is_confirmed_p1c(incident):
        return "Bot-like / C2-like beaconing"
    if _atlas_auth_ui_p2_is_auth(incident):
        d = _atlas_auth_ui_p2_details(incident)

        if d.get("kind") == "bruteforce":
            return "Brute Force SSH / T1110 — Brute Force"

        return "Подбор пароля SSH / T1110.001 — Password Guessing"
    if _atlas_ru_is_recon_v3(incident):
        return "Разведка / Active Scanning — активное сканирование инфраструктуры"
    if _atlas_ru_is_scan_v3(incident):
        return "Сканирование / Network Service Discovery — обнаружение сервисов"

    raw = _atlas_ru_text_v3(incident.get("title"), "")
    if "_soc_incident_title_ru" in globals() and callable(globals().get("_soc_incident_title_ru")):
        return globals()["_soc_incident_title_ru"](raw)
    return raw or "Инцидент"
# === ATLAS-GEN RU EVIDENCE DISPLAY V3 END ===




def _soc_alert_title_ru(value: Any) -> str:
    raw = _soc_safe_text(value)
    low = raw.lower()
    if "potential suspicious activity detected" in low and "low" in low:
        return "Обнаружена низкорисковая подозрительная активность"
    if "potential suspicious activity detected" in low:
        return "Обнаружена подозрительная активность"
    if "residual suspicious noise observation" in low:
        return "Низкорисковое подозрительное наблюдение"
    if "ddos" in low:
        return "Обнаружена возможная DDoS-активность"
    if "dos" in low:
        return "Обнаружена возможная DoS-активность"
    if "recon" in low or "active scanning" in low or "t1595" in low:
        return "Обнаружена активная разведка"
    if "port scanning" in low or "scanning" in low:
        return "Обнаружено возможное сканирование портов"
    if "multi" in low:
        return "Обнаружена смешанная атакующая активность"
    return raw


def _soc_incident_title_ru(value: Any) -> str:
    raw = _soc_safe_text(value)
    low = raw.lower()
    if "potential suspicious activity detected" in low and "low" in low:
        return "Обнаружена низкорисковая подозрительная активность"
    if "potential suspicious activity detected" in low:
        return "Обнаружена подозрительная активность"
    if "residual suspicious noise observation" in low:
        return "Низкорисковое подозрительное наблюдение"
    if "ddos" in low:
        return "DDoS / Network Denial of Service — сетевой отказ в обслуживании"
    if "dos" in low:
        return "DoS / Endpoint Denial of Service — отказ в обслуживании конечного узла"
    if "recon" in low or "active scanning" in low or "t1595" in low:
        return "Разведка / Active Scanning — активное сканирование инфраструктуры"
    if "network service discovery" in low or "scanning" in low:
        return "Сканирование / Network Service Discovery — обнаружение сервисов"
    if "mixed" in low:
        return "Смешанная атакующая активность"
    return raw


def _soc_techniques_ru_text(techniques: Any) -> str:
    if not isinstance(techniques, list) or not techniques:
        return "—"

    import re

    ru = {
        "T1498": "T1498 (Network Denial of Service — сетевой отказ в обслуживании)",
        "T1499": "T1499 (Endpoint Denial of Service — отказ в обслуживании конечного узла/сервиса)",
        "T1046": "T1046 (Network Service Discovery — обнаружение сетевых сервисов и портов)",
        "T1595": "T1595 (Active Scanning — активное сканирование инфраструктуры)",
        "T1110.001": "T1110.001 (Password Guessing — подбор пароля)",
        "T1110": "T1110 (Brute Force — перебор учётных данных)",
    }

    items = []
    seen = set()

    for item in techniques:
        if not isinstance(item, dict):
            continue

        raw_code = str(
            item.get("short_id")
            or item.get("technique_id")
            or item.get("id")
            or ""
        ).strip()

        name = str(item.get("name") or "").strip()

        match = re.search(r"T\d{4}(?:\.\d{3})?", raw_code)
        code = match.group(0) if match else raw_code

        # Не схлопывать password subtechnique в parent T1110.
        # Если backend почему-то дал T1110, но название явно Password Guessing,
        # показываем корректную subtechnique.
        if code == "T1110" and "password guessing" in name.lower():
            code = "T1110.001"

        if not code:
            continue

        label = ru.get(code)
        if not label:
            label = f"{code} ({name or 'MITRE ATT&CK technique'})"

        if label not in seen:
            items.append(label)
            seen.add(label)

    return "; ".join(items) if items else "—"

def _soc_summary_sentence(summary_payload: Dict[str, Any]) -> str:
    session_verdict = str((summary_payload or {}).get("session_verdict") or "")
    message_ru = _soc_safe_text((summary_payload or {}).get("message_ru"), "")
    if message_ru and session_verdict != "No confirmed attack-like traffic":
        return message_ru
    summary_text_ru = _soc_safe_text((summary_payload or {}).get("summary_text_ru"), "")
    if summary_text_ru and session_verdict != "No confirmed attack-like traffic" and not summary_text_ru.startswith("Processed "):
        return summary_text_ru
    windows_total = _soc_safe_int((summary_payload or {}).get("windows_total"), 0)
    valid = _soc_safe_int((summary_payload or {}).get("valid_windows"), 0)
    pending = _soc_safe_int((summary_payload or {}).get("pcap_chunks_pending"), 0)
    types = _soc_types_text((summary_payload or {}).get("detected_attack_types"))
    return f"Обработано валидных окон: {valid} из {windows_total}. Обнаруженные типы: {types}. Необработанные PCAP chunks: {pending}."


def _soc_kpi_class(value: Any) -> str:
    raw = str(value).lower()
    if "выс" in raw or "high" in raw or "mixed" in raw or "ddos" in raw or "dos" in raw:
        return "soc-kpi-danger"
    if "сред" in raw or "medium" in raw or "scan" in raw or "скан" in raw:
        return "soc-kpi-warning"
    return "soc-kpi-ok"


def _render_session_summary_kpis(summary_payload: Dict[str, Any], status_payload: Dict[str, Any], valid_windows: List[Dict[str, Any]]) -> None:
    verdict = _soc_attack_ru(fix_text((summary_payload or {}).get("session_verdict")) or "—")
    risk = _soc_severity_ru((summary_payload or {}).get("session_risk_level"))
    dominant = _soc_attack_ru((summary_payload or {}).get("dominant_attack") or "—")
    multi = "Да" if (summary_payload or {}).get("multi_attack_detected") else "Нет"
    pending = (summary_payload or {}).get("pcap_chunks_pending", 0)

    cards = [
        ("Итоговый вердикт", verdict, _soc_kpi_class(verdict)),
        ("Риск сессии", risk, _soc_kpi_class(risk)),
        ("Доминирующая атака", dominant, _soc_kpi_class(dominant)),
        ("Мультиатака", multi, _soc_kpi_class(multi)),
        ("Необработанные chunks", pending, "soc-kpi-ok" if _soc_safe_int(pending) == 0 else "soc-kpi-warning"),
    ]
    html = ['<div class="soc-kpi-grid">']
    for label, value, cls in cards:
        html.append(
            f'<div class="soc-kpi-card {cls}"><div class="soc-kpi-label">{_soc_html(label)}</div><div class="soc-kpi-value">{_soc_html(value)}</div></div>'
        )
    html.append('</div>')
    st.markdown("".join(html), unsafe_allow_html=True)


def _render_session_summary_notes(summary_payload: Dict[str, Any]) -> None:
    st.markdown(
        f'<div class="soc-note"><b>Краткий итог:</b> {_soc_html(_soc_summary_sentence(summary_payload))}<br>'
        f'<b>MITRE ATT&CK:</b> {_soc_html(_soc_techniques_ru_text((summary_payload or {}).get("techniques")))}</div>',
        unsafe_allow_html=True,
    )


def _render_alert_cards(alerts: List[Dict[str, Any]], *, limit=None) -> None:
    if not alerts:
        st.success("Alerts / оповещения отсутствуют. Для обычного benign/live-трафика это хороший результат.")
        return
    shown_alerts = alerts if limit is None else alerts[:limit]

    for idx, a in enumerate(shown_alerts, start=1):
        is_bot = _atlas_bot_ui_is_confirmed_p1c(a)
        sev = _soc_severity_ru(a.get("severity"))
        cat = _atlas_bot_ui_category_label_p1d_b(a.get("category")) if is_bot else _soc_category_ru(a.get("category"))
        title = _atlas_ui_alert_title_v3(a)
        summary = _atlas_ui_summary_ru_v3(a, _soc_safe_text(a.get("summary")))
        target = _atlas_ui_target_v3(a, _soc_safe_text(a.get("target_key")))
        source = _atlas_ui_source_v3(a)
        cat = _soc_clean_text_patch23(cat)
        title = _soc_clean_text_patch23(title)
        summary = _soc_clean_text_patch23(summary)
        target = _soc_clean_text_patch23(target)
        source = _soc_clean_text_patch23(source)
        created = format_kz_datetime(a.get("created_at"))
        card_class = "soc-card-high" if str(a.get("severity")).lower() in {"high", "critical"} else "soc-card-medium"
        source_chip = f'<span class="soc-chip">Источник: {_soc_html(source)}</span>' if source and source != "—" else ""
        status_chip = f'<span class="soc-chip">Статус: {_soc_html(_atlas_bot_ui_status_label_p1d_b(a.get("status")))}</span>' if is_bot else ""
        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {_soc_html(title)}</div>
              <span class="soc-chip">Критичность: {_soc_html(sev)}</span>
              <span class="soc-chip">Категория: {_soc_html(cat)}</span>
              {status_chip}
              <span class="soc-chip">Направление: {_soc_html(target)}</span>
              {source_chip}
              <div class="soc-muted">Время: {_soc_html(created)}</div>
              <div class="soc-evidence"><b>Описание:</b> {_soc_html(summary)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_incident_cards(incidents: List[Dict[str, Any]], *, limit: int = 10) -> None:
    if not incidents:
        st.success("Incidents / инциденты отсутствуют. Обычный трафик не эскалируется.")
        return
    for idx, inc in enumerate(incidents[:limit], start=1):
        is_bot = _atlas_bot_ui_is_confirmed_p1c(inc)
        sev = _soc_severity_ru(inc.get("severity"))
        title = _atlas_ui_incident_title_v3(inc)
        summary = _atlas_ui_summary_ru_v3(inc, _soc_safe_text(inc.get("summary")))
        target = _atlas_ui_target_v3(inc, _soc_safe_text(inc.get("target_key")))
        source = _atlas_ui_source_v3(inc)
        title = _soc_clean_text_patch23(title)
        summary = _soc_clean_text_patch23(summary)
        target = _soc_clean_text_patch23(target)
        source = _soc_clean_text_patch23(source)
        updated = format_kz_datetime(inc.get("updated_at") or inc.get("created_at"))
        alerts_count = len(inc.get("alert_ids") or [])
        windows_count = len(inc.get("window_ids") or [])
        card_class = "soc-card-high" if str(inc.get("severity")).lower() in {"high", "critical"} else "soc-card-medium"
        source_chip = f'<span class="soc-chip">Источник: {_soc_html(source)}</span>' if source and source != "—" else ""
        status_chip = f'<span class="soc-chip">Статус: {_soc_html(_atlas_bot_ui_status_label_p1d_b(inc.get("status")))}</span>' if is_bot else ""
        windows_chip_label = "Окна-кандидаты" if is_bot else "Окна"
        windows_chip_value = _atlas_bot_ui_candidate_windows_p1d_c3(inc, windows_count) if is_bot else windows_count
        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {_soc_html(title)}</div>
              <span class="soc-chip">Критичность: {_soc_html(sev)}</span>
              {status_chip}
              <span class="soc-chip">Оповещения: {_soc_html(alerts_count)}</span>
              <span class="soc-chip">{_soc_html(windows_chip_label)}: {_soc_html(windows_chip_value)}</span>
              <span class="soc-chip">Направление: {_soc_html(target)}</span>
              {source_chip}
              <div class="soc-muted">Обновлено: {_soc_html(updated)}</div>
              <div class="soc-evidence"><b>Описание:</b> {_soc_html(summary)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _atlas_window_attack_family_p7(window: Dict[str, Any]) -> str:
    if not isinstance(window, dict):
        return "unknown"

    if _atlas_bot_ui_is_confirmed_p1c(window):
        return "bot_like"

    if _atlas_auth_ui_p2_is_auth(window):
        details = _atlas_auth_ui_p2_details(window)
        if details.get("kind") == "bruteforce":
            return "bruteforce_ssh"
        return "password_ssh"

    verdict = str(window.get("final_file_verdict") or "").strip()
    detected = window.get("detected_attack_types") or []
    detected_text = " ".join(str(x) for x in detected).lower()
    pattern = str(window.get("attack_pattern_type") or "").lower()

    if verdict == "DDoS" or "ddos" in detected_text or "flood" in pattern:
        return "ddos"

    if verdict == "DoS" or "dos" in detected_text or "service_pressure" in pattern or "slowloris" in pattern:
        return "dos"

    if _atlas_ru_is_recon_v3(window):
        return "recon"

    if _atlas_ru_is_scan_v3(window) or "scanning" in detected_text or "port_scan" in pattern:
        return "scan"

    return "unknown"


def _atlas_attack_group_meta_p7(family: str) -> Dict[str, str]:
    mapping = {
        "ddos": {
            "title": "DDoS / Network Denial of Service",
            "short": "DDoS",
            "mitre": "T1498",
            "class": "soc-card-high",
        },
        "dos": {
            "title": "DoS / Service pressure",
            "short": "DoS",
            "mitre": "T1499",
            "class": "soc-card-high",
        },
        "password_ssh": {
            "title": "Подбор пароля SSH",
            "short": "Подбор пароля SSH",
            "mitre": "T1110.001",
            "class": "soc-card-medium",
        },
        "bruteforce_ssh": {
            "title": "Brute Force SSH",
            "short": "Brute Force SSH",
            "mitre": "T1110",
            "class": "soc-card-high",
        },
        "recon": {
            "title": "Разведка / Active Scanning",
            "short": "Разведка",
            "mitre": "T1595",
            "class": "soc-card-medium",
        },
        "scan": {
            "title": "Сканирование / Network Service Discovery",
            "short": "Сканирование",
            "mitre": "T1046",
            "class": "soc-card-medium",
        },
        "bot_like": {
            "title": "Bot-like / C2-like beaconing",
            "short": "Bot-like / C2-like beaconing",
            "mitre": "—",
            "class": "soc-card-medium",
        },
    }
    return mapping.get(
        family,
        {
            "title": "Другая активность",
            "short": "Другая активность",
            "mitre": "—",
            "class": "soc-card-medium",
        },
    )


def _atlas_group_target_label_p7(window: Dict[str, Any], family: str) -> str:
    if not isinstance(window, dict):
        return "—"

    if family == "bot_like":
        return _atlas_bot_ui_target_p1c(window)

    if family in {"password_ssh", "bruteforce_ssh"}:
        details = _atlas_auth_ui_p2_details(window)
        src = _atlas_auth_ui_p2_text(details.get("src_ip"))
        dst = _atlas_auth_ui_p2_text(details.get("dst_ip"))
        port = _atlas_auth_ui_p2_text(details.get("dst_port"), "22")
        proto = _atlas_auth_ui_p2_proto(details.get("protocol"))
        return f"{src} → {dst}:{port}/{proto}"

    if family in {"recon", "scan"}:
        target = _atlas_ui_target_v3(window, _soc_target_from_window(window))
        target = _soc_clean_text_patch23(target)

        target = re.sub(r"\s*/\s*flow=\d+", "", target)
        target = re.sub(r"\s*/\s*портов=\d+", "", target)
        target = re.sub(r"\s*/\s*целевых портов=\d+", "", target)
        target = re.sub(r"\s*/\s*пример портов=.*$", "", target)
        return target.strip() or "—"

    flood = window.get("top_flood_target") if isinstance(window.get("top_flood_target"), dict) else {}
    if flood:
        dst = flood.get("dst_ip") or "—"
        port = flood.get("dst_port") or "—"
        proto = _soc_proto_label_patch23(flood.get("protocol") or "—")
        return f"{dst}:{port}/{proto}"

    return _soc_clean_text_patch23(_atlas_ui_target_v3(window, _soc_target_from_window(window)))


def _atlas_group_meaning_p7(family: str, target_count: int, window_count: int) -> str:
    if family == "ddos":
        return f"Распределённая нагрузка на {target_count} цель/сервис. Проверять доступность сервисов, распределённость источников и признаки spoofed/random-source traffic."
    if family == "dos":
        return f"Концентрированная нагрузка на {target_count} цель/сервис. Проверять логи сервиса, число соединений, сбросы/таймауты и доступность для легитимных клиентов."
    if family == "password_ssh":
        return f"Повторные SSH-подключения с признаками подбора пароля. Это отдельная группа от Brute Force SSH; проверять failed login events и целевые учётные записи."
    if family == "bruteforce_ssh":
        return f"Более плотная серия SSH-попыток перебора учётных данных. Проверять частоту попыток, источник, lockout policy и возможный successful login."
    if family == "recon":
        return f"Интенсивная разведка по направлению источник → цель. Проверять масштаб портов/сервисов и возможный переход к эксплуатации или доступу через внешние сервисы."
    if family == "scan":
        return f"Сканирование сервисов по направлению источник → цель. Проверять разрешённость активности и обращения к найденным сервисам."
    if family == "bot_like":
        return (
            "Сетевой паттерн похож на beacon/C2: повторяющиеся low-volume TCP connections "
            "между одним source и одним destination. Это не доказывает компрометацию хоста."
        )
    return f"Обнаружено {window_count} атакующих окон. Требуется ручная проверка evidence."


def _atlas_group_action_p7(family: str, targets: List[str]) -> str:
    target_text = ", ".join(targets[:3]) if targets else "цели"

    if family == "ddos":
        return f"Проверить доступность DDoS-целей: {target_text}; сопоставить PPS/flow rate, firewall/upstream logs и не блокировать один IP без PCAP-валидации."
    if family == "dos":
        return f"Проверить сервис {target_text}: логи приложения, лимиты соединений, таймауты/сбросы и доступность для легитимных клиентов."
    if family == "password_ssh":
        return f"Проверить SSH/auth logs по направлению {target_text}: неуспешные входы, частоту попыток, целевые учётные записи и успешные входы после отказов."
    if family == "bruteforce_ssh":
        return f"Проверить brute-force признаки по направлению {target_text}: серию попыток, IP-источник, логи SSH-сервиса, политику блокировки учётных записей и связанные учётные записи."
    if family == "recon":
        return f"Проверить разведывательную активность {target_text}: список портов/сервисов, последовательность событий и последующие обращения к найденным сервисам."
    if family == "scan":
        return f"Проверить источник и цель сканирования {target_text}; сверить порты с inventory разрешённых сервисов."
    if family == "bot_like":
        return (
            f"Проверить Bot-like направление {target_text}: процесс-источник, endpoint logs, "
            "firewall/proxy logs и легитимность соединения; изолировать только при подтверждении host evidence."
        )
    return "Сопоставить evidence с PCAP/Wireshark, firewall-логами и журналами целевого хоста."


def _atlas_group_attack_windows_p7(windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}

    order = ["ddos", "dos", "password_ssh", "bruteforce_ssh", "recon", "scan", "bot_like"]

    for window in windows:
        if not _soc_is_attack_window(window):
            continue

        family = _atlas_window_attack_family_p7(window)
        if family == "unknown":
            continue

        meta = _atlas_attack_group_meta_p7(family)
        target = _atlas_group_target_label_p7(window, family)
        risk = _soc_severity_ru(window.get("risk_level") or window.get("severity"))
        flows = _soc_safe_int(window.get("flow_count_extracted"), 0)

        group = groups.setdefault(
            family,
            {
                "family": family,
                "meta": meta,
                "targets": [],
                "windows": [],
                "risk_values": [],
                "total_flows": 0,
            },
        )

        if target and target != "—" and target not in group["targets"]:
            group["targets"].append(target)

        group["windows"].append(window)
        group["risk_values"].append(risk)
        group["total_flows"] += flows

    def _sort_key(item: Dict[str, Any]) -> int:
        try:
            return order.index(item.get("family"))
        except ValueError:
            return 999

    return sorted(groups.values(), key=_sort_key)


def _atlas_group_risk_p7(values: List[str]) -> str:
    joined = " ".join(str(x).lower() for x in values)
    if "крит" in joined or "critical" in joined:
        return "Критическая"
    if "выс" in joined or "high" in joined:
        return "Высокая"
    if "сред" in joined or "medium" in joined:
        return "Средняя"
    if "низ" in joined or "low" in joined:
        return "Низкая"
    return "—"


def _render_attack_window_detail_cards_p7(attack_windows: List[Dict[str, Any]], *, limit: int = 12) -> None:
    for idx, w in enumerate(attack_windows[:limit], start=1):
        verdict = _soc_attack_ru(fix_text(w.get("final_file_verdict")) or "—") if "fix_text" in globals() else _soc_attack_ru(w.get("final_file_verdict"))
        risk = _soc_safe_text(fix_text(w.get("risk_level")) if "fix_text" in globals() else w.get("risk_level"))
        pattern = _soc_pattern_ru(w.get("attack_pattern_type"))
        types = _soc_types_text(w.get("detected_attack_types"))
        target = _atlas_ui_target_v3(w, _soc_target_from_window(w))
        reason = _atlas_ui_summary_ru_v3(w, _soc_safe_text(fix_text(w.get("final_file_reason")) if "fix_text" in globals() else w.get("final_file_reason")))

        target = _soc_clean_text_patch23(target)
        types = _soc_clean_text_patch23(types)
        pattern = _soc_clean_text_patch23(pattern)
        reason = _soc_clean_text_patch23(reason)

        received = format_kz_datetime(w.get("received_at"))
        flows = _soc_safe_int(w.get("flow_count_extracted"), 0)
        model_ready = _soc_safe_int(w.get("model_ready_flow_count"), 0)
        card_class = "soc-card-high" if str(risk).lower().startswith("выс") or str(risk).lower() == "high" else "soc-card-medium"

        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {_soc_html(verdict)} — {_soc_html(target)}</div>
              <span class="soc-chip">Риск: {_soc_html(risk)}</span>
              <span class="soc-chip">Типы: {_soc_html(types)}</span>
              <span class="soc-chip">Flow в окнах: {_soc_html(flows)}</span>
              <span class="soc-chip">Готово для модели: {_soc_html(model_ready)}</span>
              <span class="soc-chip">Паттерн: {_soc_html(pattern)}</span>
              <div class="soc-muted">Время: {_soc_html(received)}</div>
              <div class="soc-evidence"><b>Доказательство:</b> {_soc_html(reason)}</div>
              <div class="soc-action"><b>Рекомендуемая реакция:</b> {_soc_html(_soc_response_hint(w))}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _atlas_has_confirmed_soc_events_for_banner(
    summary_payload: Dict[str, Any] | None = None,
    alerts: List[Dict[str, Any]] | None = None,
    incidents: List[Dict[str, Any]] | None = None,
) -> bool:
    summary_payload = summary_payload if isinstance(summary_payload, dict) else {}
    return bool(
        _soc_safe_int(summary_payload.get("bot_like_confirmed_count"), 0) > 0
        or _soc_safe_int(summary_payload.get("alerts_total"), 0) > 0
        or _soc_safe_int(summary_payload.get("incidents_total"), 0) > 0
        or bool(alerts)
        or bool(incidents)
    )


def _render_session_attack_cards(
    windows: List[Dict[str, Any]],
    *,
    limit: int = 12,
    summary_payload: Dict[str, Any] | None = None,
    alerts: List[Dict[str, Any]] | None = None,
    incidents: List[Dict[str, Any]] | None = None,
) -> None:
    attack_windows = [w for w in windows if _soc_is_attack_window(w)]

    if not attack_windows:
        if not _atlas_has_confirmed_soc_events_for_banner(summary_payload, alerts, incidents):
            st.success("В обработанных окнах сессии атакующие паттерны не обнаружены.")
        return

    groups = _atlas_group_attack_windows_p7(attack_windows)

    st.markdown("#### Главные события для SOC-аналитика")
    st.markdown(
        '<div class="soc-note">Сверху показаны сгруппированные attack groups по всей live-сессии. '
        'Отдельные window-level события оставлены ниже в раскрывающемся блоке для технической проверки.</div>',
        unsafe_allow_html=True,
    )

    for row_start in range(0, len(groups), 2):
        cols = st.columns(2)

        for col_idx, group in enumerate(groups[row_start:row_start + 2]):
            meta = group["meta"]
            targets = group.get("targets") or []
            window_count = len(group.get("windows") or [])
            target_count = len(targets)
            total_flows = group.get("total_flows") or 0
            risk = _atlas_group_risk_p7(group.get("risk_values") or [])
            card_class = meta.get("class") or "soc-card-medium"

            target_word = "цель" if group["family"] in {"ddos", "dos"} else "направление"
            target_chips = "".join(
                f'<span class="soc-chip">{_soc_html(target)}</span>'
                for target in targets[:4]
            )

            with cols[col_idx]:
                st.markdown(
                    f"""
                    <div class="soc-card {card_class}">
                      <div class="soc-card-title">{_soc_html(meta.get("title"))}</div>
                      <span class="soc-chip">MITRE: {_soc_html(meta.get("mitre"))}</span>
                      <span class="soc-chip">Риск: {_soc_html(risk)}</span>
                      <span class="soc-chip">{_soc_html(target_word.capitalize())}: {_soc_html(target_count)}</span>
                      <span class="soc-chip">Окна: {_soc_html(window_count)}</span>
                      <span class="soc-chip">Flow в окнах: {_soc_html(_soc_safe_int(total_flows))}</span>
                      <div style="margin-top: 0.35rem;">{target_chips}</div>
                      <div class="soc-evidence"><b>Значение для SOC:</b> {_soc_html(_atlas_group_meaning_p7(group["family"], target_count, window_count))}</div>
                      <div class="soc-action"><b>Рекомендуемая реакция:</b> {_soc_html(_atlas_group_action_p7(group["family"], targets))}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    with st.expander("Детали окон анализа", expanded=False):
        st.caption(
            "Ниже показаны отдельные attack windows. Это технический слой проверки, "
            "поэтому здесь возможны повторы одной и той же attack group в разных capture windows."
        )
        _render_attack_window_detail_cards_p7(attack_windows, limit=limit)




# === ATLAS-Gen Phase 4: Telegram runtime config panel =======================

def _atlas_api_base_for_runtime_config() -> str:
    for key in ("api_base_url", "API_BASE_URL", "base_url", "backend_url"):
        value = st.session_state.get(key)
        if value:
            return str(value).rstrip("/")
    return os.environ.get("ATLAS_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


def _render_telegram_runtime_config_panel() -> None:
    with st.expander("Telegram-уведомления", expanded=False):
        st.info(
            "Здесь задаётся Telegram bot token и chat_id. Настройки сохраняются локально в backend и переживают перезапуск сервера. "
            "Token не сохраняется в коде и не пишется в базу. После остановки backend его нужно ввести заново."
        )

        api_base = _atlas_api_base_for_runtime_config()

        status = {
            "enabled": False,
            "bot_token_set": False,
            "bot_token_masked": "",
            "chat_id_set": False,
            "chat_id_masked": "",
            "cooldown_seconds": 300,
        }

        try:
            resp = requests.get(
                f"{api_base}/live/telegram/runtime_config",
                timeout=5,
            )
            if resp.ok:
                status.update(resp.json())
            else:
                st.warning(f"Backend вернул статус {resp.status_code} при чтении Telegram-настроек.")
        except Exception as exc:
            st.warning(f"Не удалось получить Telegram-настройки из backend: {exc}")

        col_status_1, col_status_2, col_status_3 = st.columns(3)
        col_status_1.metric("Telegram включён", "Да" if status.get("enabled") else "Нет")
        col_status_2.metric("Token задан", "Да" if status.get("bot_token_set") else "Нет")
        col_status_3.metric("Cooldown, сек", str(status.get("cooldown_seconds", 300)))

        masked = "задан" if status.get("bot_token_masked") else "не задан"
        masked_chat = "задан" if status.get("chat_id_masked") else "не задан"

        st.caption(f"Текущий token: {masked}")
        st.caption(f"Текущий chat_id: {masked_chat}")

        token = st.text_input(
            "Bot token",
            value="",
            type="password",
            placeholder="Вставь Telegram bot token. Поле можно оставить пустым, если token уже задан.",
            key="atlas_runtime_telegram_token",
        )

        chat_id = st.text_input(
            "Chat ID",
            value="",
            type="password",
            placeholder="Вставь chat_id. Поле можно оставить пустым, если chat_id уже задан.",
            key="atlas_runtime_telegram_chat_id",
        )

        cooldown = st.number_input(
            "Cooldown между повторными Telegram-уведомлениями по одному incident/target, сек",
            min_value=30,
            max_value=86400,
            value=int(status.get("cooldown_seconds", 300) or 300),
            step=30,
            key="atlas_runtime_telegram_cooldown",
        )

        btn_save, btn_test, btn_disable = st.columns(3)

        with btn_save:
            if st.button("Сохранить Telegram-настройки", width="stretch"):
                payload = {
                    "enabled": True,
                    "cooldown_seconds": int(cooldown),
                }

                if token.strip():
                    payload["bot_token"] = token.strip()
                if chat_id.strip():
                    payload["chat_id"] = chat_id.strip()

                try:
                    resp = requests.post(
                        f"{api_base}/live/telegram/runtime_config",
                        json=payload,
                        timeout=10,
                    )
                    if resp.ok:
                        data = resp.json()
                        st.success(
                            "Telegram-настройки применены для текущего backend-процесса. "
                            f"Token задан: {'Да' if data.get('bot_token_set') else 'Нет'}, "
                            f"chat_id задан: {'Да' if data.get('chat_id_set') else 'Нет'}."
                        )
                    else:
                        st.error(f"Backend вернул ошибку {resp.status_code}: {resp.text}")
                except Exception as exc:
                    st.error(f"Ошибка сохранения Telegram-настроек: {exc}")

        with btn_test:
            if st.button("Тест Telegram", width="stretch"):
                try:
                    resp = requests.post(
                        f"{api_base}/live/telegram/test",
                        timeout=20,
                    )
                    try:
                        data = resp.json()
                    except Exception:
                        data = {"raw_response": resp.text}

                    if resp.ok and data.get("ok") is True:
                        st.success("Тестовое Telegram-уведомление отправлено. Проверь Telegram.")
                    else:
                        st.error("Telegram-тест не прошёл. Проверь token/chat_id, сохрани настройки и повтори тест.")
                        _atlas_dev_json("Developer diagnostics: Telegram backend response", data)
                except Exception as exc:
                    st.error(f"Ошибка тестовой отправки Telegram: {exc}")

        with btn_disable:
            if st.button("Отключить Telegram", width="stretch"):
                try:
                    resp = requests.delete(
                        f"{api_base}/live/telegram/runtime_config",
                        timeout=10,
                    )
                    if resp.ok:
                        st.success("Telegram-уведомления отключены для текущего backend-процесса.")
                    else:
                        st.error(f"Backend вернул ошибку {resp.status_code}: {resp.text}")
                except Exception as exc:
                    st.error(f"Ошибка отключения Telegram: {exc}")

# === /ATLAS-Gen Phase 4: Telegram runtime config panel ======================

st.set_page_config(
    page_title="ATLAS-Gen | Live-мониторинг",
    layout="wide",
)
_soc_final_css()


DEFAULT_API_BASE = "http://127.0.0.1:8000"

# Longer timeouts are needed during high-volume live captures.
API_TIMEOUT_HEALTH = 45
API_TIMEOUT_READ = 90
API_TIMEOUT_START = 90
API_TIMEOUT_STOP = 180
API_TIMEOUT_PENDING = 600
API_TIMEOUT_LLM = 600

# Проверенный Host-Only интерфейс для лабораторной сети 192.168.100.x.
# Используется для Nmap / Slowloris / DoS demo, потому что Windows/Npcap видит Kali -> Windows traffic.
DEFAULT_HOSTONLY_IFACE = r"\Device\NPF_{A5A371DF-6C79-4DF0-B6CA-0F91DBAE4C44}"

# Проверенный Wi-Fi интерфейс. Подходит для обычного live traffic и DDoS fan-out,
# но в текущей VM-схеме не видит прямой Kali -> Windows traffic.
DEFAULT_WIFI_IFACE = r"\Device\NPF_{7CA2A197-D9BB-4EA7-B35D-82F416E76BD7}"

# Интерфейс по умолчанию для защиты / лабораторных атак.
DEFAULT_LIVE_IFACE = DEFAULT_HOSTONLY_IFACE


def fix_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value

    if "Р" not in value and "С" not in value:
        return value

    try:
        return value.encode("cp1251").decode("utf-8")
    except Exception:
        return value


def api_url(path: str) -> str:
    return f"{st.session_state.api_base.rstrip('/')}{path}"


def api_get(path: str, timeout: int = API_TIMEOUT_READ) -> Tuple[Dict[str, Any] | None, str | None]:
    try:
        response = requests.get(api_url(path), timeout=timeout)
        if not response.ok:
            return None, f"HTTP {response.status_code}: {response.text}"
        return response.json(), None
    except Exception as exc:
        return None, str(exc)


def api_post(path: str, payload: Dict[str, Any] | None = None, timeout: int = API_TIMEOUT_START) -> Tuple[Dict[str, Any] | None, str | None]:
    try:
        response = requests.post(api_url(path), json=payload or {}, timeout=timeout)
        if not response.ok:
            return None, f"HTTP {response.status_code}: {response.text}"
        return response.json(), None
    except Exception as exc:
        return None, str(exc)


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value or default)
    except Exception:
        return default


def percent(value: Any) -> str:
    try:
        return f"{float(value) * 100:.1f}%"
    except Exception:
        return "—"


def format_target(target: Any) -> str:
    if not isinstance(target, dict):
        return "—"

    dst_ip = target.get("dst_ip") or "—"
    dst_port = target.get("dst_port") or "—"
    protocol = _soc_proto_label_patch23(target.get("protocol") or "—")
    flow_count = target.get("flow_count") or 0
    share = target.get("target_share")

    return f"{dst_ip}:{dst_port} / {protocol} | flows={flow_count}, share={percent(share)}"


def format_pair(pair: Any) -> str:
    if not isinstance(pair, dict):
        return "—"

    src_ip = pair.get("src_ip") or "—"
    dst_ip = pair.get("dst_ip") or "—"
    protocol = _soc_proto_label_patch23(pair.get("protocol") or "—")
    flow_count = pair.get("flow_count") or 0
    share = pair.get("pair_share")
    ports = pair.get("sample_dst_ports") or []
    ports_txt = ", ".join(str(x) for x in ports[:6]) if ports else "—"

    return f"{src_ip} → {dst_ip} / {protocol} | flows={flow_count}, share={percent(share)}, ports={ports_txt}"

def attack_patterns_to_table(patterns: Any) -> pd.DataFrame:
    rows = []

    if not isinstance(patterns, list):
        return pd.DataFrame(rows)

    for pattern in patterns:
        if not isinstance(pattern, dict):
            continue

        details = pattern.get("details") or {}

        rows.append(
            {
                "pattern_type": pattern.get("pattern_type") or "—",
                "verdict": pattern.get("verdict") or "—",
                "score": pattern.get("score") or 0,
                "src_ip": details.get("src_ip") or "—",
                "dst_ip": details.get("dst_ip") or "—",
                "dst_port": details.get("dst_port") or "—",
                "flow_count": details.get("flow_count") or "—",
                "unique_src_ips": details.get("unique_src_ips") or "—",
                "unique_dst_ips": details.get("unique_dst_ips") or "—",
                "unique_dst_ports": details.get("unique_dst_ports") or "—",
                "reason": pattern.get("reason") or "—",
            }
        )

    return pd.DataFrame(rows)

def is_valid_window(window: Dict[str, Any]) -> bool:
    return safe_int(window.get("model_ready_flow_count")) > 0


def _atlas_window_table_target_p8(w: Dict[str, Any]) -> str:
    if _soc_is_attack_window(w):
        auth_target = (
            _atlas_auth_ui_p2_target_label(w, None)
            if "_atlas_auth_ui_p2_target_label" in globals()
            else None
        )

        if auth_target:
            return _soc_clean_text_patch23(auth_target)

        return _soc_clean_text_patch23(_soc_target_from_window(w))

    scan = w.get("top_scan_pair") if isinstance(w.get("top_scan_pair"), dict) else {}
    flood = w.get("top_flood_target") if isinstance(w.get("top_flood_target"), dict) else {}

    if scan.get("src_ip") and scan.get("dst_ip"):
        proto = _soc_proto_label_patch23(scan.get("protocol") or "—")
        flow = safe_int(scan.get("flow_count"))
        return f"{scan.get('src_ip')} → {scan.get('dst_ip')} / {proto} / flow={flow}"

    if flood.get("dst_ip"):
        proto = _soc_proto_label_patch23(flood.get("protocol") or "—")
        port = flood.get("dst_port") or "—"
        flow = safe_int(flood.get("flow_count"))
        return f"{flood.get('dst_ip')}:{port}/{proto} / flow={flow}"

    return "—"


def _atlas_window_table_reason_p8(w: Dict[str, Any]) -> str:
    raw_reason = _soc_safe_text(
        fix_text(w.get("final_file_reason")) if "fix_text" in globals() else w.get("final_file_reason")
    )

    if _soc_is_attack_window(w):
        return _soc_clean_text_patch23(_atlas_ui_summary_ru_v3(w, raw_reason))

    verdict = str(w.get("final_file_verdict") or "").strip()
    risk = str(w.get("risk_level") or "").strip()
    flows = safe_int(w.get("flow_count_extracted"))
    model_ready = safe_int(w.get("model_ready_flow_count"))

    benign_like = {
        "Benign",
        "Benign-dominant",
        "Benign-dominant with minor suspicious noise",
    }

    weak_noise = {
        "Mixed suspicious traffic",
        "Benign-dominant with minor suspicious noise",
    }

    if verdict in benign_like:
        return (
            f"Окно классифицировано как нормальный трафик: {flows} flow, "
            f"{model_ready} готово для модели; подтверждённых атакующих паттернов нет."
        )

    if verdict in weak_noise or str(risk).lower() in {"low", "низкий"}:
        return (
            f"Окно не эскалировано в attack window: {flows} flow, "
            f"{model_ready} готово для модели; подтверждённого атакующего паттерна нет."
        )

    return (
        f"Окно не подтверждено как атакующее: {flows} flow, "
        f"{model_ready} готово для модели; alerts/incidents по этому окну не созданы."
    )


def windows_to_table(windows: List[Dict[str, Any]]) -> pd.DataFrame:
    rows = []

    for w in windows:
        is_attack = _soc_is_attack_window(w)

        verdict = _soc_attack_ru(fix_text(w.get("final_file_verdict")) or "—")
        risk = _soc_severity_ru(fix_text(w.get("risk_level")) or "—")
        target = _atlas_window_table_target_p8(w)
        reason = _atlas_window_table_reason_p8(w)

        if is_attack:
            primary_attack = _soc_attack_ru(w.get("primary_attack_verdict") or "—")
            detected_types = _soc_types_text(w.get("detected_attack_types"))
            pattern = _soc_pattern_ru(w.get("attack_pattern_type"))
            pattern = _soc_clean_text_patch23(pattern)
        else:
            primary_attack = "—"
            detected_types = "—"
            pattern = "—"

        rows.append(
            {
                "Время получения": format_kz_datetime(w.get("received_at")),
                "Flow-потоки": safe_int(w.get("flow_count_extracted")),
                "Готово для модели": safe_int(w.get("model_ready_flow_count")),
                "Вердикт": verdict,
                "Риск": risk,
                "Основная атака": primary_attack,
                "Мультиатака": _soc_ru_bool(bool(w.get("multi_attack_detected") or False)) if is_attack else "Нет",
                "Обнаруженные типы": detected_types,
                "Паттерн атаки": pattern,
                "Цель / направление": target,
                "Доказательство": reason,
            }
        )

    return pd.DataFrame(rows)


def _atlas_table_target_human_p9(obj: Dict[str, Any]) -> str:
    if not isinstance(obj, dict):
        return "—"

    if _atlas_bot_ui_is_confirmed_p1c(obj):
        return _atlas_bot_ui_target_p1c(obj)

    raw = _soc_safe_text(obj.get("target_key") or obj.get("target") or "")

    try:
        parsed = _atlas_ui_parse_target_key_v3(raw)
    except Exception:
        parsed = {}

    kind = str(parsed.get("kind") or "").lower()

    if kind == "auth" and parsed.get("src_ip") and parsed.get("dst_ip"):
        port = parsed.get("dst_port") or "22"
        proto = _atlas_ru_proto_v3(parsed.get("protocol") or "6")
        return f"{parsed.get('src_ip')} → {parsed.get('dst_ip')}:{port}/{proto}"

    if kind in {"flood", "dos"} and parsed.get("dst_ip"):
        port = parsed.get("dst_port") or "—"
        proto = _atlas_ru_proto_v3(parsed.get("protocol") or "—")
        return f"{parsed.get('dst_ip')}:{port}/{proto}"

    if kind == "scan" and parsed.get("src_ip") and parsed.get("dst_ip"):
        proto = _atlas_ru_proto_v3(parsed.get("protocol") or "—")
        return f"{parsed.get('src_ip')} → {parsed.get('dst_ip')} / {proto}"

    try:
        rendered = _atlas_ui_target_v3(obj, raw)
        rendered = _soc_clean_text_patch23(rendered)
        if rendered and rendered not in {"—", "-", raw}:
            return rendered
    except Exception:
        pass

    return _soc_clean_text_patch23(raw) if raw else "—"

def alerts_to_table(alerts: List[Dict[str, Any]]) -> pd.DataFrame:
    rows = []

    for a in alerts:
        is_bot = _atlas_bot_ui_is_confirmed_p1c(a)
        rows.append(
            {
                "created_at": format_kz_datetime(a.get("created_at")),
                "severity": _soc_severity_ru(a.get("severity")) if is_bot else a.get("severity"),
                "status": _atlas_bot_ui_status_label_p1d_b(a.get("status")) if is_bot else a.get("status"),
                "category": _atlas_bot_ui_category_label_p1d_b(a.get("category")) if is_bot else a.get("category"),
                "title": a.get("title"),
                "summary": _atlas_ui_summary_ru_v3(a, a.get("summary")),
                "Цель / направление": _atlas_table_target_human_p9(a),
            }
        )

    return pd.DataFrame(rows)



# ATLAS-GEN FRONTEND SESSION SUMMARY V3

def format_types(types: Any) -> str:
    if not isinstance(types, list) or not types:
        return "—"
    return ", ".join(str(x) for x in types)


def techniques_to_text(techniques: Any) -> str:
    if not isinstance(techniques, list) or not techniques:
        return "—"
    result = []
    for t in techniques:
        if not isinstance(t, dict):
            continue
        tid = t.get("short_id") or t.get("id") or ""
        name = t.get("name") or ""
        result.append(f"{tid} {name}".strip())
    return ", ".join(result) if result else "—"

def incidents_to_table(incidents: List[Dict[str, Any]]) -> pd.DataFrame:
    rows = []

    for i in incidents:
        is_bot = _atlas_bot_ui_is_confirmed_p1c(i)
        rows.append(
            {
                "created_at": format_kz_datetime(i.get("created_at")),
                "updated_at": format_kz_datetime(i.get("updated_at")),
                "severity": _soc_severity_ru(i.get("severity")) if is_bot else i.get("severity"),
                "status": _atlas_bot_ui_status_label_p1d_b(i.get("status")) if is_bot else i.get("status"),
                "title": i.get("title"),
                "summary": _atlas_ui_summary_ru_v3(i, i.get("summary")),
                "Цель / направление": _atlas_table_target_human_p9(i),
                "alerts_count": len(i.get("alert_ids") or []),
                "windows_count": len(i.get("window_ids") or []),
            }
        )

    return pd.DataFrame(rows)

def get_session_status(session_id: str) -> Dict[str, Any] | None:
    if not session_id:
        return None

    data, err = api_get(f"/live/status/{session_id}", timeout=API_TIMEOUT_READ)
    if err:
        return None
    return data


def current_session_is_running() -> bool:
    session_id = st.session_state.get("session_id") or ""
    status = get_session_status(session_id)

    if not status:
        return False

    return status.get("status") == "running"

# -----------------------------
# Live interface selection helpers
# -----------------------------


STATIC_INTERFACE_FALLBACKS = [
    {
        "name": "Ethernet 3",
        "description": "Host-Only сеть",
        "device": DEFAULT_HOSTONLY_IFACE,
        "source": "static",
        "recommended": True,
    },
    {
        "name": "Wi-Fi",
        "description": "Обычный беспроводной интерфейс",
        "device": DEFAULT_WIFI_IFACE,
        "source": "static",
        "recommended": False,
    },
    {
        "name": "VMware VMnet8",
        "description": "VMware NAT adapter",
        "device": r"\Device\NPF_{E89510E1-0EB5-45B6-B944-75185CE2482D}",
        "source": "static",
        "recommended": False,
    },
    {
        "name": "VMware VMnet1",
        "description": "VMware Host-Only adapter",
        "device": r"\Device\NPF_{D7DAEC8A-ABCE-4A8A-99C4-152618B216EE}",
        "source": "static",
        "recommended": False,
    },
    {
        "name": "vEthernet WSL",
        "description": "WSL / Hyper-V virtual adapter",
        "device": r"\Device\NPF_{82286914-B37B-4E19-AE13-EF43F18C1332}",
        "source": "static",
        "recommended": False,
    },
    {
        "name": "Ethernet 2",
        "description": "Дополнительный VirtualBox Host-Only adapter",
        "device": r"\Device\NPF_{ABCC3F96-4BF8-4558-B8B97-255959AB0D49}",
        "source": "static",
        "recommended": False,
    },
    {
        "name": "Loopback",
        "description": "Локальный loopback traffic capture",
        "device": r"\Device\NPF_Loopback",
        "source": "static",
        "recommended": False,
    },
    {
        "name": "Ethernet",
        "description": "Физический Ethernet adapter",
        "device": r"\Device\NPF_{DF55DE91-3A0B-49B9-AD4C-61A9DD74E448}",
        "source": "static",
        "recommended": False,
    },
]


def normalize_interface_item(item: Any) -> Dict[str, Any] | None:
    if isinstance(item, str):
        return {
            "name": item,
            "description": "",
            "device": item,
            "source": "api",
            "recommended": False,
        }

    if not isinstance(item, dict):
        return None

    device = (
        item.get("device")
        or item.get("interface_name")
        or item.get("npf")
        or item.get("id")
        or item.get("name")
        or ""
    )

    name = (
        item.get("display_name")
        or item.get("friendly_name")
        or item.get("name")
        or item.get("description")
        or device
        or "Unknown interface"
    )

    description = item.get("description") or item.get("caption") or ""

    if not device:
        return None

    return {
        "name": str(name),
        "description": str(description),
        "device": str(device),
        "source": item.get("source") or "api",
        "recommended": bool(item.get("recommended")),
    }


def merge_interface_lists(api_items: List[Dict[str, Any]], static_items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen_devices = set()

    for item in api_items + static_items:
        normalized = normalize_interface_item(item)
        if not normalized:
            continue

        device = normalized.get("device")
        if not device or device in seen_devices:
            continue

        seen_devices.add(device)
        merged.append(normalized)

    return merged


LIVE_INTERFACES_CACHE_KEY = "atlas_live_interfaces_cache"
LIVE_INTERFACES_CACHE_LOADED_AT_KEY = "atlas_live_interfaces_cache_loaded_at"
LIVE_INTERFACES_CACHE_ERROR_KEY = "atlas_live_interfaces_cache_error"


def _cached_live_interfaces() -> List[Dict[str, Any]]:
    cached = st.session_state.get(LIVE_INTERFACES_CACHE_KEY)
    if isinstance(cached, list) and cached:
        return cached
    return []


def _store_live_interfaces_cache(items: List[Dict[str, Any]], error: str | None = None) -> None:
    st.session_state[LIVE_INTERFACES_CACHE_KEY] = list(items or [])
    st.session_state[LIVE_INTERFACES_CACHE_LOADED_AT_KEY] = time.time()
    st.session_state[LIVE_INTERFACES_CACHE_ERROR_KEY] = error


def load_live_interfaces(force_refresh: bool = False) -> List[Dict[str, Any]]:
    # Чистый режим UI: используем понятный список интерфейсов.
    # Ручной режим всё равно позволяет вставить любой raw \Device\NPF_{...}.
    fallback_items = merge_interface_lists([], STATIC_INTERFACE_FALLBACKS)
    cached_items = _cached_live_interfaces()

    if cached_items and not force_refresh:
        return cached_items

    api_path = "/live/interfaces?refresh=true" if force_refresh else "/live/interfaces"
    data, err = api_get(api_path, timeout=API_TIMEOUT_READ)
    if err:
        st.session_state[LIVE_INTERFACES_CACHE_ERROR_KEY] = err
        if cached_items:
            return cached_items
        _store_live_interfaces_cache(fallback_items, err)
        return fallback_items

    raw_items: List[Any] = []

    if isinstance(data, list):
        raw_items = data
    elif isinstance(data, dict):
        for key in ("interfaces", "items", "data"):
            value = data.get(key)
            if isinstance(value, list):
                raw_items = value
                break

    api_items: List[Dict[str, Any]] = []
    for item in raw_items:
        normalized = normalize_interface_item(item)
        if normalized:
            api_items.append(normalized)

    if not api_items:
        error_text = "Backend returned no live interfaces"
        if cached_items:
            st.session_state[LIVE_INTERFACES_CACHE_ERROR_KEY] = error_text
            return cached_items
        _store_live_interfaces_cache(fallback_items, error_text)
        return fallback_items

    merged_items = merge_interface_lists(api_items, STATIC_INTERFACE_FALLBACKS)
    if merged_items:
        _store_live_interfaces_cache(merged_items, None)
        return merged_items

    if cached_items:
        st.session_state[LIVE_INTERFACES_CACHE_ERROR_KEY] = "Failed to normalize live interfaces"
        return cached_items

    _store_live_interfaces_cache(fallback_items, "Failed to normalize live interfaces")
    return fallback_items



def interface_label(item: Dict[str, Any]) -> str:
    name = item.get("name") or "Unknown interface"
    description = item.get("description") or ""

    if description:
        return f"{name} — {description}"

    return str(name)


def interface_device(item: Dict[str, Any]) -> str:
    return str(item.get("device") or "")


def interface_source(item: Dict[str, Any]) -> str:
    return str(item.get("source") or "").lower()


def interface_is_dynamic(item: Dict[str, Any]) -> bool:
    return interface_source(item) != "static"


def interface_search_text(item: Dict[str, Any]) -> str:
    return f"{interface_label(item)} {interface_device(item)}".lower()


def default_interface_index(items: List[Dict[str, Any]]) -> int:
    if not items:
        return 0

    for idx, item in enumerate(items):
        if interface_is_dynamic(item) and bool(item.get("recommended")):
            return idx

    for idx, item in enumerate(items):
        text = interface_search_text(item)
        if interface_is_dynamic(item) and (
            "host-only" in text
            or "host only" in text
            or "vmnet" in text
            or "virtualbox" in text
            or "vbox" in text
        ):
            return idx

    for idx, item in enumerate(items):
        text = interface_search_text(item)
        if interface_is_dynamic(item) and (
            "wi-fi" in text
            or "wifi" in text
            or "wireless" in text
            or "wlan" in text
            or "802.11" in text
        ):
            return idx

    for idx, item in enumerate(items):
        if interface_is_dynamic(item):
            return idx

    for idx, item in enumerate(items):
        if bool(item.get("recommended")):
            return idx

    for idx, item in enumerate(items):
        if interface_device(item) == DEFAULT_HOSTONLY_IFACE:
            return idx

    for idx, item in enumerate(items):
        label = interface_label(item).lower()
        if "ethernet 3" in label or "host-only" in label or "192.168.100" in label:
            return idx

    return 0




# === ATLAS-GEN REFRESH-SAFE FRONTEND STATE START ===

def _atlas_frontend_state_path():
    from pathlib import Path as _Path

    project_root = _Path(__file__).resolve().parents[2]
    root = project_root / "runtime_data" / "frontend_state"
    root.mkdir(parents=True, exist_ok=True)
    return root / "live_monitoring_state.json"


def _atlas_read_frontend_state():
    import json as _json

    path = _atlas_frontend_state_path()
    if not path.exists():
        return {}

    try:
        return _json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _atlas_write_frontend_state(**updates):
    import json as _json
    from datetime import datetime as _datetime, timezone as _timezone

    state = _atlas_read_frontend_state()
    state.update({k: v for k, v in updates.items() if v is not None})
    state["updated_at"] = _datetime.now(_timezone.utc).isoformat().replace("+00:00", "Z")

    try:
        _atlas_frontend_state_path().write_text(
            _json.dumps(state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        pass


def _atlas_query_param_first(name):
    try:
        value = st.query_params.get(name, "")
        if isinstance(value, list):
            return str(value[0] if value else "").strip()
        return str(value or "").strip()
    except Exception:
        return ""



def _atlas_sync_manual_session_widget(session_id):
    """Keep Streamlit text_input key in sync with the real current session_id."""
    session_id = str(session_id or "").strip()
    try:
        if session_id and str(st.session_state.get("atlas_live_manual_session_id") or "").strip() != session_id:
            st.session_state["atlas_live_manual_session_id"] = session_id
    except Exception:
        pass


def _atlas_set_query_session_id(session_id):
    session_id = str(session_id or "").strip()
    if not session_id:
        return

    try:
        st.query_params["session_id"] = session_id
    except Exception:
        pass


def _atlas_restore_session_id_from_persistent_state():
    existing = str(st.session_state.get("session_id") or "").strip()
    if existing:
        return existing

    from_url = _atlas_query_param_first("session_id")
    if from_url:
        st.session_state.session_id = from_url
        _atlas_sync_manual_session_widget(from_url)
        _atlas_write_frontend_state(session_id=from_url)
        return from_url

    state = _atlas_read_frontend_state()
    from_file = str(state.get("session_id") or "").strip()
    if from_file:
        st.session_state.session_id = from_file
        _atlas_sync_manual_session_widget(from_file)
        _atlas_set_query_session_id(from_file)
        return from_file

    return ""


def _atlas_set_current_session_id(session_id):
    session_id = str(session_id or "").strip()
    st.session_state.session_id = session_id

    if session_id:
        _atlas_set_query_session_id(session_id)
        _atlas_write_frontend_state(session_id=session_id)

    return session_id

# === ATLAS-GEN REFRESH-SAFE FRONTEND STATE END ===


# -----------------------------
# Session state
# -----------------------------

if "api_base" not in st.session_state:
    st.session_state.api_base = DEFAULT_API_BASE

if "session_id" not in st.session_state:
    st.session_state.session_id = ""

# Restore current session after browser refresh/new Streamlit websocket.
_atlas_restore_session_id_from_persistent_state()

if "last_start_response" not in st.session_state:
    st.session_state.last_start_response = None


# Auto-refresh deliberately stays off by default. Keep these internal values so
# Start/Stop controls are not interrupted by automatic reruns.
auto_refresh = False
refresh_sec = 5

health, health_err = api_get("/health", timeout=API_TIMEOUT_HEALTH)


# -----------------------------
# Header
# -----------------------------

st.title("ATLAS-Gen Live-мониторинг")
_render_telegram_runtime_config_panel()
st.caption(
    "Live-трафик → PCAP chunks → извлечение flow-признаков → 41 ML-признак → Decision Tree → постобработка → alerts/incidents"
)

status_cols = st.columns(4)
if health_err:
    status_cols[0].metric("Backend", "недоступен")
    status_cols[1].metric("ML", "недоступна")
    status_cols[2].metric("Live", "недоступен")
    status_cols[3].metric("Neo4j", "недоступен")
    st.warning(f"Backend недоступен: {health_err}")
else:
    health = health or {}
    status_cols[0].metric("Backend", "доступен")
    status_cols[1].metric("ML", "активна" if health.get("ml_model_loaded") else "недоступна")
    status_cols[2].metric("Live", "активен" if health.get("live_service_ready") else "недоступен")
    status_cols[3].metric("Neo4j", "доступен" if health.get("neo4j_connected") else "недоступен")


# -----------------------------
# Controls
# -----------------------------

with st.expander("Настройки live-сессии", expanded=True):


    st.markdown("#### Выбор интерфейса")

    refresh_interfaces_clicked = st.button(
        "Обновить список интерфейсов",
        key="atlas_live_interfaces_refresh_button",
    )

    interfaces = load_live_interfaces(force_refresh=refresh_interfaces_clicked)

    if refresh_interfaces_clicked:
        refresh_error = st.session_state.get(LIVE_INTERFACES_CACHE_ERROR_KEY)
        if refresh_error:
            st.warning(f"Не удалось обновить список интерфейсов. Используется кэш/резервный список: {refresh_error}")
        else:
            st.success("Список интерфейсов обновлен.")

    interface_mode = st.radio(
        "Режим выбора интерфейса",
        options=[
            "Выбрать из списка",
            "Ввести вручную",
        ],
        index=0,
        horizontal=True,
    )

    if interface_mode == "Выбрать из списка":
        if not interfaces:
            st.warning("Список интерфейсов пуст. Используется ручной ввод.")
            interface_name = st.text_input(
                "Технический идентификатор интерфейса / NPF device",
                value=DEFAULT_LIVE_IFACE,
            )
        else:
            selected_idx = st.selectbox(
                "Сетевой интерфейс",
                options=list(range(len(interfaces))),
                index=default_interface_index(interfaces),
                format_func=lambda i: interface_label(interfaces[i]),
            )

            selected_item = interfaces[selected_idx]
            interface_name = interface_device(selected_item)


            st.caption(f"Технический идентификатор захвата: `{interface_name}`")
    else:
        interface_name = st.text_input(
            "Технический идентификатор интерфейса / NPF device",
            value=DEFAULT_LIVE_IFACE,
        )
    col_a, col_b, col_c, col_d = st.columns(4)

    with col_a:
        window_sec = st.number_input(
            "Окно, сек",
            min_value=5,
            max_value=120,
            value=15,
            step=5,
            help=(
                "Длительность одного capture window / PCAP chunk. Меньше значение — быстрее реакция, "
                "но меньше контекста. Для стандартной демонстрации оставь 15 сек."
            ),
        )

    with col_b:
        ring_count = st.number_input(
            "Размер rolling buffer, окон",
            min_value=2,
            max_value=50,
            value=8,
            step=1,
            help=(
                "Сколько последних окон хранить как evidence buffer. Больше значение даёт больше контекста, "
                "но увеличивает расход диска."
            ),
        )

    with col_c:
        snaplen = st.number_input(
            "Snaplen / длина захвата",
            min_value=64,
            max_value=2048,
            value=256,
            step=64,
            help=(
                "Сколько байт каждого пакета сохранять в PCAP. Для flow-based анализа ATLAS-Gen "
                "обычно достаточно 256 байт."
            ),
        )

    with col_d:
        enable_llm = False
        st.caption("Итоговый LLM-отчёт по всей сессии формируется после остановки.\nLLM-отчёт по конкретному incident_id доступен в Incident Review во время live-мониторинга.")

    session_name = st.text_input("Название сессии", value="streamlit_live_monitoring")
    bpf_filter = st.text_input(
        "BPF-фильтр",
        value="",
        placeholder="Пусто = весь трафик. Примеры: host 192.168.100.10, tcp port 22, udp port 53",
        help=(
            "Необязательный фильтр захвата до анализа. Используй только если нужно сузить трафик "
            "на конкретный host/port/protocol."
        ),
    )

    with st.expander("Что означают параметры захвата?", expanded=False):
        st.markdown(
            "- **Окно анализа** — период, за который трафик собирается в один PCAP chunk и затем анализируется.\n"
            "- **Rolling buffer** — количество последних окон, которые сохраняются как evidence buffer.\n"
            "- **Snaplen** — максимальное число байт, сохраняемых из каждого пакета. Для flow-признаков обычно не нужен полный packet payload.\n"
            "- **BPF-фильтр** — фильтр захвата на уровне интерфейса. Пустое поле означает захват всего трафика выбранного интерфейса."
        )

    running_now = current_session_is_running()

    start_col, stop_col, refresh_col = st.columns([1, 1, 2])

    with start_col:
        start_disabled = running_now

        if st.button("Запустить live-сессию", width="stretch", disabled=start_disabled):
            payload = {
                "interface_name": interface_name,
                "window_sec": int(window_sec),
                "ring_count": int(ring_count),
                "snaplen": int(snaplen),
                "bpf_filter": bpf_filter,
                "enable_llm": bool(enable_llm),
                "session_name": session_name,
            }

            data, err = api_post("/live/start", payload, timeout=API_TIMEOUT_START)

            if err:
                st.error(f"Не удалось запустить live session: {err}")
            else:
                st.session_state.last_start_response = data
                _atlas_set_current_session_id(data.get("session_id", ""))
                st.success(f"Live-сессия запущена: {st.session_state.session_id}")
                st.rerun()

    with stop_col:
        stop_disabled = not bool(st.session_state.session_id)

        if st.button("Остановить live-сессию", width="stretch", disabled=stop_disabled):
            data, err = api_post(f"/live/stop/{st.session_state.session_id}", timeout=API_TIMEOUT_STOP)

            if err:
                st.error(f"Не удалось остановить live session: {err}")
            else:
                st.success(f"Live-сессия остановлена: {data.get('session_id')}")
                st.rerun()

    with refresh_col:
        _atlas_sync_manual_session_widget(st.session_state.get("session_id", ""))
        if "atlas_live_manual_session_id" not in st.session_state:
            st.session_state["atlas_live_manual_session_id"] = str(st.session_state.get("session_id", "") or "")

        manual_session_id = st.text_input(
            "Текущий session_id",
            placeholder="live_...",
            key="atlas_live_manual_session_id",
        )

        btn_apply_session, btn_refresh_now, btn_evidence_zip = st.columns(3)

        with btn_apply_session:
            if st.button("Применить session_id", width="stretch"):
                _atlas_set_current_session_id(manual_session_id)
                st.rerun()

        with btn_refresh_now:
            if st.button("Обновить сейчас", width="stretch"):
                # Refresh must not clear session_id and must not stop backend capture.
                _atlas_set_current_session_id(st.session_state.get("session_id") or manual_session_id)
                st.rerun()

        with btn_evidence_zip:
            evidence_session_id = str(st.session_state.get("session_id") or manual_session_id or "").strip()

            if evidence_session_id:
                evidence_zip_url = api_url(f"/live/export_evidence_zip/{evidence_session_id}")

                try:
                    st.link_button(
                        "Скачать evidence ZIP",
                        evidence_zip_url,
                        width="stretch",
                    )
                except Exception:
                    st.markdown(
                        f'<a href="{evidence_zip_url}" target="_blank" '
                        f'style="display:block;text-align:center;padding:0.45rem 0.75rem;'
                        f'border:1px solid rgba(250,250,250,0.2);border-radius:0.5rem;'
                        f'text-decoration:none;">Скачать evidence ZIP</a>',
                        unsafe_allow_html=True,
                    )
                st.caption(
                    "Evidence ZIP включает attack chunks и pre-attack context. "
                    "Benign/noise chunks могут не входить в архив, поэтому число PCAP в ZIP "
                    "может быть меньше числа обработанных окон."
                )
            else:
                st.button("Скачать evidence ZIP", width="stretch", disabled=True)


# -----------------------------
# Main live view
# -----------------------------

session_id = _atlas_restore_session_id_from_persistent_state()

if not session_id:
    st.info("Запусти live session или вставь session_id, чтобы увидеть мониторинг.")
    st.stop()


status_payload, status_err = api_get(f"/live/status/{session_id}", timeout=API_TIMEOUT_READ)
windows_payload, windows_err = api_get(f"/live/windows/{session_id}?limit=50", timeout=API_TIMEOUT_READ)
alerts_payload, alerts_err = api_get(f"/live/alerts/{session_id}?limit=50", timeout=API_TIMEOUT_READ)
incidents_payload, incidents_err = api_get(f"/live/incidents/{session_id}?limit=50", timeout=API_TIMEOUT_READ)
freshness_payload, freshness_err = api_get(f"/live/freshness/{session_id}", timeout=API_TIMEOUT_READ)

if status_err:
    st.error(f"Ошибка status endpoint: {status_err}")
    st.stop()

windows = (windows_payload or {}).get("items", []) if not windows_err else []
alerts = (alerts_payload or {}).get("items", []) if not alerts_err else []
incidents = (incidents_payload or {}).get("items", []) if not incidents_err else []

valid_windows = [w for w in windows if is_valid_window(w)]
latest_valid = valid_windows[0] if valid_windows else None


# -----------------------------
# Статус metrics
# -----------------------------

st.subheader("Состояние сессии")

m1, m2, m3, m4, m5 = st.columns(5)

with m1:
    st.metric("Статус", _soc_status_ru(status_payload.get("status", "—")))

with m2:
    st.metric("Обработано окон", status_payload.get("windows_processed", 0))

with m3:
    st.metric("Открыто оповещений", status_payload.get("alerts_open", 0))

with m4:
    st.metric("Открыто инцидентов", status_payload.get("incidents_open", 0))

with m5:
    st.metric("Валидные окна", len(valid_windows))

if status_payload.get("last_error"):
    st.error(status_payload.get("last_error"))


# ATLAS-GEN LIVE CAPTURE FRESHNESS UI
st.subheader("Непрерывность захвата")

if freshness_err:
    st.warning(f"Freshness endpoint пока недоступен: {freshness_err}")
else:
    freshness_status = str((freshness_payload or {}).get("freshness_status") or "unknown")
    capture_stalled = bool((freshness_payload or {}).get("capture_stalled"))
    session_status_for_freshness = str((freshness_payload or {}).get("status") or "").lower()

    def _fmt_seconds(value):
        try:
            if value is None:
                return "—"
            return f"{float(value):.0f} сек"
        except Exception:
            return "—"

    f1, f2, f3, f4, f5, f6 = st.columns(6)

    with f1:
        if session_status_for_freshness == "running":
            st.metric("Freshness", "Завис" if capture_stalled else "OK")
        else:
            st.metric("Freshness", "Неактивно")

    with f2:
        st.metric(
            "Сек с конца capture window",
            _fmt_seconds((freshness_payload or {}).get("seconds_since_last_window_end")),
        )

    with f3:
        st.metric(
            "Сек с обработки window",
            _fmt_seconds((freshness_payload or {}).get("seconds_since_last_window_received")),
        )

    with f4:
        st.metric(
            "Порог stall",
            _fmt_seconds((freshness_payload or {}).get("stall_threshold_sec")),
        )

    with f5:
        st.metric(
            "Последний flows",
            (freshness_payload or {}).get("latest_window_flow_count") or 0,
        )

    with f6:
        st.metric(
            "Последний chunk size",
            (freshness_payload or {}).get("latest_chunk_size_bytes") or 0,
        )

    explanation = (freshness_payload or {}).get("explanation") or ""

    if session_status_for_freshness == "running" and capture_stalled:
        st.error(explanation)
        st.warning(
            "Не запускай новый тест атаки, пока freshness не станет OK. "
            "Иначе трафик может не попасть в PCAP evidence."
        )
    elif session_status_for_freshness == "running":
        st.success(explanation)
    else:
        st.info(explanation)

    with st.expander("Что означает порог stall?"):
        st.markdown(
            """
**Порог stall** — это диагностический лимит, а не автоостановка.

Он показывает, сколько секунд система готова ждать новый capture window, пока live-сессия находится в статусе `running`.

- Если `Сек с конца capture window` меньше порога — захват выглядит активным.
- Если `Сек с конца capture window` больше порога — появляется признак зависания: `Freshness = Завис`.
- Этот порог не останавливает сессию, не удаляет PCAP и не влияет на LLM.
- Для окна 15 сек порог 90 сек даёт запас на задержку записи и обработки chunks.
"""
        )

    _atlas_dev_json("Developer diagnostics: freshness payload", freshness_payload)


# ATLAS-GEN SESSION SUMMARY UI V3
st.subheader("Итог сессии")

summary_payload, summary_err = api_get(f"/live/summary/{session_id}", timeout=API_TIMEOUT_READ)

if summary_err:
    st.warning(
        "Итоговая сводка пока недоступна. "
        "Недостаточно данных для итоговой сводки или backend ещё обрабатывает live-окна."
    )
    _atlas_dev_code("Developer diagnostics: summary endpoint error", str(summary_err), language="text")
else:
    if (summary_payload or {}).get("needs_pending_processing"):
        st.warning(
            f"Есть необработанные PCAP chunks: {(summary_payload or {}).get('pcap_chunks_pending')} из "
            f"{(summary_payload or {}).get('pcap_chunks_total')}. Нажми Process pending chunks, чтобы получить полный итог."
        )

    _render_session_summary_kpis(summary_payload, status_payload, valid_windows)

    _render_session_summary_notes(summary_payload)

    pending_chunks = safe_int((summary_payload or {}).get("pcap_chunks_pending"), 0)
    status_value = str(status_payload.get("status") or "").lower()

    # Необработанные chunks are an internal technical stage.
    # After Остановить live-сессию, the page automatically finishes processing saved PCAP chunks.
    auto_attempt_key = f"auto_pending_attempts_{session_id}"
    auto_error_key = f"auto_pending_error_{session_id}"

    if pending_chunks > 0:
        st.warning(
            f"Есть необработанные PCAP chunks: {pending_chunks}. "
            "Система автоматически дообработает их после остановки live-сессии."
        )

        if status_value == "stopped":
            attempts = safe_int(st.session_state.get(auto_attempt_key), 0)

            if attempts < 2:
                st.session_state[auto_attempt_key] = attempts + 1

                with st.spinner(
                    "Идёт автоматическая дообработка сохранённых PCAP chunks. "
                    "При DDoS/DoS-трафике это может занять время."
                ):
                    data, err = api_post(
                        f"/live/process_pending/{session_id}",
                        timeout=API_TIMEOUT_PENDING,
                    )

                if err:
                    st.session_state[auto_error_key] = err
                    st.error(f"Не удалось автоматически дообработать pending chunks: {err}")
                else:
                    processed = data.get("processed", 0)
                    remaining = data.get("pending_remaining", 0)
                    st.success(
                        f"Дообработка завершена. Processed: {processed}, "
                        f"pending remaining: {remaining}."
                    )
                    time.sleep(1)
                    st.rerun()
            else:
                err = st.session_state.get(auto_error_key)
                if err:
                    st.error(
                        "Автоматическая дообработка pending chunks не завершилась. "
                        f"Последняя ошибка: {err}"
                    )
                else:
                    st.info(
                        "Необработанные chunks всё ещё есть, но автоматическая попытка уже выполнялась. "
                        "Обнови страницу позже или проверь backend-логи."
                    )
        else:
            st.info(
                "Live-сессия ещё не остановлена. Дообработка pending chunks начнётся "
                "автоматически после Остановить live-сессию."
            )
    else:
        st.success("Все PCAP chunks этой сессии обработаны.")
        st.session_state.pop(auto_attempt_key, None)
        st.session_state.pop(auto_error_key, None)


# -----------------------------
# Latest valid window
# -----------------------------


# -----------------------------
# SOC attack overview across the whole session
# -----------------------------

def _soc_as_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        return [x.strip() for x in value.split(",") if x.strip()]
    return []


def _soc_dict(value):
    return value if isinstance(value, dict) else {}


def _soc_text(value, default="-"):
    if value is None:
        return default
    value = str(value)
    return value if value.strip() else default


def _soc_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def _soc_attack_types_text(value):
    items = _soc_as_list(value)
    return ", ".join(str(x) for x in items) if items else "-"


def _soc_is_valid_window(window):
    if not isinstance(window, dict):
        return False
    if _soc_int(window.get("model_ready_flow_count"), 0) <= 0:
        return False
    return bool(window.get("final_file_verdict"))


def _soc_is_attack_window(window):
    """
    Frontend-level guardrail.
    Не показываем Mixed suspicious / benign-like окна как атаки для SOC,
    если нет подтвержденного паттерна, primary_attack, alert/incidents evidence.
    """
    if not isinstance(window, dict):
        return False

    try:
        model_ready = int(window.get("model_ready_flow_count") or 0)
    except Exception:
        model_ready = 0
    if model_ready <= 0:
        return False

    def _txt(value):
        return str(value or "").strip()

    def _lst(value):
        return value if isinstance(value, list) else []

    verdict = _txt(window.get("final_file_verdict"))
    risk = _txt(window.get("risk_level")).lower()
    primary = _txt(window.get("primary_attack_verdict"))
    pattern_type = _txt(window.get("attack_pattern_type"))
    detected = _lst(window.get("detected_attack_types"))
    patterns = _lst(window.get("attack_patterns_detected"))

    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(window):
        return True

    benign_like = {
        "Benign",
        "Benign-dominant",
        "Benign-dominant with minor suspicious noise",
    }
    weak_noise = {
        "Mixed suspicious traffic",
        "Benign-dominant with minor suspicious noise",
    }
    attack_verdicts = {
        "DDoS",
        "DoS",
        "scanning",
        "Reconnaissance",
        "password",
        "Brute Force",
        "Bot",
        "Mixed attack-like traffic",
    }

    if verdict in benign_like:
        return False

    # Это главный фильтр против обычного Wi-Fi: низкорисковый Mixed suspicious
    # не является атакующим окном для блока SOC-events.
    if verdict in weak_noise and risk in {"низкий", "low"}:
        return False

    if window.get("attack_pattern_applied"):
        return True
    if patterns:
        return True
    if primary and primary not in {"-", "—"}:
        return True
    if pattern_type and pattern_type not in {"-", "—"}:
        return True

    if verdict in attack_verdicts and risk not in {"низкий", "low"}:
        return True

    # Детектированные типы без паттерна учитываем только если риск не низкий.
    if detected and risk not in {"низкий", "low"}:
        return True

    return False


def _soc_target_summary(window):
    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(window):
        return _atlas_bot_ui_target_p1c(window)

    flood = _soc_dict(window.get("top_flood_target"))
    scan = _soc_dict(window.get("top_scan_pair"))

    verdict = _soc_text(window.get("final_file_verdict"), "")
    pattern = _soc_text(window.get("attack_pattern_type"), "")
    detected = _soc_attack_types_text(window.get("detected_attack_types"))

    if (
        "scanning" in detected
        or pattern == "inbound_port_scan"
        or verdict in {"scanning", "Reconnaissance"}
    ):
        src = scan.get("src_ip") or "-"
        dst = scan.get("dst_ip") or "-"
        proto = scan.get("protocol") or "-"
        ports = scan.get("unique_dst_ports") or "-"
        sample_ports = scan.get("sample_dst_ports") or []
        sample_txt = ",".join(str(x) for x in sample_ports[:8]) if isinstance(sample_ports, list) else "-"
        return f"{src} -> {dst} / proto {proto} / dst_ports={ports} / sample={sample_txt}"

    dst = flood.get("dst_ip") or "-"
    port = flood.get("dst_port") or "-"
    proto = flood.get("protocol") or "-"
    flows = flood.get("flow_count") or window.get("flow_count_extracted") or "-"
    share = flood.get("target_share")

    try:
        share_txt = f"{float(share) * 100:.1f}%"
    except Exception:
        share_txt = "-"

    return f"{dst}:{port} / proto {proto} / flows={flows} / share={share_txt}"


def _soc_evidence(window):
    if "_atlas_bot_ui_is_confirmed_p1c" in globals() and _atlas_bot_ui_is_confirmed_p1c(window):
        return _atlas_bot_ui_summary_p1c(window)

    reason = _soc_text(window.get("final_file_reason"), "")
    if reason:
        return reason

    pattern = _soc_text(window.get("attack_pattern_type"), "-")
    flows = _soc_int(window.get("flow_count_extracted"), 0)
    model_ready = _soc_int(window.get("model_ready_flow_count"), 0)
    return f"pattern={pattern}; flows={flows}; model_ready={model_ready}"


def _soc_attack_rows(windows):
    rows = []

    for window in windows:
        if not _soc_is_attack_window(window):
            continue

        rows.append(
            {
                "received_at": format_kz_datetime(window.get("received_at")),
                "verdict": _soc_text(window.get("final_file_verdict")),
                "risk": _soc_text(window.get("risk_level")),
                "primary_attack": _soc_text(window.get("primary_attack_verdict")),
                "detected_types": _soc_attack_types_text(window.get("detected_attack_types")),
                "attack_pattern": _soc_text(window.get("attack_pattern_type")),
                "flows": _soc_int(window.get("flow_count_extracted"), 0),
                "model_ready": _soc_int(window.get("model_ready_flow_count"), 0),
                "target_or_pair": _soc_target_summary(window),
                "evidence": _soc_evidence(window),
            }
        )

    return rows


def _soc_type_counts(rows):
    counts = {}

    for row in rows:
        detected = row.get("detected_types") or ""
        if detected == "-":
            detected = row.get("verdict") or "-"

        for item in [x.strip() for x in str(detected).split(",") if x.strip()]:
            if item == "-":
                continue
            label = _soc_attack_ru(item)
            counts[label] = counts.get(label, 0) + 1

    return counts



try:
    _soc_windows = valid_windows
except NameError:
    _soc_windows = []

_soc_rows = _soc_attack_rows(_soc_windows)
_soc_has_confirmed_events_for_banner = _atlas_has_confirmed_soc_events_for_banner(
    summary_payload if isinstance(globals().get("summary_payload"), dict) else {},
    alerts if isinstance(globals().get("alerts"), list) else [],
    incidents if isinstance(globals().get("incidents"), list) else [],
)

if not _soc_rows:
    if not _soc_has_confirmed_events_for_banner:
        st.success("В обработанных окнах сессии атакующие паттерны не обнаружены.")
else:
    _type_counts = _soc_type_counts(_soc_rows)
    

    _render_session_attack_cards(
        [w for w in _soc_windows if _soc_is_attack_window(w)],
        summary_payload=summary_payload if isinstance(globals().get("summary_payload"), dict) else {},
        alerts=alerts if isinstance(globals().get("alerts"), list) else [],
        incidents=incidents if isinstance(globals().get("incidents"), list) else [],
    )

    with st.expander("Таблица атакующих окон / детали", expanded=False):
        _display_full_text_table(_rename_soc_columns(pd.DataFrame(_soc_rows)), width="stretch", hide_index=True)

    _atlas_dev_json("Developer diagnostics: raw attack windows", [w for w in _soc_windows if _soc_is_attack_window(w)])




# -----------------------------
# Post-session LLM-отчёт SOC-аналитика

# -----------------------------
# LLM-отчёт SOC-аналитика
# -----------------------------

st.subheader("LLM-отчёт SOC-аналитика")
st.markdown(
    '<div class="soc-note">Отчёт формируется после остановки live-сессии и полной обработки PCAP chunks. '
    'LLM не участвует в live-захвате и не переопределяет verdict системы.</div>',
    unsafe_allow_html=True,
)





llm_report_key = f"llm_soc_report_{session_id}"
llm_report_error_key = f"llm_soc_report_error_{session_id}"

status_value_for_llm = str(status_payload.get("status") or "").lower()
pending_chunks_for_llm = safe_int((summary_payload or {}).get("pcap_chunks_pending"), 0)
valid_windows_for_llm = safe_int((summary_payload or {}).get("valid_windows"), len(valid_windows) if "valid_windows" in globals() else 0)

if status_value_for_llm != "stopped":
    st.info("SOC-отчёт будет доступен после остановки live-сессии.")
elif pending_chunks_for_llm > 0:
    st.warning("SOC-отчёт будет доступен после автоматической дообработки всех PCAP chunks.")
elif valid_windows_for_llm <= 0:
    st.info("Нет валидных окон анализа для формирования LLM-отчёт SOC-аналитика.")
else:
    button_label = "Сформировать SOC-отчёт"
    if st.session_state.get(llm_report_key):
        button_label = "Пересоздать SOC-отчёт"

    if st.button(button_label, width="stretch"):
        with st.spinner("Формируется LLM-отчёт SOC-аналитика. Это может занять до нескольких минут."):
            data, err = api_post(
                f"/live/llm_report/{session_id}",
                timeout=API_TIMEOUT_LLM,
            )

        if err:
            st.session_state[llm_report_error_key] = err
            st.error(f"Не удалось сформировать SOC-отчёт: {err}")
        else:
            st.session_state[llm_report_key] = data
            st.session_state.pop(llm_report_error_key, None)
            st.success("SOC-отчёт сформирован.")
            st.rerun()

    if st.session_state.get(llm_report_error_key):
        st.error(st.session_state[llm_report_error_key])

    if st.session_state.get(llm_report_key):
        _render_canonical_soc_llm_report(
            st.session_state[llm_report_key],
            session_id_value=session_id,
        )


# -----------------------------
# Windows
# -----------------------------

st.subheader("Окна live-анализа")

if windows_err:
    st.error(f"Ошибка windows endpoint: {windows_err}")
elif not windows:
    st.info("Окна пока не созданы.")
else:
    show_valid_only = st.checkbox("Показывать только валидные окна", value=True)
    table_windows = valid_windows if show_valid_only else windows
    if _atlas_bot_ui_session_has_confirmed_p1d_c3(
        summary_payload if isinstance(globals().get("summary_payload"), dict) else {},
        alerts if isinstance(globals().get("alerts"), list) else [],
        incidents if isinstance(globals().get("incidents"), list) else [],
    ):
        st.info(
            "Bot-like / C2-like beaconing выявляется по повторяемости между несколькими окнами анализа. "
            "Поэтому отдельные окна могут отображаться как нормальный трафик, а подтверждение формируется на уровне всей сессии."
        )
    with st.expander("Таблица окон live-анализа / технические детали", expanded=False):
        _display_full_text_table(_rename_soc_columns(windows_to_table(table_windows)), width="stretch")

    _atlas_dev_json("Developer diagnostics: latest valid window", latest_valid or {})


# -----------------------------
# Alerts / оповещения
# -----------------------------

st.subheader("Оповещения / Alerts")

if alerts_err:
    st.error(f"Ошибка alerts endpoint: {alerts_err}")
elif not alerts:
    st.success("Alerts / оповещения отсутствуют. Для обычного benign/live-трафика это хороший результат.")
else:
    st.warning(f"Оповещений: {len(alerts)}")
    _render_alert_cards(alerts)
    with st.expander("Таблица alerts / оповещений", expanded=False):
        _display_full_text_table(_rename_soc_columns(alerts_to_table(alerts)), width="stretch")

    _atlas_dev_json("Developer diagnostics: raw alerts", alerts)


# -----------------------------
# Incidents / инциденты
# -----------------------------

st.subheader("Инциденты / Incidents")

if incidents_err:
    st.error(f"Ошибка incidents endpoint: {incidents_err}")
elif not incidents:
    st.success("Incidents / инциденты отсутствуют. Обычный трафик не эскалируется.")
else:
    st.error(f"Инцидентов: {len(incidents)}")
    _render_incident_cards(incidents)
    with st.expander("Таблица incidents / инцидентов", expanded=False):
        _display_full_text_table(_rename_soc_columns(incidents_to_table(incidents)), width="stretch")

    _atlas_dev_json("Developer diagnostics: raw incidents", incidents)


# -----------------------------
# Auto refresh
# -----------------------------

if auto_refresh:
    time.sleep(refresh_sec)
    st.rerun()



# === ATLAS-GEN AUTH UI/TELEGRAM POLISH PATCH2.1 APPLIED ===




# === ATLAS-GEN AUTH UI/TELEGRAM POLISH PATCH2.2 APPLIED ===
# Final presentation-only normalizer for auth UI labels.

def _atlas_auth_ui_p22_clean_text(value):
    text = str(value if value is not None else "")
    text = text.replace("proto 6", "TCP")
    text = text.replace("proto 17", "UDP")
    text = text.replace("/ proto 6 /", "/ TCP /")
    text = text.replace("/ proto 17 /", "/ UDP /")
    text = text.replace("credential_access", "Доступ к учётным данным")
    text = text.replace("source ports", "исходных портов")
    text = text.replace("login-rate", "частоту входа")
    text = text.replace("ограничить ограничения частоты входа", "ограничить частоту входа")
    return text




try:
    _atlas_auth_p22_prev_alert_title = _atlas_ui_alert_title_v3
    def _atlas_ui_alert_title_v3(alert):
        return _atlas_auth_ui_p22_clean_text(_atlas_auth_p22_prev_alert_title(alert))
except Exception:
    pass

try:
    _atlas_auth_p22_prev_incident_title = _atlas_ui_incident_title_v3
    def _atlas_ui_incident_title_v3(incident):
        return _atlas_auth_ui_p22_clean_text(_atlas_auth_p22_prev_incident_title(incident))
except Exception:
    pass

try:
    _atlas_auth_p22_prev_summary_ru = _atlas_ui_summary_ru_v3
    def _atlas_ui_summary_ru_v3(obj, fallback="—"):
        return _atlas_auth_ui_p22_clean_text(_atlas_auth_p22_prev_summary_ru(obj, fallback))
except Exception:
    pass

try:
    _atlas_auth_p22_prev_target_label = _atlas_ui_target_label_v1
    def _atlas_ui_target_label_v1(obj, fallback="—"):
        return _atlas_auth_ui_p22_clean_text(_atlas_auth_p22_prev_target_label(obj, fallback))
except Exception:
    pass



# === ATLAS-GEN AUTH FRONTEND PATCH2.3 APPLIED ===


# === ATLAS-GEN AUTH FRONTEND PATCH2.4 APPLIED ===


# === ATLAS-GEN FRONTEND EVIDENCE ZIP BUTTON PATCH3B APPLIED ===

# === ATLAS-GEN LLM TECHNICAL UI PATCH5 APPLIED ===
