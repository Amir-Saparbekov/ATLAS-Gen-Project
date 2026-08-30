from __future__ import annotations

import json
import re
from typing import Any, Dict, List

import pandas as pd
import streamlit as st
from time_display_utils import format_kz_datetime


def fix_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value

    if "Р" not in value and "С" not in value:
        return value

    try:
        return value.encode("cp1251").decode("utf-8")
    except Exception:
        return value


# === ATLAS-GEN FINAL SOC UI HELPERS START ===

def _soc_final_css() -> None:
    st.markdown(
        """
        <style>
        .block-container {padding-top: 1.5rem; padding-bottom: 2rem;}

        div[data-testid="stMetricValue"],
        div[data-testid="stMetricValue"] > div,
        div[data-testid="stMetricLabel"],
        div[data-testid="stMarkdownContainer"] {
            white-space: normal !important;
            overflow: visible !important;
            text-overflow: unset !important;
            word-break: break-word !important;
        }

        .soc-card {
            border: 1px solid #374151;
            border-radius: 12px;
            padding: 14px 16px;
            margin: 10px 0 14px 0;
            background: rgba(17, 24, 39, 0.55);
            
        .soc-summary-card {
            padding: 10px 12px;
            margin: 0 0 10px 0;
            min-height: 86px;
            border-radius: 12px;
            background: rgba(15, 23, 42, 0.88);
            box-shadow: none;
        }

        .soc-summary-card .soc-card-title {
            font-size: 0.98rem;
            margin-bottom: 0.35rem;
            line-height: 1.25;
        }

        .soc-summary-card .soc-chip {
            padding: 3px 8px;
            margin-right: 5px;
            margin-bottom: 5px;
            font-size: 0.84rem;
        }
        }

        .soc-card-high { border-left: 5px solid #ef3f3f; }
        .soc-card-medium { border-left: 5px solid #f59e0b; }
        .soc-card-low { border-left: 5px solid #10b981; }

        .soc-card-title {
            font-size: 1.04rem;
            font-weight: 700;
            margin-bottom: 0.45rem;
        }

        .soc-muted {
            color: #9ca3af;
            font-size: 0.9rem;
            line-height: 1.45;
        }

        .soc-evidence {
            font-size: 0.94rem;
            line-height: 1.45;
            white-space: normal;
            word-break: break-word;
        }

        .soc-chip {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 999px;
            border: 1px solid #4b5563;
            background: #111827;
            margin-right: 6px;
            margin-bottom: 4px;
            font-size: 0.82rem;
            color: #d1d5db;
        }

        .soc-table-wrap { overflow-x: auto; width: 100%; }
        table.soc-full-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.90rem;
            line-height: 1.35;
            margin-top: 0.5rem;
            margin-bottom: 1rem;
            table-layout: auto;
        }
        table.soc-full-table th {
            text-align: left;
            padding: 8px 10px;
            border-bottom: 1px solid #374151;
            background: #1f2937;
            color: #d1d5db;
            vertical-align: top;
            white-space: normal;
        }
        table.soc-full-table td {
            padding: 8px 10px;
            border-bottom: 1px solid #1f2937;
            vertical-align: top;
            white-space: normal;
            word-break: break-word;
        }
        table.soc-full-table tr:hover td { background: rgba(255, 255, 255, 0.035); }
        </style>
        """,
        unsafe_allow_html=True,
    )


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


def _soc_risk_word_ru(value: Any) -> str:
    raw_value = fix_text(value) if "fix_text" in globals() else value
    raw = str(raw_value or "").strip()
    if not raw:
        return "—"

    star_count = raw.count("⭐") + raw.count("★")
    if raw.replace("*", "").strip() == "":
        star_count = max(star_count, raw.count("*"))
    if star_count >= 3:
        return "Высокий"
    if star_count == 2:
        return "Средний"
    if star_count == 1:
        return "Низкий"

    low = raw.lower()
    if any(token in low for token in ["critical", "crit", "крит", "высок", "high"]):
        return "Высокий"
    if any(token in low for token in ["medium", "сред"]):
        return "Средний"
    if any(token in low for token in ["low", "info", "низк"]):
        return "Низкий"

    return raw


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
        "Mixed attack-like traffic": "Смешанная подозрительная активность",
        "Mixed attack": "Смешанная подозрительная активность",
        "DDoS": "DDoS",
        "DoS": "DoS",
        "scanning": "Сканирование",
        "Reconnaissance": "Разведка",
        "password": "Подбор пароля SSH",
        "Brute Force": "Brute Force SSH",
        "Bot": "Bot-like / C2-like beaconing",
        "bot_like": "Bot-like / C2-like beaconing",
        "bot-like": "Bot-like / C2-like beaconing",
        "bot_like_beaconing": "Bot-like / C2-like beaconing",
        "confirmed_bot_like_beaconing": "Bot-like / C2-like beaconing",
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
        "—": "—",
        "-": "—",
    }
    return mapping.get(str(value), _soc_safe_text(value))


def _soc_severity_ru(value) -> str:
    return _soc_risk_word_ru(value)


def _soc_category_ru(value) -> str:
    mapping = {
        "availability": "Доступность",
        "reconnaissance": "Разведка",
        "multi_attack": "Мультиатака",
    }
    return mapping.get(str(value).lower(), _soc_safe_text(value))


def _soc_types_text(value) -> str:
    if isinstance(value, list):
        return ", ".join(_soc_attack_ru(x) for x in value if str(x).strip()) or "—"
    if isinstance(value, str):
        items = [x.strip() for x in value.split(",") if x.strip()]
        return ", ".join(_soc_attack_ru(x) for x in items) or "—"
    return "—"


def _soc_target_from_window(window: Dict[str, Any]) -> str:
    pattern = _soc_safe_text(window.get("attack_pattern_type"), "")
    detected = _soc_types_text(window.get("detected_attack_types"))

    if "Сканирование" in detected or pattern == "inbound_port_scan":
        pair = window.get("top_scan_pair") if isinstance(window.get("top_scan_pair"), dict) else {}
        src = pair.get("src_ip") or "—"
        dst = pair.get("dst_ip") or "—"
        proto = pair.get("protocol") or "—"
        ports = pair.get("unique_dst_ports") or "—"
        samples = pair.get("sample_dst_ports") or []
        sample_txt = ", ".join(str(x) for x in samples[:12]) if isinstance(samples, list) and samples else "—"
        return f"{src} → {dst} / proto {proto} / целевых портов={ports} / пример портов={sample_txt}"

    target = window.get("top_flood_target") if isinstance(window.get("top_flood_target"), dict) else {}
    dst = target.get("dst_ip") or "—"
    port = target.get("dst_port") or "—"
    proto = target.get("protocol") or "—"
    flows = target.get("flow_count") or window.get("flow_count_extracted") or "—"
    share = _soc_percent(target.get("target_share"))
    return f"{dst}:{port} / proto {proto} / flow={flows} / доля цели={share}"


def _display_full_text_table(data, *, max_html_rows: int = 80, **kwargs) -> None:
    """SOC table without cutting long reason/summary fields. Falls back to st.dataframe for large data."""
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
        try:
            _display_full_text_table(_rename_soc_columns(data), width="stretch")
        except Exception:
            st.write(data)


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


def _soc_is_attack_window(window: Dict[str, Any]) -> bool:
    if not isinstance(window, dict):
        return False
    if _soc_safe_int(window.get("model_ready_flow_count"), 0) <= 0:
        return False
    verdict = _soc_safe_text(window.get("final_file_verdict"), "")
    detected = window.get("detected_attack_types") or []
    primary = _soc_safe_text(window.get("primary_attack_verdict"), "")
    pattern = _soc_safe_text(window.get("attack_pattern_type"), "")
    benign = {"Benign", "Benign-dominant", "Benign-dominant with minor suspicious noise"}
    return bool(detected) or primary not in {"", "—", "-"} or pattern not in {"", "—", "-"} or verdict not in benign


def _soc_response_hint(window: Dict[str, Any]) -> str:
    types = _soc_types_text(window.get("detected_attack_types"))
    pattern = _soc_safe_text(window.get("attack_pattern_type"), "")
    if "DDoS" in types:
        return "Проверить перегрузку сервиса, PPS/flow rate, rate limiting и firewall/upstream filtering. Не блокировать один IP без PCAP-валидации: возможны spoofed/random-source источники."
    if "DoS" in types or "service_pressure" in pattern:
        return "Проверить количество соединений, логи сервиса, лимиты подключений и доступность целевого порта."
    if "Сканирование" in types or "scanning" in types or pattern == "inbound_port_scan":
        return "Проверить источник сканирования, список затронутых портов и разрешённость активности. При неподтверждённой легитимности ограничить доступ источника."
    return "Сопоставить evidence с PCAP/Wireshark, firewall-логами и журналами целевого хоста."


def _render_session_attack_cards(windows: List[Dict[str, Any]], *, limit: int = 12) -> None:
    attack_windows = [w for w in windows if _soc_is_attack_window(w)]
    if not attack_windows:
        st.success("В обработанных окнах сессии атакующие паттерны не обнаружены.")
        return

    st.markdown("#### Главные события для SOC-аналитика")
    for idx, w in enumerate(attack_windows[:limit], start=1):
        verdict = _soc_attack_ru(fix_text(w.get("final_file_verdict")) or "—") if "fix_text" in globals() else _soc_attack_ru(w.get("final_file_verdict"))
        risk = _soc_safe_text(fix_text(w.get("risk_level")) if "fix_text" in globals() else w.get("risk_level"))
        pattern = _soc_pattern_ru(w.get("attack_pattern_type"))
        types = _soc_types_text(w.get("detected_attack_types"))
        target = _soc_target_from_window(w)
        reason = _soc_safe_text(fix_text(w.get("final_file_reason")) if "fix_text" in globals() else w.get("final_file_reason"))
        received = _soc_safe_text(w.get("received_at"))
        flows = _soc_safe_int(w.get("flow_count_extracted"), 0)
        model_ready = _soc_safe_int(w.get("model_ready_flow_count"), 0)
        card_class = "soc-card-high" if str(risk).lower().startswith("выс") or str(risk).lower() == "high" else "soc-card-medium"

        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {verdict} — {target}</div>
              <span class="soc-chip">Риск: {risk}</span>
              <span class="soc-chip">Типы: {types}</span>
              <span class="soc-chip">Flow: {flows}</span>
              <span class="soc-chip">Model-ready: {model_ready}</span>
              <span class="soc-chip">Паттерн: {pattern}</span>
              <div class="soc-muted">Время: {received}</div>
              <div class="soc-evidence"><b>Evidence:</b> {reason}</div>
              <div class="soc-evidence"><b>Реакция:</b> {_soc_response_hint(w)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_alert_cards(alerts: List[Dict[str, Any]], *, limit: int = 10) -> None:
    if not alerts:
        st.success("Alerts / оповещения отсутствуют. Для обычного benign/live-трафика это хороший результат.")
        return
    st.markdown("#### Активные оповещения")
    for idx, a in enumerate(alerts[:limit], start=1):
        sev = _soc_severity_ru(a.get("severity"))
        cat = _soc_category_ru(a.get("category"))
        title = _soc_safe_text(a.get("title"))
        summary = _soc_safe_text(a.get("summary"))
        target = _soc_safe_text(a.get("target_key"))
        created = format_kz_datetime(a.get("created_at"))
        card_class = "soc-card-high" if str(a.get("severity")).lower() in {"high", "critical"} else "soc-card-medium"
        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {title}</div>
              <span class="soc-chip">Критичность: {sev}</span>
              <span class="soc-chip">Категория: {cat}</span>
              <span class="soc-chip">Ключ цели: {target}</span>
              <div class="soc-muted">Время: {created}</div>
              <div class="soc-evidence"><b>Описание:</b> {summary}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_incident_cards(incidents: List[Dict[str, Any]], *, limit: int = 10) -> None:
    if not incidents:
        st.success("Incidents / инциденты отсутствуют. Обычный трафик не эскалируется.")
        return
    st.markdown("#### Открытые инциденты")
    for idx, inc in enumerate(incidents[:limit], start=1):
        sev = _soc_severity_ru(inc.get("severity"))
        title = _soc_safe_text(inc.get("title"))
        summary = _soc_safe_text(inc.get("summary"))
        target = _soc_safe_text(inc.get("target_key"))
        updated = format_kz_datetime(inc.get("updated_at") or inc.get("created_at"))
        alerts_count = len(inc.get("alert_ids") or [])
        windows_count = len(inc.get("window_ids") or [])
        card_class = "soc-card-high" if str(inc.get("severity")).lower() in {"high", "critical"} else "soc-card-medium"
        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {title}</div>
              <span class="soc-chip">Критичность: {sev}</span>
              <span class="soc-chip">Alerts: {alerts_count}</span>
              <span class="soc-chip">Окна: {windows_count}</span>
              <span class="soc-chip">Ключ цели: {target}</span>
              <div class="soc-muted">Обновлено: {updated}</div>
              <div class="soc-evidence"><b>Описание:</b> {summary}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

# === ATLAS-GEN FINAL SOC UI HELPERS END ===

# === ATLAS-GEN FINAL READABILITY OVERRIDES START ===
# Этот блок переопределяет часть UI-helper'ов выше без удаления старого кода.
# Цель: убрать мелкий серый текст, обрезания, англоязычные заголовки и сделать страницу удобной для SOC-аналитика.

def _soc_html(value: Any) -> str:
    import html
    if value is None:
        return "—"
    return html.escape(str(value), quote=True)


# --- ATLAS-Gen UI helper: human-readable SOC probability / priority ---
def _soc_probability_text(value):
    """
    Converts graph оценка гипотезы like 0.35 into SOC-readable text:
    35% / средний приоритет.
    This is a graph-transition priority, not a guaranteed probability of attack.
    """
    if value is None:
        return "—"

    try:
        raw = str(value).strip()

        if not raw or raw in {"—", "-", "None", "null"}:
            return "—"

        if "/" in raw:
            raw = raw.split("/", 1)[0].strip()

        had_percent = "%" in raw
        raw = raw.replace("%", "").replace(",", ".").strip()

        number = float(raw)

        if had_percent:
            pct = int(round(number))
        elif 0 <= number <= 1:
            pct = int(round(number * 100))
        else:
            pct = int(round(number))

        if pct >= 60:
            label = "высокий приоритет"
        elif pct >= 30:
            label = "средний приоритет"
        else:
            label = "низкий приоритет"

        return f"{pct}% / {label}"
    except Exception:
        return str(value)


def _soc_technique_ru_hint(technique_id):
    """
    Short Russian meaning for common MITRE techniques used in ATLAS-Gen live incidents.
    """
    mapping = {
        "T1498": "сетевая атака на доступность ресурса или сервиса",
        "T1499": "отказ в обслуживании конечного узла, приложения или сервиса",
        "T1046": "обнаружение сетевых сервисов и открытых портов",
        "T1190": "возможная эксплуатация доступного web/app-сервиса или уязвимого сервиса",
        "T1133": "использование внешних удалённых сервисов для доступа",
        "T1078": "использование валидных учётных записей",
        "T1110": "попытки подбора или перебора учётных данных",
    }
    return mapping.get(str(technique_id or "").strip(), "")
# --- /ATLAS-Gen UI helper ---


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

        .soc-kpi-danger { border-left: 5px solid #ef3f3f; }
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

        .soc-card-high { border-left: 6px solid #ef3f3f; }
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
        
        .soc-summary-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
            margin: 10px 0 14px 0;
        }

        @media (max-width: 900px) {
            .soc-summary-grid {
                grid-template-columns: 1fr;
            }
        }

        .soc-summary-card {
            padding: 10px 12px;
            margin: 0;
            min-height: 86px;
            border-radius: 12px;
            background: rgba(15, 23, 42, 0.88);
            box-shadow: none;
        }

        .soc-summary-card .soc-card-title {
            font-size: 0.98rem;
            margin-bottom: 0.35rem;
            line-height: 1.25;
        }

        .soc-summary-card .soc-chip {
            padding: 3px 8px;
            margin-right: 5px;
            margin-bottom: 5px;
            font-size: 0.84rem;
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


def _soc_alert_title_ru(value: Any) -> str:
    raw = _soc_safe_text(value)
    low = raw.lower()
    if "ddos" in low:
        return "Обнаружена возможная DDoS-активность"
    if "dos" in low:
        return "Обнаружена возможная DoS-активность"
    if "port scanning" in low or "scanning" in low:
        return "Обнаружено возможное сканирование портов"
    if "multi" in low:
        return "Обнаружена смешанная подозрительная активность"
    return raw


def _soc_incident_title_ru(value: Any) -> str:
    raw = _soc_safe_text(value)
    low = raw.lower()
    if "ddos" in low:
        return "DDoS / Network Denial of Service — сетевой отказ в обслуживании"
    if "dos" in low:
        return "DoS / Endpoint Denial of Service — отказ в обслуживании конечного узла"
    if "network service discovery" in low or "scanning" in low:
        return "Сканирование / Network Service Discovery — обнаружение сервисов"
    if "mixed" in low:
        return "Смешанная подозрительная активность"
    return raw


def _soc_techniques_ru_text(techniques: Any) -> str:
    if not isinstance(techniques, list) or not techniques:
        return "—"

    ru = {
        "T1498": "T1498 (Network Denial of Service — сетевой отказ в обслуживании)",
        "T1499": "T1499 (Endpoint Denial of Service — отказ в обслуживании конечного узла/сервиса)",
        "T1046": "T1046 (Network Service Discovery — обнаружение сетевых сервисов и портов)",
        "T1595": "T1595 (Active Scanning — активное сканирование для разведки)",
        "T1110.001": "T1110.001 (Password Guessing — подбор пароля)",
        "T1110": "T1110 (Brute Force — перебор учётных данных)",
    }

    items = []
    for item in techniques:
        if not isinstance(item, dict):
            continue

        raw_code = str(item.get("short_id") or item.get("id") or item.get("technique_id") or "")
        match = re.search(r"T\d{4}(?:\.\d{3})?", raw_code)
        code = match.group(0) if match else raw_code.strip()

        if code in ru:
            items.append(ru[code])
        elif code:
            name = item.get("name") or item.get("technique_name") or "MITRE ATT&CK technique"
            items.append(f"{code} ({name})")

    return "; ".join(items) if items else "—"

def _soc_summary_sentence(summary_payload: Dict[str, Any]) -> str:
    windows_total = _soc_safe_int(summary_payload.get("windows_total"), 0)
    valid = _soc_safe_int(summary_payload.get("valid_windows"), 0)
    pending = _soc_safe_int(summary_payload.get("pcap_chunks_pending"), 0)
    types = _soc_types_text(summary_payload.get("detected_attack_types"))
    return f"Обработано валидных окон: {valid} из {windows_total}. Обнаруженные типы: {types}. Необработанные PCAP chunks: {pending}."


def _soc_kpi_class(value: Any) -> str:
    raw = str(value).lower()
    if "выс" in raw or "high" in raw or "mixed" in raw or "ddos" in raw or "dos" in raw:
        return "soc-kpi-danger"
    if "сред" in raw or "medium" in raw or "scan" in raw or "скан" in raw:
        return "soc-kpi-warning"
    return "soc-kpi-ok"


def _render_session_summary_kpis(summary_payload: Dict[str, Any], status_payload: Dict[str, Any], valid_windows: List[Dict[str, Any]]) -> None:
    verdict = _soc_attack_ru(fix_text(summary_payload.get("session_verdict")) or "—")
    risk = _soc_risk_word_ru(summary_payload.get("session_risk_level"))
    dominant = _soc_attack_ru(summary_payload.get("dominant_attack") or "—")
    multi = "Да" if summary_payload.get("multi_attack_detected") else "Нет"
    pending = summary_payload.get("pcap_chunks_pending", 0)

    cards = [
        ("Итоговый verdict", verdict, _soc_kpi_class(verdict)),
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
        f'<b>MITRE ATT&CK:</b> {_soc_html(_soc_techniques_ru_text(summary_payload.get("techniques")))}</div>',
        unsafe_allow_html=True,
    )


def _render_alert_cards(alerts: List[Dict[str, Any]], *, limit: int = 10) -> None:
    if not alerts:
        st.success("Alerts / оповещения отсутствуют. Для обычного benign/live-трафика это хороший результат.")
        return
    st.markdown("#### Активные оповещения")
    for idx, a in enumerate(alerts[:limit], start=1):
        sev = _soc_severity_ru(a.get("severity"))
        cat = _soc_category_ru(a.get("category"))
        title = _soc_alert_title_ru(a.get("title"))
        summary = _soc_safe_text(a.get("summary"))
        target = _soc_safe_text(a.get("target_key"))
        created = format_kz_datetime(a.get("created_at"))
        card_class = "soc-card-high" if str(a.get("severity")).lower() in {"high", "critical"} else "soc-card-medium"
        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {_soc_html(title)}</div>
              <span class="soc-chip">Критичность: {_soc_html(sev)}</span>
              <span class="soc-chip">Категория: {_soc_html(cat)}</span>
              <span class="soc-chip">Ключ цели: {_soc_html(target)}</span>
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
    st.markdown("#### Открытые инциденты")
    for idx, inc in enumerate(incidents[:limit], start=1):
        sev = _soc_severity_ru(inc.get("severity"))
        title = _soc_incident_title_ru(inc.get("title"))
        summary = _soc_safe_text(inc.get("summary"))
        target = _soc_safe_text(inc.get("target_key"))
        updated = format_kz_datetime(inc.get("updated_at") or inc.get("created_at"))
        alerts_count = len(inc.get("alert_ids") or [])
        windows_count = len(inc.get("window_ids") or [])
        card_class = "soc-card-high" if str(inc.get("severity")).lower() in {"high", "critical"} else "soc-card-medium"
        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {_soc_html(title)}</div>
              <span class="soc-chip">Критичность: {_soc_html(sev)}</span>
              <span class="soc-chip">Alerts: {_soc_html(alerts_count)}</span>
              <span class="soc-chip">Окна: {_soc_html(windows_count)}</span>
              <span class="soc-chip">Ключ цели: {_soc_html(target)}</span>
              <div class="soc-muted">Обновлено: {_soc_html(updated)}</div>
              <div class="soc-evidence"><b>Описание:</b> {_soc_html(summary)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_session_attack_cards(windows: List[Dict[str, Any]], *, limit: int = 12) -> None:
    attack_windows = [w for w in windows if _soc_is_attack_window(w)]
    if not attack_windows:
        st.success("В обработанных окнах сессии атакующие паттерны не обнаружены.")
        return

    st.markdown("#### Главные события для SOC-аналитика")
    for idx, w in enumerate(attack_windows[:limit], start=1):
        verdict = _soc_attack_ru(fix_text(w.get("final_file_verdict")) or "—") if "fix_text" in globals() else _soc_attack_ru(w.get("final_file_verdict"))
        risk = _soc_safe_text(fix_text(w.get("risk_level")) if "fix_text" in globals() else w.get("risk_level"))
        pattern = _soc_pattern_ru(w.get("attack_pattern_type"))
        types = _soc_types_text(w.get("detected_attack_types"))
        target = _soc_target_from_window(w)
        reason = _soc_safe_text(fix_text(w.get("final_file_reason")) if "fix_text" in globals() else w.get("final_file_reason"))
        received = _soc_safe_text(w.get("received_at"))
        flows = _soc_safe_int(w.get("flow_count_extracted"), 0)
        model_ready = _soc_safe_int(w.get("model_ready_flow_count"), 0)
        card_class = "soc-card-high" if str(risk).lower().startswith("выс") or str(risk).lower() == "high" else "soc-card-medium"

        st.markdown(
            f"""
            <div class="soc-card {card_class}">
              <div class="soc-card-title">{idx}. {_soc_html(verdict)} — {_soc_html(target)}</div>
              <span class="soc-chip">Риск: {_soc_html(risk)}</span>
              <span class="soc-chip">Типы: {_soc_html(types)}</span>
              <span class="soc-chip">Flow: {_soc_html(flows)}</span>
              <span class="soc-chip">Model-ready: {_soc_html(model_ready)}</span>
              <span class="soc-chip">Паттерн: {_soc_html(pattern)}</span>
              <div class="soc-muted">Время: {_soc_html(received)}</div>
              <div class="soc-evidence"><b>Evidence:</b> {_soc_html(reason)}</div>
              <div class="soc-action"><b>Реакция:</b> {_soc_html(_soc_response_hint(w))}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

# === ATLAS-GEN FINAL READABILITY OVERRIDES END ===


def _render_llm_text_section(title: str, value: Any) -> None:
    if value is None:
        return

    if isinstance(value, list):
        if not value:
            return
        st.markdown(f"**{title}**")
        for item in value:
            st.markdown(f"- {item}")
        return

    value_text = str(value).strip()
    if not value_text:
        return

    st.markdown(f"**{title}**")

    # Для чек-листов длинный текст нельзя выводить одним абзацем.
    if "чек-лист" in title.lower() or "ручной провер" in title.lower():
        normalized = value_text.replace("\r\n", "\n").replace("\r", "\n")
        normalized = re.sub(
            r"\s+(?=(Проверить|Сопоставить|Для\s+DoS|Для\s+DDoS|Не\s+трактовать|Не\s+блокировать|Сохранить)\b)",
            "\n",
            normalized,
        )

        items = [line.strip(" -•") for line in normalized.split("\n") if line.strip(" -•")]
        if len(items) > 1:
            for item in items:
                st.markdown(f"- {item}")
            return

    st.write(value_text)



# === ATLAS-GEN COMPACT SOC SUMMARY HELPERS START ===

def _atlas_soc_is_dict(value):
    return isinstance(value, dict)


def _atlas_soc_as_dict(value):
    return value if isinstance(value, dict) else {}


def _atlas_soc_as_list(value):
    return value if isinstance(value, list) else []


def _atlas_soc_first_present(*values, default="—"):
    for value in values:
        if value is None:
            continue
        if isinstance(value, str):
            stripped = value.strip()
            if stripped and stripped not in {"—", "-", "N/A", "None", "null"}:
                return stripped
            continue
        if value not in ["", [], {}]:
            return value
    return default


def _atlas_soc_to_int(value, default=0):
    import re

    if value is None:
        return default

    if isinstance(value, bool):
        return int(value)

    if isinstance(value, (int, float)):
        try:
            return int(value)
        except Exception:
            return default

    if isinstance(value, list):
        return len(value)

    text = str(value).replace(" ", "").replace(",", ".")
    match = re.search(r"-?\d+(?:\.\d+)?", text)
    if not match:
        return default

    try:
        return int(float(match.group(0)))
    except Exception:
        return default


def _atlas_soc_walk(obj, max_depth=7):
    if max_depth < 0:
        return

    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from _atlas_soc_walk(value, max_depth=max_depth - 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from _atlas_soc_walk(item, max_depth=max_depth - 1)


def _atlas_soc_deep_first(obj, keys, default="—"):
    wanted = {str(k).lower() for k in keys}

    for node in _atlas_soc_walk(obj):
        if not isinstance(node, dict):
            continue

        for key, value in node.items():
            if str(key).lower() in wanted and value not in [None, "", [], {}]:
                return value

    return default


def _atlas_soc_deep_values(obj, keys):
    wanted = {str(k).lower() for k in keys}
    values = []

    for node in _atlas_soc_walk(obj):
        if not isinstance(node, dict):
            continue

        for key, value in node.items():
            if str(key).lower() in wanted and value not in [None, "", [], {}]:
                values.append(value)

    return values


def _atlas_soc_protocol_name(value):
    raw = str(value or "").strip()

    mapping = {
        "6": "TCP",
        "17": "UDP",
        "1": "ICMP",
        "tcp": "TCP",
        "udp": "UDP",
        "icmp": "ICMP",
    }

    return mapping.get(raw.lower(), raw or "—")


def _atlas_soc_parse_target_key(target_key):
    import re

    result = {
        "source_ip": "—",
        "dst_ip": "—",
        "dst_port": "—",
        "dst_ports": [],
        "protocol": "—",
        "kind": "—",
    }

    text = str(target_key or "").strip()

    if not text:
        return result

    # bot_like:<src_ip>-><dst_ip>:tcp:<ports>
    bot_match = re.match(
        r"^bot_like:(?P<src>\d+\.\d+\.\d+\.\d+)->(?P<dst>\d+\.\d+\.\d+\.\d+):(?P<proto>[^:]+):(?P<ports>.+)$",
        text,
        re.IGNORECASE,
    )
    if bot_match:
        ports = re.findall(r"\d{1,5}", bot_match.group("ports") or "")
        result["kind"] = "bot_like"
        result["source_ip"] = bot_match.group("src")
        result["dst_ip"] = bot_match.group("dst")
        result["dst_ports"] = ports
        result["dst_port"] = ", ".join(ports) if ports else "—"
        result["protocol"] = _atlas_soc_protocol_name(bot_match.group("proto"))
        return result

    # auth:ssh:<src_ip>-><dst_ip>:<port>:<proto>
    auth_match = re.match(
        r"^auth:ssh:(?P<src>\d+\.\d+\.\d+\.\d+)->(?P<dst>\d+\.\d+\.\d+\.\d+):(?P<port>\d+):(?P<proto>[^:]+)$",
        text,
        re.IGNORECASE,
    )
    if auth_match:
        result["kind"] = "auth"
        result["source_ip"] = auth_match.group("src")
        result["dst_ip"] = auth_match.group("dst")
        result["dst_port"] = auth_match.group("port")
        result["protocol"] = _atlas_soc_protocol_name(auth_match.group("proto"))
        return result

    # scan:<src_ip>-><dst_ip>:<proto>
    scan_match = re.match(
        r"^(?P<kind>scan|scanning|recon):(?P<src>\d+\.\d+\.\d+\.\d+)->(?P<dst>\d+\.\d+\.\d+\.\d+):(?P<proto>[^:]+)$",
        text,
        re.IGNORECASE,
    )

    if scan_match:
        result["kind"] = "scan"
        result["source_ip"] = scan_match.group("src")
        result["dst_ip"] = scan_match.group("dst")
        result["protocol"] = _atlas_soc_protocol_name(scan_match.group("proto"))
        return result

    # dos:<dst_ip>:<port>:<proto> / flood:<dst_ip>:<port>:<proto>
    svc_match = re.match(
        r"^(?P<kind>[A-Za-z_]+):(?P<dst>\d+\.\d+\.\d+\.\d+):(?P<port>\d+):(?P<proto>[^:]+)$",
        text,
        re.IGNORECASE,
    )

    if svc_match:
        result["kind"] = svc_match.group("kind")
        result["dst_ip"] = svc_match.group("dst")
        result["dst_port"] = svc_match.group("port")
        result["protocol"] = _atlas_soc_protocol_name(svc_match.group("proto"))
        return result
    
    # Already human-readable target: <dst_ip>:<port>/<proto>
    # or <src_ip> -> <dst_ip>:<port>/<proto>
    readable_match = re.match(
        r"^(?:(?P<src>\d+\.\d+\.\d+\.\d+)\s*(?:->|→)\s*)?"
        r"(?P<dst>\d+\.\d+\.\d+\.\d+):(?P<port>\d{1,5})/(?P<proto>[^/\s]+)$",
        text,
        re.IGNORECASE,
    )
    if readable_match:
        result["kind"] = "auth" if readable_match.group("src") else "service"
        result["source_ip"] = readable_match.group("src") or "—"
        result["dst_ip"] = readable_match.group("dst")
        result["dst_port"] = readable_match.group("port")
        result["protocol"] = _atlas_soc_protocol_name(readable_match.group("proto"))
        return result
    
    return result


def _atlas_soc_humanize_target_key(value: Any) -> str:
    parsed = _atlas_soc_parse_target_key(value)
    kind = str(parsed.get("kind") or "").lower()
    src = str(parsed.get("source_ip") or "").strip("—")
    dst = str(parsed.get("dst_ip") or "").strip("—")
    port = str(parsed.get("dst_port") or "").strip("—")
    proto = str(parsed.get("protocol") or "").strip("—")

    if dst and port:
        target = f"{dst}:{port}/{proto or '—'}"
    elif dst:
        target = f"{dst}/{proto}" if proto else dst
    else:
        target = ""

    if src and kind in {"auth", "scan", "scanning", "recon", "bot_like"}:
        return f"{src} → {target or '—'}"
    if target:
        return target
    return "—"


def _atlas_soc_translate_verdict(value):
    raw = str(value or "").strip()
    low = raw.lower()

    mapping = {
        "scanning": "Сканирование портов",
        "reconnaissance": "Разведка",
        "dos": "DoS-атака",
        "ddos": "DDoS-атака",
        "brute force": "Brute Force",
        "password": "Подбор пароля SSH",
        "bot": "Bot-like / C2-like beaconing",
        "bot-like": "Bot-like / C2-like beaconing",
        "bot_like": "Bot-like / C2-like beaconing",
        "bot_like_beaconing": "Bot-like / C2-like beaconing",
        "confirmed_bot_like_beaconing": "Bot-like / C2-like beaconing",
        "bot-like / c2-like beaconing": "Bot-like / C2-like beaconing",
        "benign": "Нормальный трафик",
        "mixed attack-like traffic": "Смешанная подозрительная активность",
        "mixed attack": "Смешанная подозрительная активность",
    }

    return mapping.get(low, raw or "—")


def _atlas_soc_translate_severity(value):
    return _soc_risk_word_ru(value)


def _atlas_soc_translate_status(value):
    raw = str(value or "").strip()
    low = raw.lower()

    mapping = {
        "open": "Открыт",
        "closed": "Закрыт",
        "active": "Активен",
        "cooldown": "Cooldown",
        "resolved": "Закрыт",
    }

    return mapping.get(low, raw or "—")


def _atlas_soc_extract_mitre(report, payload, incident, verdict, target_key):
    import re

    mitre = _atlas_soc_as_dict(payload.get("mitre"))
    current = _atlas_soc_as_dict(mitre.get("current_technique"))

    technique_id = _atlas_soc_first_present(
        report.get("current_technique_id"),
        report.get("technique_id"),
        report.get("mitre_technique_id"),
        incident.get("current_technique_id"),
        incident.get("technique_id"),
        incident.get("mitre_technique_id"),
        mitre.get("current_technique_id"),
        mitre.get("technique_id"),
        mitre.get("mitre_technique_id"),
        current.get("short_id"),
        current.get("technique_id"),
        current.get("id"),
        default="—",
    )

    technique_name = _atlas_soc_first_present(
        report.get("current_technique_name"),
        report.get("technique_name"),
        report.get("mitre_technique_name"),
        incident.get("current_technique_name"),
        incident.get("technique_name"),
        incident.get("mitre_technique_name"),
        mitre.get("current_technique_name"),
        mitre.get("technique_name"),
        mitre.get("mitre_technique_name"),
        current.get("name"),
        default="—",
    )

    # Try first technique from lists.
    if technique_id == "—" or technique_name == "—":
        for key in ["techniques", "next_steps", "mapped_techniques"]:
            items = mitre.get(key)
            if isinstance(items, list) and items:
                first = items[0] if isinstance(items[0], dict) else {}
                technique_id = _atlas_soc_first_present(
                    technique_id if technique_id != "—" else None,
                    first.get("short_id"),
                    first.get("technique_id"),
                    first.get("id"),
                    first.get("technique"),
                    default="—",
                )
                technique_name = _atlas_soc_first_present(
                    technique_name if technique_name != "—" else None,
                    first.get("name"),
                    first.get("technique_name"),
                    default="—",
                )
                break

    verdict_low = str(verdict or "").lower()
    target_low = str(target_key or "").lower()

    # Deterministic project mapping when backend did not pass structured MITRE into this tab.
    if technique_id == "—":
        if "scan" in verdict_low or target_low.startswith("scan:"):
            technique_id, technique_name = "T1046", "Network Service Discovery"
        elif "ddos" in verdict_low:
            technique_id, technique_name = "T1498", "Network Denial of Service"
        elif "dos" in verdict_low or "flood" in target_low:
            technique_id, technique_name = "T1499", "Endpoint Denial of Service"
        elif "password" in verdict_low:
            technique_id, technique_name = "T1110.001", "Password Guessing"
        elif "brute" in verdict_low:
            technique_id, technique_name = "T1110", "Brute Force"

    return str(technique_id or "—"), str(technique_name or "—")


def _atlas_soc_extract_port_info(payload, report):
    port_count_keys = [
        "target_ports_count",
        "target_port_count",
        "ports_count",
        "port_count",
        "unique_ports",
        "unique_dst_ports",
        "dst_ports_count",
        "scanned_ports_count",
        "num_ports",
    ]

    port_list_keys = [
        "ports",
        "target_ports",
        "dst_ports",
        "scanned_ports",
        "open_ports",
    ]

    counts = []
    for value in _atlas_soc_deep_values(payload, port_count_keys):
        n = _atlas_soc_to_int(value)
        if n > 0:
            counts.append(n)

    port_values = []
    for value in _atlas_soc_deep_values(payload, port_list_keys):
        if isinstance(value, list):
            for item in value:
                n = _atlas_soc_to_int(item)
                if n > 0:
                    port_values.append(str(n))
            if len(value) > 0:
                counts.append(len(value))
        else:
            text = str(value)
            import re
            nums = re.findall(r"\b\d{1,5}\b", text)
            for n in nums:
                port_values.append(n)

    port_values = list(dict.fromkeys(port_values))
    port_count = max(counts) if counts else (len(port_values) if port_values else 0)

    return port_count, port_values[:12]


def _atlas_soc_extract_flow_count(payload, report):
    flow_keys = [
        "flow_count",
        "flows",
        "total_flows",
        "attack_flow_count",
        "flow_count_in_selected_window",
        "model_ready_records",
        "records",
    ]

    values = []
    for value in _atlas_soc_deep_values(payload, flow_keys):
        n = _atlas_soc_to_int(value)
        if n > 0:
            values.append(n)

    # For incident summary use the maximum observed flow count, not sum of duplicated nested fields.
    return max(values) if values else 0


def _atlas_soc_get_compact_facts(report, payload):
    incident = _atlas_soc_as_dict(payload.get("incident"))
    if not incident:
        incident = _atlas_soc_as_dict(report.get("incident"))

    alerts = _atlas_soc_as_list(payload.get("alerts"))
    windows = _atlas_soc_as_list(payload.get("windows"))

    pcap_chunks = _atlas_soc_first_present(
        payload.get("pcap_chunks"),
        payload.get("chunks"),
        payload.get("evidence_chunks"),
        default=[],
    )
    pcap_chunks = _atlas_soc_as_list(pcap_chunks)

    verdict = _atlas_soc_first_present(
        incident.get("dominant_verdict"),
        incident.get("primary_attack_verdict"),
        incident.get("final_file_verdict"),
        incident.get("verdict"),
        incident.get("attack_class"),
        report.get("verdict"),
        report.get("attack_type"),
        default="—",
    )

    severity = _atlas_soc_first_present(
        incident.get("severity"),
        incident.get("risk_level"),
        incident.get("max_severity"),
        report.get("severity"),
        report.get("risk_level"),
        default="—",
    )

    status = _atlas_soc_first_present(
        incident.get("status"),
        incident.get("incident_status"),
        report.get("status"),
        default="—",
    )

    target_key = _atlas_soc_first_present(
        incident.get("target_key"),
        report.get("target_key"),
        _atlas_soc_deep_first(payload, ["target_key"], default="—"),
        default="—",
    )

    parsed_target = _atlas_soc_parse_target_key(target_key)

    source_ip = _atlas_soc_first_present(
        parsed_target.get("source_ip"),
        _atlas_soc_deep_first(payload, ["src_ip", "source_ip", "attacker_ip", "source"], default="—"),
        default="—",
    )

    dst_ip = _atlas_soc_first_present(
        parsed_target.get("dst_ip"),
        _atlas_soc_deep_first(payload, ["dst_ip", "target_ip", "destination_ip", "target"], default="—"),
        default="—",
    )

    dst_port = _atlas_soc_first_present(
        parsed_target.get("dst_port"),
        _atlas_soc_deep_first(payload, ["dst_port", "target_port", "destination_port", "port"], default="—"),
        default="—",
    )

    protocol = _atlas_soc_protocol_name(
        _atlas_soc_first_present(
            parsed_target.get("protocol"),
            _atlas_soc_deep_first(payload, ["protocol", "proto", "l4_proto"], default="—"),
            default="—",
        )
    )

    technique_id, technique_name = _atlas_soc_extract_mitre(report, payload, incident, verdict, target_key)

    port_count, top_ports = _atlas_soc_extract_port_info(payload, report)
    flow_count = _atlas_soc_extract_flow_count(payload, report)

    return {
        "incident": incident,
        "alerts": alerts,
        "windows": windows,
        "pcap_chunks": pcap_chunks,
        "verdict": verdict,
        "verdict_ru": _atlas_soc_translate_verdict(verdict),
        "severity": severity,
        "severity_ru": _atlas_soc_translate_severity(severity),
        "status": status,
        "status_ru": _atlas_soc_translate_status(status),
        "target_key": target_key,
        "source_ip": source_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "technique_id": technique_id,
        "technique_name": technique_name,
        "port_count": port_count,
        "top_ports": top_ports,
        "flow_count": flow_count,
        "alerts_count": len(alerts),
        "windows_count": len(windows),
        "pcap_count": len(pcap_chunks),
    }


def _atlas_soc_build_summary_texts(facts):
    verdict_low = str(facts.get("verdict") or "").lower()
    tech_id = str(facts.get("technique_id") or "")
    target_key = str(facts.get("target_key") or "")
    source_ip = str(facts.get("source_ip") or "—")
    dst_ip = str(facts.get("dst_ip") or "—")
    dst_port = str(facts.get("dst_port") or "—")
    protocol = str(facts.get("protocol") or "—")
    port_count = int(facts.get("port_count") or 0)
    flow_count = int(facts.get("flow_count") or 0)

    is_scan = "scan" in verdict_low or tech_id == "T1046" or target_key.lower().startswith("scan:")
    is_ddos = "ddos" in verdict_low or tech_id == "T1498"
    is_dos = ("dos" in verdict_low or "flood" in target_key.lower() or tech_id == "T1499") and not is_ddos
    is_bruteforce = "brute" in verdict_low or "password" in verdict_low or tech_id == "T1110"

    if is_scan:
        ports_text = f" по {port_count} целевым портам" if port_count else " по нескольким целевым портам"
        flows_text = f" в {flow_count} flow-потоках" if flow_count else ""
        observation = (
            f"Источник {source_ip} обращался к {dst_ip}{ports_text}{flows_text} через {protocol}. "
            "Поведение соответствует port scanning / reconnaissance."
        )
        risk = (
            "Средний — сканирование само по себе не доказывает компрометацию, "
            "но может быть этапом разведки перед эксплуатацией открытых сервисов."
        )
        checks = [
            f"Проверить, является ли {source_ip} разрешённым scanner/admin host.",
            f"Проверить, какие порты на {dst_ip} отвечали и были ли успешные соединения.",
            "Проверить, появились ли после scan попытки эксплуатации, brute force или подключения к найденным сервисам.",
        ]
        response = (
            "Если сканирование несанкционированное — ограничить источник, сохранить PCAP evidence "
            "и проверить открытые сервисы цели."
        )
        refute = "Гипотезу ослабляет плановая проверка, известный vulnerability scanner или отсутствие дальнейшей активности."

    elif is_ddos:
        flows_text = f"{flow_count} flow" if flow_count else "много flow"
        observation = (
            f"Зафиксирована распределённая нагрузка на {dst_ip}:{dst_port} / {protocol}: {flows_text}. "
            "Поведение соответствует network-level denial of service."
        )
        risk = (
            "Высокий — возможна деградация сетевого канала, недоступность сервиса или перегрузка внешней инфраструктуры."
        )
        checks = [
            "Проверить PPS/flow rate, загрузку канала и состояние upstream/firewall.",
            "Проверить распределённость source IP и признаки spoofed/random-source traffic.",
            "Проверить доступность сервиса извне и наличие collateral impact.",
        ]
        response = (
            "При подтверждении — включить rate limiting/upstream filtering и не блокировать один IP без PCAP-валидации."
        )
        refute = "Гипотезу ослабляет отсутствие роста сетевой нагрузки и отсутствие деградации доступности."

    elif is_dos:
        flows_text = f"{flow_count} flow" if flow_count else "много flow"
        observation = (
            f"Зафиксирована концентрированная нагрузка на {dst_ip}:{dst_port} / {protocol}: {flows_text}. "
            "Поведение соответствует endpoint/service denial of service."
        )
        risk = (
            "Высокий — целевой сервис может стать недоступным из-за исчерпания соединений, CPU/RAM или лимитов приложения."
        )
        checks = [
            f"Проверить логи сервиса на {dst_ip}:{dst_port}, ошибки timeout/reset и число активных соединений.",
            "Проверить, один источник или множество источников формируют нагрузку.",
            "Проверить доступность сервиса для легитимных клиентов.",
        ]
        response = (
            "При подтверждении — ограничить нелегитимный источник или включить rate limiting на firewall/WAF/уровне сервиса."
        )
        refute = "Гипотезу ослабляет стабильная работа сервиса и отсутствие роста соединений/ошибок."

    elif is_bruteforce:
        observation = (
            f"Зафиксированы признаки подбора доступа к цели {dst_ip}. "
            "Поведение соответствует brute force / password attack."
        )
        risk = (
            "Средний/высокий — риск компрометации учётной записи зависит от успешных входов и политики блокировки."
        )
        checks = [
            "Проверить failed/successful login events по источнику и учётным записям.",
            "Проверить частоту попыток и наличие успешного входа после серии отказов.",
            "Проверить MFA, lockout policy и нетипичные гео/IP признаки.",
        ]
        response = "При подтверждении — заблокировать источник, сбросить рискованные учётные данные и усилить MFA/lockout."
        refute = "Гипотезу ослабляет легитимный тест, отсутствие failed-login серии или отсутствие успешного входа."

    else:
        observation = (
            f"Система зафиксировала активность типа {facts.get('verdict_ru')} по цели {facts.get('target_key')}. "
            "Инцидент требует проверки по evidence, SIEM и PCAP."
        )
        risk = (
            f"{facts.get('severity_ru')} — риск зависит от подтверждения поведения в логах, PCAP и контексте цели."
        )
        checks = [
            "Проверить связанные alerts/windows и PCAP evidence.",
            "Сверить источник, цель, порт и протокол с ожидаемой сетевой схемой.",
            "Проверить, есть ли продолжение атаки или связанные события в SIEM.",
        ]
        response = "При подтверждении — сохранить evidence и применить ограничение только по подтверждённому вектору."
        refute = "Гипотезу ослабляет плановая активность, отсутствие повторяемости и отсутствие подтверждения в логах."

    return {
        "observation": observation,
        "risk": risk,
        "checks": checks,
        "response": response,
        "refute": refute,
    }


def _atlas_render_compact_soc_summary(report, payload, attack_groups: List[Dict[str, Any]] | None = None):
    attack_groups = attack_groups or []
    def _session_detected_groups() -> List[str]:
        pcap = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
        risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
        live = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
        structured = [
            pcap.get("detected_attack_types"),
            pcap.get("techniques"),
            pcap.get("mitre_coverage"),
            risk.get("dominant_attack_class"),
            live.get("detected_attack_types"),
            live.get("dominant_attack"),
            payload.get("detected_attack_classes"),
            payload.get("mitre_coverage"),
            payload.get("alerts_preview"),
            payload.get("incidents_preview"),
        ]
        text = json.dumps(structured, ensure_ascii=False, default=str).lower()
        groups: List[str] = []
        if "ddos" in text or "t1498" in text:
            groups.append("DDoS")
        if (
            re.search(r"(^|[^a-z])dos([^a-z]|$)", text)
            or "t1499" in text
            or "endpoint denial of service" in text
            or "single-source service pressure" in text
        ):
            groups.append("DoS")
        if "scan" in text or "скан" in text or "t1046" in text:
            groups.append("Scanning")
        if "recon" in text or "развед" in text or "t1595" in text:
            groups.append("Reconnaissance")
        if "password" in text or "парол" in text:
            groups.append("Подбор пароля SSH")
        if "t1110" in text or "brute" in text:
            groups.append("Brute Force SSH")
        return list(dict.fromkeys(groups))

    def _session_total_flows() -> Any:
        pcap = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        live = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
        for candidate in [
            pcap.get("total_flows"),
            pcap.get("model_ready_flow_count"),
            payload.get("total_flows"),
            payload.get("model_ready_flow_count"),
            net.get("total_flows"),
            live.get("total_flows"),
            live.get("model_ready_flow_count"),
        ]:
            if candidate not in (None, "", "—", "-"):
                return candidate
        attack_counts = live.get("attack_flow_counts") or payload.get("attack_flow_counts")
        if isinstance(attack_counts, dict):
            total = sum(_soc_safe_int(v) for v in attack_counts.values())
            if total > 0:
                return total
        return "—"

    def _humanize_target_key(value: Any) -> str:
        raw = str(value or "").strip()
        if not raw:
            return "—"
        humanized = _atlas_soc_humanize_target_key(raw)
        return humanized if humanized != "—" else "—"

    def _summary_family_title(family: str) -> str:
        return {
            "DDoS": "DDoS / Network Denial of Service",
            "DoS": "DoS / Service pressure",
            "Password": "Подбор пароля SSH",
            "Brute Force SSH": "Brute Force SSH",
            "Scanning": "Сканирование",
            "Reconnaissance": "Разведка",
        }.get(str(family), str(family or "Группа атаки"))

    def _summary_family_mitre(family: str) -> str:
        return {
            "DDoS": "T1498",
            "DoS": "T1499",
            "Password": "T1110.001",
            "Brute Force SSH": "T1110",
            "Scanning": "T1046",
            "Reconnaissance": "T1595",
        }.get(str(family), "—")

    def _summary_group_target_label(group: Dict[str, Any]) -> str:
        family = str(group.get("family") or "")
        src = str(group.get("src_ip") or "").strip()
        dst = str(group.get("dst_ip") or "").strip()
        port = str(group.get("dst_port") or "").strip()
        proto = str(group.get("protocol") or "").strip()

        src = "" if src in {"-", "—", "None"} else src
        dst = "" if dst in {"-", "—", "None"} else dst
        port = "" if port in {"-", "—", "None"} else port
        proto = "" if proto in {"-", "—", "None"} else proto

        ports_values = [
            str(x).strip()
            for x in (group.get("ports") or [])
            if str(x).strip() and str(x).strip() not in {"-", "—"}
        ]

        if family in {"Scanning", "Reconnaissance"}:
            base = f"{src} → {dst}" if src and dst else (dst or src or "—")
            if ports_values:
                return f"{base} / {', '.join(ports_values)} портов"
            return base

        target = dst
        if port:
            target = f"{target}:{port}" if target else port
        if proto:
            target = f"{target}/{proto}" if target else proto

        if family in {"Password", "Brute Force SSH"} and src:
            return f"{src} → {target or '—'}"

        return target or "—"

    def _summary_grouped_targets() -> Dict[str, List[str]]:
        grouped: Dict[str, List[str]] = {}

        for group in attack_groups:
            if not isinstance(group, dict):
                continue

            family = str(group.get("family") or "").strip()
            if not family:
                continue

            target = _summary_group_target_label(group)
            if not target or target == "—":
                continue

            grouped.setdefault(family, [])
            if target not in grouped[family]:
                grouped[family].append(target)

        return grouped

    def _render_summary_grouped_targets() -> None:
        grouped = _summary_grouped_targets()

        if not grouped:
            targets_text = _session_key_targets()
            st.markdown("**Ключевые цели/сервисы:**")
            if targets_text and targets_text != "—":
                for item in [x.strip() for x in str(targets_text).split(";") if x.strip()]:
                    st.markdown(f"- `{item}`")
            else:
                st.write("—")
            return

        st.markdown("**Подтверждённые группы атак и ключевые цели/сервисы:**")

        order = ["DDoS", "DoS", "Password", "Brute Force SSH", "Scanning", "Reconnaissance"]
        cards: List[tuple[str, List[str]]] = [
            (family, grouped.get(family) or [])
            for family in order
            if grouped.get(family)
        ]

        if not cards:
            st.write("—")
            return

        for row_start in range(0, len(cards), 2):
            cols = st.columns(2)

            for col_idx, (family, targets) in enumerate(cards[row_start:row_start + 2]):
                chips = "".join(
                    f'<span class="soc-chip">{_soc_html(target)}</span>'
                    for target in targets
                )

                card_html = (
                    '<div class="soc-card soc-summary-card">'
                    f'<div class="soc-card-title">{_soc_html(_summary_family_title(family))}</div>'
                    f'<span class="soc-chip">MITRE: {_soc_html(_summary_family_mitre(family))}</span>'
                    f'{chips}'
                    '</div>'
                )

                cols[col_idx].markdown(card_html, unsafe_allow_html=True)

    def _session_key_targets() -> str:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        services = net.get("top_attacked_services_by_flows")
        if not isinstance(services, list):
            services = []

        def _as_int(value: Any) -> int:
            try:
                return int(str(value).replace(" ", "").replace(",", "").strip())
            except Exception:
                return 0

        def _fmt_count(value: Any) -> str:
            number = _as_int(value)
            return f"{number:,}".replace(",", " ") if number > 0 else ""

        def _item_text(item: Dict[str, Any]) -> str:
            return " ".join(
                str(item.get(key) or "")
                for key in [
                    "title",
                    "summary",
                    "target_key",
                    "correlation_key",
                    "current_technique_id",
                    "current_technique_name",
                    "attack_class_for_mitre",
                    "final_file_verdict",
                ]
            )

        def _is_discovery_item(item: Dict[str, Any]) -> bool:
            text = _item_text(item).lower()
            target_key = str(item.get("target_key") or item.get("correlation_key") or "").lower()
            return (
                target_key.startswith(("scan:", "scanning:", "recon:"))
                or "t1046" in text
                or "t1595" in text
                or "network service discovery" in text
                or "active scanning" in text
                or "reconnaissance" in text
                or "сканирование" in text
                or "развед" in text
            )

        def _extract_port_count(item: Dict[str, Any]) -> int:
            for key in ["unique_dst_ports", "dst_ports", "ports", "port_count", "target_ports", "scanned_ports"]:
                value = item.get(key)
                if isinstance(value, list):
                    return len(value)
                number = _as_int(value)
                if number > 0:
                    return number

            text = _item_text(item)

            patterns = [
                r"/\s*портов\s*=\s*(\d[\d\s]*)",
                r"\bпортов\s*[:=]\s*(\d[\d\s]*)",
                r"\bпо\s+(\d[\d\s]*)\s+порт",
                r"\bк\s+(\d[\d\s]*)\s+порт",
                r"\bports?\s*[:=]\s*(\d[\d\s]*)",
                r"\bacross\s+(\d[\d\s]*)\s+destination\s+ports\b",
            ]

            for pattern in patterns:
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    number = _as_int(match.group(1))
                    if number > 0:
                        return number

            return 0

        def _discovery_target_label(item: Dict[str, Any]) -> str:
            target_key = item.get("target_key") or item.get("correlation_key")
            parsed = _atlas_soc_parse_target_key(target_key)

            src = str(parsed.get("source_ip") or "").strip("—")
            dst = str(parsed.get("dst_ip") or "").strip("—")
            proto = str(parsed.get("protocol") or "").strip("—")

            text = _item_text(item)
            ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)

            if not src and len(ips) >= 2:
                src = ips[0]
            if not dst and len(ips) >= 2:
                dst = ips[1]
            elif not dst and ips:
                dst = ips[-1]

            port_count = _extract_port_count(item)

            if src and dst and port_count > 0:
                return f"{src} → {dst} / {_fmt_count(port_count)} портов"
            if src and dst:
                return f"{src} → {dst}/{proto or 'TCP'}"
            if dst and port_count > 0:
                return f"{dst} / {_fmt_count(port_count)} портов"

            return _humanize_target_key(target_key)

        targets: List[str] = []
        discovery_dst_ips: set[str] = set()

        for item in (payload.get("incidents_preview") or []) + (payload.get("alerts_preview") or []):
            if not isinstance(item, dict):
                continue

            target = item.get("target_key") or item.get("correlation_key")
            if not target:
                continue

            if _is_discovery_item(item):
                label = _discovery_target_label(item)
                if label and label != "—":
                    targets.append(label)

                parsed = _atlas_soc_parse_target_key(target)
                dst = str(parsed.get("dst_ip") or "").strip("—")
                if not dst:
                    ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", _item_text(item))
                    if len(ips) >= 2:
                        dst = ips[1]
                    elif ips:
                        dst = ips[-1]
                if dst:
                    discovery_dst_ips.add(dst)
                continue

            label = _humanize_target_key(target)
            if label and label != "—":
                targets.append(label)

        for svc in services[:5]:
            if not isinstance(svc, dict):
                continue

            ip = svc.get("dst_ip") or svc.get("ip") or svc.get("target_ip")
            port = svc.get("dst_port") or svc.get("port")
            proto = _atlas_soc_protocol_name(
                svc.get("protocol_label") or svc.get("protocol") or svc.get("proto")
            )

            if not ip or not port:
                continue

            label = _humanize_target_key(f"{ip}:{port}/{proto or '—'}")

            service_text = " ".join(
                str(x)
                for x in [
                    svc.get("attack_type"),
                    svc.get("attack_class"),
                    svc.get("verdict"),
                    svc.get("label"),
                    " ".join(str(v) for v in (svc.get("attack_types") or []))
                    if isinstance(svc.get("attack_types"), list)
                    else svc.get("attack_types"),
                ]
                if x
            ).lower()

            service_is_confirmed_pressure = bool(
                re.search(
                    r"\bddos\b|\bdos\b|t1498|t1499|flood|service pressure|single-source",
                    service_text,
                )
            )

            # Если цель уже покрыта scan/recon group, не добавляем случайные отдельные порты
            # вроде <dst_ip>:<port>/TCP как самостоятельный key target.
            # Но DDoS/DoS/service-pressure сервисы не скрываем.
            if str(ip) in discovery_dst_ips and label not in targets and not service_is_confirmed_pressure:
                continue

            targets.append(label)

        unique_all = [x for x in dict.fromkeys(targets) if x and x != "—"]

        # Если есть точная scan/recon-цель вида:
        # <src_ip> → <dst_ip> / <port_count> портов,
        # то generic-вариант <src_ip> → <dst_ip>/TCP не нужен.
        discovery_pairs: set[tuple[str, str]] = set()
        for label in unique_all:
            match = re.match(
                r"^(\d{1,3}(?:\.\d{1,3}){3})\s*→\s*"
                r"(\d{1,3}(?:\.\d{1,3}){3})\s*/\s*\d[\d\s]*\s+порт",
                label,
            )
            if match:
                discovery_pairs.add((match.group(1), match.group(2)))

        unique: List[str] = []
        for label in unique_all:
            generic = re.match(
                r"^(\d{1,3}(?:\.\d{1,3}){3})\s*→\s*"
                r"(\d{1,3}(?:\.\d{1,3}){3})/(TCP|UDP|ICMP)$",
                label,
                re.IGNORECASE,
            )
            if generic and (generic.group(1), generic.group(2)) in discovery_pairs:
                continue
            unique.append(label)

        return "; ".join(unique[:7]) if unique else "—"


    def _render_session_summary() -> bool:
        if not isinstance(payload, dict):
            return False
        pcap = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
        live = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
        risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
        is_session_payload = bool(pcap or live or payload.get("detected_attack_classes") or payload.get("alerts_preview") or payload.get("incidents_preview"))
        if not is_session_payload:
            return False

        verdict = (
            pcap.get("final_file_verdict")
            or pcap.get("verdict")
            or live.get("session_verdict")
            or payload.get("session_verdict")
            or report.get("verdict")
            or "—"
        )
        risk_word = _soc_risk_word_ru(
            risk.get("risk_level")
            or live.get("session_risk_level")
            or payload.get("session_risk_level")
            or report.get("risk_level")
        )
        groups = _session_detected_groups()
        dominant = risk.get("dominant_attack_class") or live.get("dominant_attack") or payload.get("dominant_attack") or "—"
        alerts_count = (
            live.get("alerts_total")
            or pcap.get("alerts_total")
            or payload.get("alerts_total")
            or (payload.get("network_context_summary") or {}).get("alerts_total")
            or len(payload.get("alerts_preview") or [])
        )
        incidents_count = (
            live.get("incidents_total")
            or pcap.get("incidents_total")
            or payload.get("incidents_total")
            or (payload.get("network_context_summary") or {}).get("incidents_total")
            or len(payload.get("incidents_preview") or [])
        )

        st.markdown("**Session-level SOC-сводка**")
        st.caption("Сводка построена по структурированным данным live-сессии: фактам сессии, incidents, alerts, PCAP verdict и MITRE mapping.")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Итог системы", _soc_attack_ru(verdict))
        c2.metric("Уровень риска", risk_word)
        c3.metric("Доминирующая атака", _soc_attack_ru(dominant))
        c4.metric("Мультиатака", "Да" if pcap.get("multi_attack_detected") or live.get("multi_attack_detected") else "Нет")

        e1, e2, e3 = st.columns(3)
        e1.metric("Flow-потоки", _session_total_flows())
        e2.metric("Инциденты", incidents_count)
        e3.metric("Оповещения", alerts_count)

        _render_summary_grouped_targets()

        return True

    if _render_session_summary():
        return

    facts = _atlas_soc_get_compact_facts(report, payload)
    texts = _atlas_soc_build_summary_texts(facts)

    st.markdown("**Краткая SOC-сводка**")
    st.caption("Факты ниже собраны из данных incident, alerts/windows, PCAP evidence и MITRE mapping. LLM не переопределяет verdict и evidence.")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Тип атаки", facts["verdict_ru"])
    c2.metric("Уровень риска", facts["severity_ru"])
    c3.metric("Статус", facts["status_ru"])
    c4.metric("MITRE", facts["technique_id"])

    e1, e2, e3, e4 = st.columns(4)
    e1.metric("Alerts", facts["alerts_count"])
    e2.metric("Windows", facts["windows_count"])
    e3.metric("PCAP evidence", facts["pcap_count"])
    e4.metric("Flow", facts["flow_count"] if facts["flow_count"] else "—")

    details = []
    if facts["source_ip"] != "—":
        details.append(f"- **Источник:** `{facts['source_ip']}`")
    if facts["dst_ip"] != "—":
        target = facts["dst_ip"]
        if facts["dst_port"] != "—":
            target += f":{facts['dst_port']}"
        details.append(f"- **Цель:** `{target}`")
    if facts["protocol"] != "—":
        details.append(f"- **Протокол:** `{facts['protocol']}`")
    if facts["port_count"]:
        details.append(f"- **Целевых портов:** `{facts['port_count']}`")
    if facts["top_ports"]:
        details.append(f"- **Примеры портов:** `{', '.join(facts['top_ports'][:10])}`")
    if facts["technique_name"] != "—":
        details.append(f"- **MITRE name:** `{facts['technique_name']}`")
    if facts["target_key"] != "—":
        direction = _atlas_soc_humanize_target_key(facts["target_key"])
        if direction != "—":
            details.append(f"- **Направление:** `{direction}`")

    if details:
        st.markdown("\n".join(details))

    st.markdown("**Наблюдение**")
    st.info(texts["observation"])

    st.markdown("**Риск**")
    st.warning(texts["risk"])

# === ATLAS-GEN COMPACT SOC SUMMARY HELPERS END ===


def _render_llm_report(report: Dict[str, Any]) -> None:
    if not isinstance(report, dict):
        st.warning("LLM-отчёт пустой или некорректный.")
        return

    def _payload() -> Dict[str, Any]:
        data = report.get("source_payload")
        return data if isinstance(data, dict) else {}

    def _txt(value: Any, default: str = "-") -> str:
        if value is None:
            return default
        value = str(value).strip()
        return value if value else default

    def _to_int(value: Any, default: int = 0) -> int:
        try:
            return int(float(str(value).replace(" ", "").replace(",", ".")))
        except Exception:
            return default

    def _short(value: Any, limit: int = 34) -> str:
        value = _txt(value)
        return value[:limit] + ("..." if len(value) > limit else "")

    def _fmt_int(value: Any) -> str:
        return f"{_to_int(value):,}".replace(",", " ")

    def _proto_label_p5(value: Any) -> str:
        raw = _txt(value, "")
        if raw == "6":
            return "TCP"
        if raw == "17":
            return "UDP"
        if raw == "1":
            return "ICMP"
        return raw or "—"

    def _attack_label_p5(value: Any) -> str:
        raw = _txt(value)
        mapping = {
            "DDoS": "DDoS",
            "DoS": "DoS",
            "scanning": "Сканирование",
            "Reconnaissance": "Разведка",
            "Brute Force": "Brute Force SSH",
            "password": "Подбор пароля SSH",
            "Bot": "Bot-like / C2-like beaconing",
            "bot_like": "Bot-like / C2-like beaconing",
            "bot-like": "Bot-like / C2-like beaconing",
            "bot_like_beaconing": "Bot-like / C2-like beaconing",
            "confirmed_bot_like_beaconing": "Bot-like / C2-like beaconing",
            "Bot-like / C2-like beaconing": "Bot-like / C2-like beaconing",
            "-": "Сервис",
        }
        return mapping.get(raw, raw)

    def _add_detected_group_p5(groups: set[str], value: Any) -> None:
        if value is None:
            return

        if isinstance(value, dict):
            for key in [
                "class_name",
                "attack_class",
                "dominant_attack_class",
                "dominant_attack",
                "final_file_verdict",
                "category",
                "title",
                "target_key",
                "summary",
                "technique_id",
                "short_id",
                "id",
                "technique_name",
                "name",
                "attack_types",
                "detected_attack_types",
                "types",
                "source_pattern",
            ]:
                _add_detected_group_p5(groups, value.get(key))
            return

        if isinstance(value, (list, tuple, set)):
            for item in value:
                _add_detected_group_p5(groups, item)
            return

        text = str(value).lower()
        if not text:
            return

        if "ddos" in text or "t1498" in text:
            groups.add("DDoS")

        if re.search(r"(^|[^a-z])dos([^a-z]|$)", text) or "t1499" in text or "endpoint denial of service" in text:
            groups.add("DoS")

        if "scan" in text or "\u0441\u043a\u0430\u043d" in text or "t1046" in text:
            groups.add("scanning")

        if "recon" in text or "\u0440\u0430\u0437\u0432\u0435\u0434" in text or "t1595" in text:
            groups.add("Reconnaissance")

        if "t1110.001" in text or "password" in text or "\u043f\u0430\u0440\u043e\u043b" in text:
            groups.add("password")

        if (
            "brute" in text
            or ("t1110" in text and "t1110.001" not in text and "password guessing" not in text)
        ):
            groups.add("Brute Force")

    def _detected_groups_p5(payload: Dict[str, Any]) -> set[str]:
        groups: set[str] = set()
        verdict = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
        risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
        live_summary = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}

        for value in [
            verdict.get("detected_attack_types"),
            verdict.get("final_file_verdict"),
            risk.get("dominant_attack_class"),
            live_summary.get("detected_attack_types"),
            live_summary.get("dominant_attack"),
            payload.get("detected_attack_classes"),
            payload.get("mitre_coverage"),
            payload.get("alerts_preview"),
            payload.get("incidents_preview"),
            net.get("top_attacked_services_by_flows"),
            net.get("top_attacked_services"),
            net.get("scan_targets"),
            net.get("scan_pairs"),
            net.get("reconnaissance_targets"),
            net.get("auth_targets"),
        ]:
            _add_detected_group_p5(groups, value)

        if isinstance(net.get("scan_targets"), list) and net.get("scan_targets"):
            groups.add("scanning")
        if isinstance(net.get("scan_pairs"), list) and net.get("scan_pairs"):
            groups.add("scanning")
        if isinstance(net.get("reconnaissance_targets"), list) and net.get("reconnaissance_targets"):
            groups.add("Reconnaissance")
        if isinstance(net.get("auth_targets"), list) and net.get("auth_targets"):
            groups.add("Brute Force")

        return groups

    def _is_multi_attack_flag_p5(payload: Dict[str, Any]) -> bool:
        for section_name in ["pcap_verdict", "risk_assessment", "live_session_summary"]:
            section = payload.get(section_name)
            value = section.get("multi_attack_detected") if isinstance(section, dict) else None
            if value is True:
                return True
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value != 0:
                return True
            if isinstance(value, str) and value.strip().lower() in {"true", "1", "yes", "y"}:
                return True
        return False

    def _is_mixed_attack_report_p5(payload: Dict[str, Any]) -> bool:
        if _is_multi_attack_flag_p5(payload):
            return True

        non_auth_groups = {"DDoS", "DoS", "scanning", "Reconnaissance"}
        return bool(_detected_groups_p5(payload) & non_auth_groups)

    def _has_auth_signal_p5(payload: Dict[str, Any]) -> bool:
        try:
            net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
            if isinstance(net.get("auth_targets"), list) and net.get("auth_targets"):
                return True

            verdict = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
            risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
            live_summary = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}

            structured_sections = [
                verdict.get("detected_attack_types"),
                verdict.get("techniques"),
                risk.get("dominant_attack_class"),
                live_summary.get("detected_attack_types"),
                live_summary.get("dominant_attack"),
                payload.get("detected_attack_classes"),
                payload.get("mitre_coverage"),
                payload.get("alerts_preview"),
                payload.get("incidents_preview"),
                net.get("auth_targets"),
            ]
            joined = json.dumps(structured_sections, ensure_ascii=False, default=str).lower()

            return (
                "auth:ssh:" in joined
                or "ssh_bruteforce" in joined
                or "ssh_password_guessing" in joined
                or ("t1110" in joined and ("ssh" in joined or "brute" in joined or "password" in joined or "парол" in joined))
            )
        except Exception:
            return False

    def _is_auth_report_p5(payload: Dict[str, Any]) -> bool:
        try:
            if _is_multi_attack_flag_p5(payload):
                return False

            groups = _detected_groups_p5(payload)
            non_auth_groups = {"DDoS", "DoS", "scanning", "Reconnaissance"}
            if groups & non_auth_groups:
                return False

            auth_groups = {"Brute Force", "password"}
            if groups and not groups.issubset(auth_groups):
                return False

            return bool(groups & auth_groups) or _has_auth_signal_p5(payload)
        except Exception:
            return False

    def _get_auth_targets_p5(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        targets = net.get("auth_targets")
        if isinstance(targets, list) and targets:
            return [x for x in targets if isinstance(x, dict)]

        confirmed = _extract_confirmed_text()
        src = "-"
        dst = "-"
        port = "22"
        proto = "TCP"
        flows = 0

        m = re.search(r"Источник:\s*(\d+\.\d+\.\d+\.\d+)", confirmed)
        if m:
            src = m.group(1)

        m = re.search(
            r"Основной сервис аутентификации:\s*(\d+\.\d+\.\d+\.\d+):(\d+)/(TCP|UDP|ICMP)",
            confirmed,
            re.IGNORECASE,
        )
        if m:
            dst, port, proto = m.group(1), m.group(2), m.group(3).upper()

        m = re.search(r"Суммарно по сервису:\s*(\d+)\s*flow", confirmed, re.IGNORECASE)
        if m:
            flows = _to_int(m.group(1))

        if dst != "-" or src != "-":
            return [{
                "src_ip": src,
                "dst_ip": dst,
                "dst_port": port,
                "protocol_label": proto,
                "service": "SSH",
                "flow_count": flows,
            }]

        return []

    def _render_auth_cards_p5(payload: Dict[str, Any]) -> None:
        targets = _get_auth_targets_p5(payload)

        if not targets:
            st.info("Карточки SSH-аутентификации не удалось построить. Детали смотри в подтверждённых находках ниже.")
            return

        st.markdown("**SSH-аутентификация / подбор учётных данных**")

        for idx, item in enumerate(targets[:5], start=1):
            src = _txt(item.get("src_ip") or item.get("source_ip"))
            dst = _txt(item.get("dst_ip") or item.get("target_ip"))
            port = _txt(item.get("dst_port") or item.get("port") or "22")
            proto = _proto_label_p5(item.get("protocol_label") or item.get("protocol") or "6")
            flows = item.get("flow_count") or item.get("flows") or item.get("total_flows")
            unique_ports = item.get("unique_src_ports") or item.get("src_ports") or "—"

            with st.container(border=True):
                st.markdown(f"**{idx}. SSH credential access — {src} → {dst}:{port}/{proto}**")

                cols = st.columns(4)
                cols[0].metric("Flow-потоки", _fmt_int(flows))
                cols[1].metric("Сервис", f"{dst}:{port}/{proto}")
                cols[2].metric("Источник", src)
                cols[3].metric("Уникальные исходные порты", _fmt_int(unique_ports) if unique_ports != "—" else "—")

                st.caption(
                    "Интерпретация: повторные SSH-подключения к сервису аутентификации. "
                    "Успешность входа по PCAP/flow не доказывается — её нужно проверять по SSH/OpenSSH и host-логам."
                )

    def _pattern_label(value: Any) -> str:
        raw = _txt(value)
        mapping = {
            "many_source_or_spoofed_flood": "Много источников / возможный spoofed traffic",
            "single_source_service_pressure": "Один источник / service pressure",
            "inbound_flood": "Входящий flood-трафик",
            "inbound_port_scan": "Сканирование портов",
            "ssh_credential_attempts": "SSH-подбор учётных данных",
        }
        return mapping.get(raw, raw)

    def _extract_confirmed_text() -> str:
        return _txt(report.get("confirmed_findings_ru"), "")

    def _parse_services_from_confirmed_text() -> List[Dict[str, Any]]:
        """
        Fallback parser for confirmed_findings_ru service lines with dst_ip:port/proto,
        flow count, target share, unique source count, attack types and source pattern.
        """
        confirmed = _extract_confirmed_text()
        services: List[Dict[str, Any]] = []

        pattern = re.compile(
            r"(?P<ip>\d+\.\d+\.\d+\.\d+):(?P<port>\d+)/proto\s+(?P<proto>\d+):\s*"
            r"(?P<flows>\d+)\s+flow.*?"
            r"max\s+target_share=(?P<share>[\d.]+)%.*?"
            r"max\s+unique_src_ips=(?P<unique>\d+).*?"
            r"types=(?P<types>[A-Za-z, ]+).*?"
            r"source_pattern=(?P<pattern>[A-Za-z0-9_]+)",
            re.IGNORECASE,
        )

        for m in pattern.finditer(confirmed):
            attack_types = [x.strip() for x in m.group("types").split(",") if x.strip()]
            services.append(
                {
                    "dst_ip": m.group("ip"),
                    "dst_port": m.group("port"),
                    "protocol": m.group("proto"),
                    "flow_count": _to_int(m.group("flows")),
                    "target_share": f'{m.group("share")}%',
                    "unique_src_ips": _to_int(m.group("unique")),
                    "attack_types": attack_types,
                    "source_pattern": m.group("pattern"),
                }
            )

        # Deduplicate by dst/proto/port; keep highest flow.
        by_key: Dict[str, Dict[str, Any]] = {}
        for svc in services:
            key = f'{svc.get("dst_ip")}:{svc.get("dst_port")}:{svc.get("protocol")}'
            old = by_key.get(key)
            if old is None or _to_int(svc.get("flow_count")) > _to_int(old.get("flow_count")):
                by_key[key] = svc

        return sorted(by_key.values(), key=lambda x: _to_int(x.get("flow_count")), reverse=True)

    def _parse_scans_from_confirmed_text() -> List[Dict[str, Any]]:
        confirmed = _extract_confirmed_text()
        scans: List[Dict[str, Any]] = []

        pattern = re.compile(
            r"(?P<src>\d+\.\d+\.\d+\.\d+)\s*(?:→|->)\s*"
            r"(?P<dst>\d+\.\d+\.\d+\.\d+)/proto\s+(?P<proto>\d+):\s*"
            r"(?P<ports>\d+)\s+destination\s+ports,\s*(?P<flows>\d+)\s+flow",
            re.IGNORECASE,
        )

        for m in pattern.finditer(confirmed):
            scans.append(
                {
                    "src_ip": m.group("src"),
                    "dst_ip": m.group("dst"),
                    "protocol": m.group("proto"),
                    "unique_dst_ports": _to_int(m.group("ports")),
                    "flow_count": _to_int(m.group("flows")),
                }
            )

        return scans

    def _get_services(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}

        candidates = [
            net.get("top_attacked_services_by_flows"),
            net.get("top_attacked_services"),
            net.get("top_services"),
            net.get("affected_services"),
            payload.get("top_attacked_services_by_flows"),
            payload.get("top_attacked_services"),
            payload.get("top_services"),
            payload.get("affected_services"),
        ]

        for item in candidates:
            if isinstance(item, list) and item:
                return [x for x in item if isinstance(x, dict)]

        return _parse_services_from_confirmed_text()

    def _get_scans(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}

        candidates = [
            net.get("scan_targets"),
            net.get("scan_pairs"),
            net.get("reconnaissance_targets"),
            payload.get("scan_targets"),
            payload.get("scan_pairs"),
            payload.get("reconnaissance_targets"),
        ]

        for item in candidates:
            if isinstance(item, list) and item:
                return [x for x in item if isinstance(x, dict)]

        return _parse_scans_from_confirmed_text()

    def _render_service_cards(payload: Dict[str, Any]) -> None:
        services = _get_services(payload)

        if not services:
            st.info("Карточки сервисов не удалось построить. Детали смотри в подтверждённых находках ниже.")
            return

        st.markdown("**Затронутые сервисы по числу flow**")

        for idx, svc in enumerate(services[:6], start=1):
            dst_ip = _txt(svc.get("dst_ip") or svc.get("ip") or svc.get("target_ip"))
            dst_port = _txt(svc.get("dst_port") or svc.get("port"))
            proto = _proto_label_p5(svc.get("protocol_label") or svc.get("protocol") or svc.get("proto"))
            flows = svc.get("flow_count") or svc.get("flows") or svc.get("total_flows")
            share = _txt(svc.get("max_target_share") or svc.get("target_share") or svc.get("share"))
            unique = svc.get("max_unique_src_ips") or svc.get("unique_src_ips")
            pattern = _txt(svc.get("source_pattern") or svc.get("pattern"))
            types = svc.get("attack_types") or svc.get("types") or []

            if isinstance(types, list):
                types_txt = ", ".join(str(x) for x in types)
            else:
                types_txt = _txt(types)

            with st.container(border=True):
                st.markdown(f"**{idx}. {_attack_label_p5(types_txt)} — {dst_ip}:{dst_port}/{proto}**")

                cols = st.columns(4)
                cols[0].metric("Flow-потоки", _fmt_int(flows))
                cols[1].metric("Доля цели в группе/окне", share)
                cols[2].metric("Уникальные источники", _fmt_int(unique))
                cols[3].markdown("**Паттерн**")
                cols[3].write(_pattern_label(pattern))

                if "many_source_or_spoofed" in pattern:
                    st.caption(
                        "Интерпретация: много источников или spoofed/random-source flood. "
                        "Не стоит сводить реагирование к блокировке одного IP."
                    )
                elif "single_source" in pattern:
                    st.caption(
                        "Интерпретация: нагрузка на один сервис от одного источника или малого числа источников."
                    )

    def _render_scan_cards(payload: Dict[str, Any]) -> None:
        scans = _get_scans(payload)

        if not scans:
            return

        st.markdown("**Разведка / сканирование**")

        for idx, scan in enumerate(scans[:5], start=1):
            src = _txt(scan.get("src_ip") or scan.get("source_ip"))
            dst = _txt(scan.get("dst_ip") or scan.get("target_ip"))
            proto = _proto_label_p5(scan.get("protocol") or scan.get("proto"))
            ports = scan.get("unique_dst_ports") or scan.get("dst_ports") or scan.get("ports")
            flows = scan.get("flow_count") or scan.get("flows")
            sample_ports = scan.get("sample_dst_ports") or scan.get("sample_ports") or []

            if isinstance(sample_ports, list) and sample_ports:
                sample_txt = ", ".join(str(x) for x in sample_ports[:12])
            else:
                sample_txt = "-"

            with st.container(border=True):
                st.markdown(f"**{idx}. Разведка/сканирование — {src} → {dst}/{proto}**")

                cols = st.columns(3)
                cols[0].metric("Целевые порты", _fmt_int(ports))
                cols[1].metric("Flow-потоки", _fmt_int(flows))
                cols[2].metric("MITRE", "T1046")

                st.caption(f"Примеры портов: {sample_txt}")

    def _source_previews_p5(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        previews: List[Dict[str, Any]] = []
        for key, label in [("alerts_preview", "alert"), ("incidents_preview", "incident")]:
            for item in payload.get(key) or []:
                if isinstance(item, dict):
                    merged = dict(item)
                    merged["_kind"] = label
                    previews.append(merged)
        return previews

    def _preview_text_p5(item: Dict[str, Any]) -> str:
        return " ".join(
            str(item.get(key) or "")
            for key in ["title", "summary", "target_key", "category", "severity"]
        )

    def _preview_groups_p5(item: Dict[str, Any]) -> set[str]:
        groups: set[str] = set()
        _add_detected_group_p5(groups, item)
        return groups

    def _preview_has_group_p5(item: Dict[str, Any], group: str) -> bool:
        groups = _preview_groups_p5(item)
        if group in groups:
            return True
        if group in {"Brute Force", "password", "Brute Force SSH"}:
            return bool(groups & {"Brute Force", "password"})
        if group in {"scanning", "Reconnaissance"}:
            return bool(groups & {"scanning", "Reconnaissance"})
        return False

    def _source_detected_groups_p5(payload: Dict[str, Any]) -> set[str]:
        groups: set[str] = set()
        verdict = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
        _add_detected_group_p5(groups, verdict.get("detected_attack_types"))
        for item in _source_previews_p5(payload):
            _add_detected_group_p5(groups, item)
        return groups

    def _service_groups_p5(service: Dict[str, Any]) -> set[str]:
        groups: set[str] = set()
        for key in ["attack_types", "types", "primary_attack", "final_file_verdict", "source_pattern", "pattern"]:
            _add_detected_group_p5(groups, service.get(key))
        return groups

    def _service_matches_preview_p5(service: Dict[str, Any], preview: Dict[str, Any], group: str) -> bool:
        if not _preview_has_group_p5(preview, group):
            return False

        text = _preview_text_p5(preview).lower()
        target_key = str(preview.get("target_key") or "").lower()
        dst_ip = _txt(service.get("dst_ip") or service.get("ip") or service.get("target_ip"), "").lower()
        dst_port = _txt(service.get("dst_port") or service.get("port"), "").lower()
        proto = _txt(service.get("protocol") or service.get("proto") or service.get("protocol_label"), "").lower()

        if dst_ip and dst_ip in text and dst_port and dst_port in text:
            return True
        if target_key.startswith("flood:") and dst_ip and dst_ip in target_key and dst_port and dst_port in target_key:
            return True
        if target_key.startswith("service:") and dst_ip and dst_ip in target_key and dst_port and dst_port in target_key:
            return True
        if proto and dst_ip and dst_ip in target_key and proto in target_key:
            return True
        return False

    def _confirmed_services_for_group_p5(payload: Dict[str, Any], group: str) -> List[Dict[str, Any]]:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        services = net.get("top_attacked_services_by_flows")
        if not isinstance(services, list):
            return []

        previews = [item for item in _source_previews_p5(payload) if _preview_has_group_p5(item, group)]
        if not previews or group not in _source_detected_groups_p5(payload):
            return []

        result: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for service in services:
            if not isinstance(service, dict):
                continue
            service_groups = _service_groups_p5(service)
            linked = any(_service_matches_preview_p5(service, preview, group) for preview in previews)
            if not linked:
                continue
            if service_groups and group not in service_groups and not (group in {"DDoS", "DoS"} and service_groups & {"DDoS", "DoS"}):
                continue

            key = "|".join(
                [
                    _txt(service.get("dst_ip") or service.get("ip") or service.get("target_ip")),
                    _txt(service.get("dst_port") or service.get("port")),
                    _txt(service.get("protocol") or service.get("proto") or service.get("protocol_label")),
                ]
            )
            if key in seen:
                continue
            seen.add(key)
            result.append(service)

        return sorted(result, key=lambda x: _to_int(x.get("flow_count") or x.get("flows") or x.get("total_flows")), reverse=True)

    def _render_mixed_service_group_p5(payload: Dict[str, Any], group: str, title: str) -> bool:
        services = _confirmed_services_for_group_p5(payload, group)
        previews = [item for item in _source_previews_p5(payload) if _preview_has_group_p5(item, group)]
        if not services:
            return _render_preview_cards_p5(title, previews)

        st.markdown(f"**{title}**")
        for idx, svc in enumerate(services[:4], start=1):
            dst_ip = _txt(svc.get("dst_ip") or svc.get("ip") or svc.get("target_ip"))
            dst_port = _txt(svc.get("dst_port") or svc.get("port"))
            proto = _proto_label_p5(svc.get("protocol_label") or svc.get("protocol") or svc.get("proto"))
            flows = svc.get("flow_count") or svc.get("flows") or svc.get("total_flows")
            share = _txt(svc.get("max_target_share") or svc.get("target_share") or svc.get("share"))
            unique = svc.get("max_unique_src_ips") or svc.get("unique_src_ips")
            pattern = _txt(svc.get("source_pattern") or svc.get("pattern"))

            with st.container(border=True):
                st.markdown(f"**{idx}. {group} — {dst_ip}:{dst_port}/{proto}**")
                cols = st.columns(4)
                cols[0].metric("Flow-потоки", _fmt_int(flows))
                cols[1].metric("Доля цели в группе/окне", share)
                cols[2].metric("Уникальные источники", _fmt_int(unique))
                cols[3].markdown("**Паттерн**")
                cols[3].write(_pattern_label(pattern))
        return True

    def _render_preview_cards_p5(title: str, previews: List[Dict[str, Any]]) -> bool:
        if not previews:
            return False

        st.markdown(f"**{title}**")
        for idx, item in enumerate(previews[:5], start=1):
            with st.container(border=True):
                st.markdown(f"**{idx}. {_txt(item.get('title') or item.get('category') or item.get('_kind'))}**")
                cols = st.columns(3)
                cols[0].metric("Риск", _soc_risk_word_ru(item.get("severity")))
                cols[1].markdown("**Направление**")
                cols[1].write(_atlas_soc_humanize_target_key(item.get("target_key")))
                cols[2].markdown("**Источник**")
                cols[2].write(_txt(item.get("_kind")))
                summary = _txt(item.get("summary"), "")
                if summary:
                    st.caption(summary)
        return True

    def _render_mixed_auth_group_p5(payload: Dict[str, Any]) -> bool:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        targets = [x for x in (net.get("auth_targets") or []) if isinstance(x, dict)] if isinstance(net.get("auth_targets"), list) else []
        previews = [
            item for item in _source_previews_p5(payload)
            if _preview_has_group_p5(item, "Brute Force") or _preview_has_group_p5(item, "password")
        ]

        if targets:
            st.markdown("**SSH/password/Brute Force**")
            for idx, item in enumerate(targets[:4], start=1):
                src = _txt(item.get("src_ip") or item.get("source_ip"))
                dst = _txt(item.get("dst_ip") or item.get("target_ip"))
                port = _txt(item.get("dst_port") or item.get("port") or "22")
                proto = _proto_label_p5(item.get("protocol_label") or item.get("protocol") or "6")
                flows = item.get("flow_count") or item.get("flows") or item.get("total_flows")
                with st.container(border=True):
                    st.markdown(f"**{idx}. SSH/password — {src} → {dst}:{port}/{proto}**")
                    cols = st.columns(3)
                    cols[0].metric("Flow-потоки", _fmt_int(flows))
                    cols[1].markdown("**Источник**")
                    cols[1].write(src)
                    cols[2].markdown("**Сервис**")
                    cols[2].write(f"{dst}:{port}/{proto}")
            return True

        return _render_preview_cards_p5("SSH/password/Brute Force", previews)

    def _scan_matches_preview_p5(scan: Dict[str, Any], preview: Dict[str, Any]) -> bool:
        if not (_preview_has_group_p5(preview, "scanning") or _preview_has_group_p5(preview, "Reconnaissance")):
            return False
        text = _preview_text_p5(preview).lower()
        src = _txt(scan.get("src_ip") or scan.get("source_ip"), "").lower()
        dst = _txt(scan.get("dst_ip") or scan.get("target_ip"), "").lower()
        target_key = str(preview.get("target_key") or "").lower()
        if src and dst and src in text and dst in text:
            return True
        if target_key.startswith("scan:") and ((src and src in target_key) or (dst and dst in target_key)):
            return True
        return False

    def _render_mixed_scan_group_p5(payload: Dict[str, Any]) -> bool:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        scans = net.get("scan_targets")
        scans = [x for x in scans if isinstance(x, dict)] if isinstance(scans, list) else []
        previews = [
            item for item in _source_previews_p5(payload)
            if _preview_has_group_p5(item, "scanning") or _preview_has_group_p5(item, "Reconnaissance")
        ]

        confirmed_scans = [
            scan for scan in scans
            if any(_scan_matches_preview_p5(scan, preview) for preview in previews)
        ]
        if not confirmed_scans and previews:
            return _render_preview_cards_p5("Сканирование / разведка", previews)
        if not confirmed_scans:
            return False

        st.markdown("**Сканирование / разведка**")
        
        for idx, scan in enumerate(confirmed_scans[:5], start=1):
            src = _txt(scan.get("src_ip") or scan.get("source_ip"))
            dst = _txt(scan.get("dst_ip") or scan.get("target_ip"))
            proto = _proto_label_p5(scan.get("protocol") or scan.get("proto"))
            ports = scan.get("unique_dst_ports") or scan.get("dst_ports") or scan.get("ports")
            flows = scan.get("flow_count") or scan.get("flows")
            sample_ports = scan.get("sample_dst_ports") or scan.get("sample_ports") or []
            sample_txt = ", ".join(str(x) for x in sample_ports[:12]) if isinstance(sample_ports, list) and sample_ports else "-"
            with st.container(border=True):
                st.markdown(f"**{idx}. Сканирование / разведка — {src} → {dst}/{proto}**")
                cols = st.columns(3)
                cols[0].metric("Целевые порты", _fmt_int(ports))
                cols[1].metric("Flow-потоки", _fmt_int(flows))
                cols[2].metric("MITRE", "T1046/T1595")
                st.caption(f"Примеры портов: {sample_txt}")
        return True

    def _family_mitre_p5(family: str) -> str:
        return {
            "DDoS": "T1498",
            "DoS": "T1499",
            "Password": "T1110.001",
            "Brute Force SSH": "T1110",
            "Scanning": "T1046",
            "Reconnaissance": "T1595",
        }.get(family, "—")


    def _families_from_item_p5(item: Dict[str, Any]) -> List[str]:
        title = str(item.get("title") or "")
        summary = str(item.get("summary") or "")
        target_key = str(item.get("target_key") or item.get("correlation_key") or "")
        text = f"{title} {summary} {target_key}".lower()
        target_low = target_key.lower().strip()
        title_low = title.lower().strip()
        summary_low = summary.lower().strip()

        families: List[str] = []

        if target_low.startswith("flood:") or re.search(r"\bddos\b|t1498|network denial of service", text):
            families.append("DDoS")

        if (
            target_low.startswith("dos:")
            or "t1499" in text
            or "endpoint denial of service" in text
            or "single-source service pressure" in text
            or re.search(r"(^|[^a-z])dos([^a-z]|$)", text)
        ):
            families.append("DoS")

        is_password_class = (
            summary_low.startswith("password:")
            or title_low.startswith("password")
            or "password-guessing" in text
            or "password guessing" in text
            or "t1110.001" in text
            or "подбор парол" in text
        )

        is_bruteforce_class = (
            summary_low.startswith("brute force:")
            or title_low.startswith("brute force")
            or "ssh brute-force" in text
            or "ssh brute force" in text
            or ("t1110" in text and "t1110.001" not in text and "password guessing" not in text)
        )

        if is_password_class:
            families.append("Password")

        if is_bruteforce_class:
            families.append("Brute Force SSH")

        # Важно: T1595 / Active Scanning в ATLAS-Gen относится к Reconnaissance,
        # а не к обычному Scanning / T1046.
        is_explicit_scan_key = (
            target_low.startswith("scan:")
            or target_low.startswith("scanning:")
        )

        is_recon = (
            target_low.startswith("recon:")
            or re.search(
                r"\bt1595\b|\breconnaissance\b|active scanning|aggressive reconnaissance|развед",
                text,
            )
        )

        is_scanning = (
            (is_explicit_scan_key and not is_recon)
            or (
                not is_recon
                and re.search(
                    r"\bt1046\b|network service discovery|port scanning|port scan|сканирование портов",
                    text,
                )
            )
        )

        if is_scanning:
            families.append("Scanning")

        if is_recon:
            families.append("Reconnaissance")

        order = ["DDoS", "DoS", "Password", "Brute Force SSH", "Scanning", "Reconnaissance"]
        return [family for family in order if family in set(families)]


    def _risk_rank_p5(value: Any) -> int:
        text = _soc_risk_word_ru(value).lower()
        if "выс" in text or "critical" in text or "high" in text:
            return 3
        if "сред" in text or "medium" in text:
            return 2
        if "низ" in text or "low" in text:
            return 1
        return 0

    def _best_risk_p5(values: List[Any]) -> str:
        cleaned = [x for x in values if x not in (None, "", "-", "—")]
        if not cleaned:
            return "—"
        return _soc_risk_word_ru(max(cleaned, key=_risk_rank_p5))

    def _numeric_metric_p5(item: Dict[str, Any]) -> int:
        for key in ["flow_count", "flows", "total_flows", "attempts", "event_count", "count", "alert_count"]:
            value = item.get(key)
            number = _to_int(value, -1)
            if number >= 0:
                return number
        text = _preview_text_p5(item)
        for pattern in [
            r"\bflows\s*=\s*(\d{1,9})\b",
            r"\b(\d{1,9})\s*/\s*\d{1,9}\s+flows\b",
            r"\bacross\s+\d{1,9}\s+destination\s+ports\s+in\s+(\d{1,9})\s+flows\b",
            r"\b(\d{1,9})\s*(?:flow|flows|attempt|attempts|попыт)",
        ]:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                return _to_int(match.group(1))
        numbers = [int(x) for x in re.findall(r"\b(\d{1,9})\s*(?:flow|flows|attempt|attempts|попыт)", text, re.IGNORECASE)]
        return max(numbers) if numbers else 0

    def _port_metric_p5(item: Dict[str, Any]) -> str:
        for key in ["unique_dst_ports", "dst_ports", "ports", "port_count"]:
            value = item.get(key)
            if value not in (None, "", "-", "—"):
                if isinstance(value, list):
                    return ", ".join(str(x) for x in value)
                return str(value)
        text = _preview_text_p5(item)
        match = re.search(r"\bacross\s+(\d{1,9})\s+destination\s+ports\b", text, re.IGNORECASE)
        return match.group(1) if match else ""


    def _confirmed_discovery_windows_p6() -> List[Dict[str, Any]]:
        text = _report_first_text("confirmed_findings_ru")
        if not text:
            return []

        ip_re = r"\d{1,3}(?:\.\d{1,3}){3}"
        rows: List[Dict[str, Any]] = []

        patterns = [
            re.compile(
                rf"(?P<src>{ip_re})\s*(?:→|->)\s*"
                rf"(?P<dst>{ip_re})/(?P<proto>TCP|UDP|ICMP|6|17|1):\s*"
                rf"(?P<ports>\d[\d\s]*)\s+destination\s+ports,\s*"
                rf"(?P<flows>\d[\d\s]*)\s+flow",
                re.IGNORECASE,
            ),
            re.compile(
                rf"(?P<src>{ip_re})\s+contacted\s+(?P<dst>{ip_re})\s+across\s+"
                rf"(?P<ports>\d[\d\s]*)\s+destination\s+ports\s+in\s+"
                rf"(?P<flows>\d[\d\s]*)\s+flows",
                re.IGNORECASE,
            ),
        ]

        for pattern in patterns:
            for match in pattern.finditer(text):
                ports = _to_int(match.group("ports"))
                flows = _to_int(match.group("flows"))

                if ports <= 0 or flows <= 0:
                    continue

                proto = match.groupdict().get("proto") or "TCP"
                family = "Reconnaissance" if ports >= 500 else "Scanning"

                rows.append({
                    "family": family,
                    "src_ip": match.group("src"),
                    "dst_ip": match.group("dst"),
                    "protocol": _proto_label_p5(proto),
                    "ports": ports,
                    "flows": flows,
                })

        deduped: Dict[tuple, Dict[str, Any]] = {}
        for row in rows:
            key = (
                row.get("family"),
                row.get("src_ip"),
                row.get("dst_ip"),
                row.get("protocol"),
                row.get("ports"),
                row.get("flows"),
            )
            deduped[key] = row

        return list(deduped.values())

    def _confirmed_discovery_windows_for_group_p6(group: Dict[str, Any]) -> List[Dict[str, Any]]:
        family = str(group.get("family") or "")
        if family not in {"Scanning", "Reconnaissance"}:
            return []

        src = _txt(group.get("src_ip"), "")
        dst = _txt(group.get("dst_ip"), "")
        proto = _proto_label_p5(group.get("protocol"))

        matched: List[Dict[str, Any]] = []

        for row in _confirmed_discovery_windows_p6():
            if row.get("family") != family:
                continue

            if src and row.get("src_ip") and src != row.get("src_ip"):
                continue

            if dst and row.get("dst_ip") and dst != row.get("dst_ip"):
                continue

            if proto and proto != "—" and row.get("protocol") and proto != row.get("protocol"):
                continue

            matched.append(row)

        return matched

    def _extract_endpoint_p5(item: Dict[str, Any], family: str) -> Dict[str, str]:
        text = " ".join(
            str(item.get(key) or "")
            for key in [
                "target_key", "correlation_key", "summary", "title", "src_ip", "source_ip",
                "dst_ip", "target_ip", "destination_ip", "dst_port", "target_port", "port",
                "protocol", "proto", "protocol_label",
            ]
        )
        ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)

        src = _txt(item.get("src_ip") or item.get("source_ip") or item.get("attacker_ip"), "")
        dst = _txt(item.get("dst_ip") or item.get("target_ip") or item.get("destination_ip"), "")
        port = _txt(item.get("dst_port") or item.get("target_port") or item.get("destination_port") or item.get("port"), "")
        proto = _proto_label_p5(item.get("protocol_label") or item.get("protocol") or item.get("proto") or "")

        if not src and family in {"Password", "Brute Force SSH", "Scanning", "Reconnaissance"} and len(ips) >= 2:
            src = ips[0]
        if not dst and ips:
            dst = ips[1] if family in {"Password", "Brute Force SSH", "Scanning", "Reconnaissance"} and len(ips) >= 2 else ips[-1]

        if not port:
            match = re.search(r":(\d{1,5})/(TCP|UDP|ICMP|6|17|1)\b", text, re.IGNORECASE)
            if not match:
                match = re.search(r"(?<!\.):(\d{1,5}):(6|17|1)(?:\b|$)", text, re.IGNORECASE)
            if match:
                port = match.group(1)
                if proto in {"", "-", "—"}:
                    proto = _proto_label_p5(match.group(2))

        return {
            "src_ip": src or "",
            "dst_ip": dst or "",
            "dst_port": port or "",
            "protocol": proto if proto not in {"-", "—"} else "",
        }

    def _group_key_p5(item: Dict[str, Any], family: str, endpoint: Dict[str, str]) -> str:
        incident_id = _txt(item.get("incident_id"), "")
        if incident_id:
            return f"{family}|incident|{incident_id}"

        correlation = _txt(item.get("correlation_key") or item.get("target_key"), "")
        if correlation:
            return f"{family}|key|{correlation}"

        return "|".join([
            family,
            endpoint.get("src_ip") or "-",
            endpoint.get("dst_ip") or "-",
            endpoint.get("dst_port") or "-",
            endpoint.get("protocol") or "-",
            _family_mitre_p5(family),
        ])

    def _same_endpoint_p5(group: Dict[str, Any], endpoint: Dict[str, str]) -> bool:
        if endpoint.get("dst_ip") and group.get("dst_ip") and endpoint.get("dst_ip") != group.get("dst_ip"):
            return False
        if endpoint.get("dst_port") and group.get("dst_port") and endpoint.get("dst_port") != group.get("dst_port"):
            return False
        if endpoint.get("protocol") and group.get("protocol") and endpoint.get("protocol") != group.get("protocol"):
            return False
        if endpoint.get("src_ip") and group.get("src_ip") and endpoint.get("src_ip") != group.get("src_ip"):
            return False
        return bool(endpoint.get("dst_ip") or endpoint.get("src_ip") or endpoint.get("dst_port"))

    def _new_attack_group_p5(family: str, item: Dict[str, Any], kind: str) -> Dict[str, Any]:
        endpoint = _extract_endpoint_p5(item, family)
        return {
            "family": family,
            "mitre": _family_mitre_p5(family),
            "key": _group_key_p5(item, family, endpoint),
            "src_ip": endpoint.get("src_ip"),
            "dst_ip": endpoint.get("dst_ip"),
            "dst_port": endpoint.get("dst_port"),
            "protocol": endpoint.get("protocol"),
            "incident_ids": set(),
            "alert_ids": set(),
            "severities": [],
            "sources": [],
            "flow_count": 0,
            "unique_src_ips": None,
            "target_share": None,
            "ports": set(),
        }

    def _merge_attack_group_item_p5(group: Dict[str, Any], item: Dict[str, Any], kind: str) -> None:
        endpoint = _extract_endpoint_p5(item, group["family"])
        for key in ["src_ip", "dst_ip", "dst_port", "protocol"]:
            if not group.get(key) and endpoint.get(key):
                group[key] = endpoint.get(key)
        if item.get("incident_id"):
            group["incident_ids"].add(str(item.get("incident_id")))
        if item.get("alert_id"):
            group["alert_ids"].add(str(item.get("alert_id")))
        group["severities"].append(item.get("severity") or item.get("risk_level"))
        group["sources"].append({"kind": kind, "item": item})
        flow_value = _numeric_metric_p5(item)
        if group["family"] in {"Password", "Brute Force SSH"}:
            group["flow_count"] += flow_value
        else:
            group["flow_count"] = max(group["flow_count"], flow_value)

    def _network_services_p5(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        services = net.get("top_attacked_services_by_flows")
        return [x for x in services if isinstance(x, dict)] if isinstance(services, list) else []

    def _service_endpoint_p5(service: Dict[str, Any]) -> Dict[str, str]:
        return {
            "src_ip": _txt(service.get("src_ip") or service.get("source_ip"), ""),
            "dst_ip": _txt(service.get("dst_ip") or service.get("ip") or service.get("target_ip"), ""),
            "dst_port": _txt(service.get("dst_port") or service.get("port"), ""),
            "protocol": _proto_label_p5(service.get("protocol_label") or service.get("protocol") or service.get("proto") or ""),
        }

    def _enrich_group_from_network_p5(group: Dict[str, Any], payload: Dict[str, Any]) -> None:
        family = group.get("family")
        if family in {"DDoS", "DoS"}:
            for service in _network_services_p5(payload):
                service_families = _families_from_item_p5({
                    "title": ", ".join(str(x) for x in service.get("attack_types") or []),
                    "summary": ", ".join(str(x) for x in service.get("attack_types") or []),
                })
                if family not in service_families:
                    continue
                if not _same_endpoint_p5(group, _service_endpoint_p5(service)):
                    continue
                group["flow_count"] = max(group["flow_count"], _to_int(service.get("flow_count") or service.get("flows") or service.get("total_flows")))
                group["unique_src_ips"] = service.get("max_unique_src_ips") or service.get("unique_src_ips")
                group["target_share"] = service.get("max_target_share") or service.get("target_share") or service.get("share")
                group["pattern"] = service.get("source_pattern") or service.get("pattern")
                break

        if family in {"Password", "Brute Force SSH"}:
            net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
            targets = net.get("auth_targets")
            for target in targets if isinstance(targets, list) else []:
                if not isinstance(target, dict):
                    continue
                endpoint = _extract_endpoint_p5(target, family)
                if not _same_endpoint_p5(group, endpoint):
                    continue
                if not group.get("src_ip") and endpoint.get("src_ip"):
                    group["src_ip"] = endpoint.get("src_ip")
                if not group.get("dst_ip") and endpoint.get("dst_ip"):
                    group["dst_ip"] = endpoint.get("dst_ip")
                if not group.get("dst_port") and endpoint.get("dst_port"):
                    group["dst_port"] = endpoint.get("dst_port")
                if not group.get("protocol") and endpoint.get("protocol"):
                    group["protocol"] = endpoint.get("protocol")
                if _to_int(group.get("flow_count")) <= 0:
                    group["flow_count"] = _to_int(target.get("flow_count") or target.get("flows") or target.get("total_flows"))

        if family in {"Scanning", "Reconnaissance"}:
            for source in group.get("sources", []):
                item = source.get("item") if isinstance(source, dict) else {}
                if not isinstance(item, dict):
                    continue
                ports = _port_metric_p5(item)
                if ports:
                    group["ports"].add(ports)
                group["flow_count"] = max(group["flow_count"], _numeric_metric_p5(item))

    def _finalize_group_metrics_p5(group: Dict[str, Any]) -> None:
        family = group.get("family")
        sources = group.get("sources", [])
        if family in {"Password", "Brute Force SSH"}:
            alert_items = [
                source.get("item") for source in sources
                if isinstance(source, dict) and source.get("kind") == "alert" and isinstance(source.get("item"), dict)
            ]
            incident_items = [
                source.get("item") for source in sources
                if isinstance(source, dict) and source.get("kind") == "incident" and isinstance(source.get("item"), dict)
            ]
            metric_items = alert_items if alert_items else incident_items
            total = sum(_numeric_metric_p5(item) for item in metric_items)
            if total > 0:
                group["flow_count"] = total

        if family in {"Scanning", "Reconnaissance"}:
            group["ports"] = set()
            max_flows = 0

            for source in sources:
                item = source.get("item") if isinstance(source, dict) else {}
                if not isinstance(item, dict):
                    continue

                ports = _port_metric_p5(item)
                if ports:
                    group["ports"].add(ports)

                max_flows = max(max_flows, _numeric_metric_p5(item))

            confirmed_windows = _confirmed_discovery_windows_for_group_p6(group)
            if confirmed_windows:
                max_window = max(
                    confirmed_windows,
                    key=lambda row: (_to_int(row.get("ports")), _to_int(row.get("flows"))),
                )

                max_ports = _to_int(max_window.get("ports"))
                max_window_flows = _to_int(max_window.get("flows"))

                if max_ports > 0:
                    group["ports"] = {_fmt_int(max_ports)}

                if max_window_flows > 0:
                    max_flows = max(max_flows, max_window_flows)

                group["discovery_window_count"] = len(confirmed_windows)
                group["discovery_observed_ports"] = sorted(
                    {_to_int(row.get("ports")) for row in confirmed_windows if _to_int(row.get("ports")) > 0},
                    reverse=True,
                )
                group["discovery_observed_flows"] = sorted(
                    {_to_int(row.get("flows")) for row in confirmed_windows if _to_int(row.get("flows")) > 0},
                    reverse=True,
                )

            if max_flows > 0:
                group["flow_count"] = max_flows

    def _build_soc_attack_groups_p5(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        groups: Dict[str, Dict[str, Any]] = {}
        incident_keys: set[str] = set()

        def add_item(item: Dict[str, Any], kind: str) -> None:
            for family in _families_from_item_p5(item):
                endpoint = _extract_endpoint_p5(item, family)
                key = _group_key_p5(item, family, endpoint)
                if kind == "alert":
                    for existing in groups.values():
                        if existing.get("family") == family and _same_endpoint_p5(existing, endpoint):
                            _merge_attack_group_item_p5(existing, item, kind)
                            return
                if kind == "alert" and key in incident_keys:
                    target = groups.get(key)
                    if target is not None:
                        _merge_attack_group_item_p5(target, item, kind)
                    return
                if key not in groups:
                    groups[key] = _new_attack_group_p5(family, item, kind)
                _merge_attack_group_item_p5(groups[key], item, kind)
                if kind == "incident":
                    incident_keys.add(key)

        for item in payload.get("incidents_preview") or []:
            if isinstance(item, dict):
                add_item(item, "incident")
        for item in payload.get("alerts_preview") or []:
            if isinstance(item, dict):
                add_item(item, "alert")

        for group in groups.values():
            _enrich_group_from_network_p5(group, payload)
            _finalize_group_metrics_p5(group)

        order = {"DDoS": 0, "DoS": 1, "Password": 2, "Brute Force SSH": 3, "Scanning": 4, "Reconnaissance": 5}
        return sorted(groups.values(), key=lambda x: (order.get(str(x.get("family")), 99), str(x.get("key"))))

    def _target_label_for_group_p5(group: Dict[str, Any]) -> str:
        src = _txt(group.get("src_ip"), "")
        dst = _txt(group.get("dst_ip"), "")
        port = _txt(group.get("dst_port"), "")
        proto = _txt(group.get("protocol"), "")
        target = dst
        if port:
            target = f"{target}:{port}" if target else port
        if proto:
            target = f"{target}/{proto}" if target else proto
        if src and group.get("family") in {"Password", "Brute Force SSH", "Scanning", "Reconnaissance"}:
            return f"{src} → {target or '—'}"
        return target or "—"

    def _soc_group_interpretation_p6(group: Dict[str, Any]) -> str:
        family = str(group.get("family") or "")
        target = _target_label_for_group_p5(group)

        if family == "DDoS":
            return (
                f"Массовая нагрузка на {target}. Для SOC важно проверить доступность сервиса, "
                "распределённость источников и признаки подменённых или случайно распределённых источников "
                "(spoofed/random-source traffic)."
            )

        if family == "DoS":
            return (
                f"Концентрированная нагрузка на {target}. Для SOC важно проверить логи сервиса, "
                "число соединений, таймауты/сбросы соединений и доступность для легитимных клиентов."
            )

        if family == "Password":
            return (
                f"Попытки подбора пароля по SSH-направлению {target}. Это отдельная группа атаки: "
                "проверять неуспешные входы, целевые учётные записи и успешные входы после серии отказов."
            )

        if family == "Brute Force SSH":
            return (
                f"Brute Force SSH по направлению {target}. Это отдельная группа атаки: "
                "проверять частоту попыток, IP-источник, политику блокировки учётных записей "
                "и признаки успешного входа."
            )

        if family == "Scanning":
            return (
                f"Сканирование сервисов по направлению {target}. Для SOC важно сверить порты "
                "с инвентарём разрешённых сервисов и проверить, были ли дальнейшие обращения к найденным сервисам."
            )

        if family == "Reconnaissance":
            return (
                f"Разведывательная активность по направлению {target}. Для SOC важно проверить масштаб портов/сервисов "
                "и возможный переход к эксплуатации, подбору учётных данных или обращениям к внешним удалённым сервисам."
            )

        return "Группа требует проверки по связанным incidents, alerts и PCAP evidence."


    def _alert_count_for_group_p5(group: Dict[str, Any]) -> str:
        ids_count = len(group.get("alert_ids") or [])
        source_count = sum(
            1 for source in group.get("sources", [])
            if isinstance(source, dict) and source.get("kind") == "alert"
        )
        count = max(ids_count, source_count)
        return _fmt_int(count) if count > 0 else "—"

    def _render_group_evidence_p5(group: Dict[str, Any]) -> None:
        with st.expander("Подтверждение / источник данных", expanded=False):
            for source in group.get("sources", [])[:8]:
                item = source.get("item") if isinstance(source, dict) else {}
                if not isinstance(item, dict):
                    continue
                label = {"incident": "incident", "alert": "alert"}.get(source.get("kind"), "источник")
                title = _txt(item.get("title") or item.get("category"), "")
                if not title:
                    title = _atlas_soc_humanize_target_key(item.get("target_key"))
                summary = _txt(item.get("summary"), "")
                st.markdown(f"- **{label}:** {title}")
                if summary:
                    st.caption(summary)

    def _render_service_attack_group_p5(group: Dict[str, Any], idx: int) -> None:
        with st.container(border=True):
            st.markdown(f"**{idx}. {group.get('family')} — {_target_label_for_group_p5(group)}**")

            cols = st.columns(4)
            cols[0].metric("MITRE", group.get("mitre") or "—")
            cols[1].metric("Flow-потоки", _fmt_int(group.get("flow_count")))
            cols[2].metric(
                "Уникальные источники",
                _fmt_int(group.get("unique_src_ips")) if group.get("unique_src_ips") not in (None, "", "—") else "—",
            )
            cols[3].metric("Риск", _best_risk_p5(group.get("severities", [])))

            share = group.get("target_share")
            if share not in (None, "", "-", "—"):
                st.caption(f"Доля цели в группе/окне: {_fmt_next_probability_p5(share)}")

            st.markdown(f"**Значение для SOC:** {_soc_group_interpretation_p6(group)}")

            _render_group_evidence_p5(group)


    def _render_auth_attack_group_p5(group: Dict[str, Any], idx: int) -> None:
        label = "Подбор пароля SSH" if group.get("family") == "Password" else "Brute Force SSH"
        with st.container(border=True):
            st.markdown(f"**{idx}. {label} — {_target_label_for_group_p5(group)}**")
            cols = st.columns(4)
            cols[0].metric("MITRE", group.get("mitre") or "—")
            cols[1].metric("Flow-потоки", _fmt_int(group.get("flow_count")))
            cols[2].metric("Оповещения", _alert_count_for_group_p5(group))
            cols[3].metric("Риск", _best_risk_p5(group.get("severities", [])))
            st.markdown(f"**Значение для SOC:** {_soc_group_interpretation_p6(group)}")
            _render_group_evidence_p5(group)

    def _render_discovery_attack_groups_p5(groups: List[Dict[str, Any]], title: str) -> bool:
        if not groups:
            return False
        st.markdown(f"**{title}**")
        for idx, group in enumerate(groups[:2], start=1):
            with st.container(border=True):
                st.markdown(f"**{idx}. {title} — {_target_label_for_group_p5(group)}**")
                cols = st.columns(4)
                ports_value = ", ".join(sorted(group.get("ports") or [])) or "—"

                cols[0].metric("MITRE", group.get("mitre") or "—")
                cols[1].metric("Порты", ports_value)
                cols[2].metric("Flow-потоки", _fmt_int(group.get("flow_count")))
                cols[3].metric("Риск", _best_risk_p5(group.get("severities", [])))

                observed_ports = group.get("discovery_observed_ports") or []
                observed_flows = group.get("discovery_observed_flows") or []
                window_count = _to_int(group.get("discovery_window_count"))

                if window_count > 1 and observed_ports:
                    observed_ports_text = ", ".join(_fmt_int(x) for x in observed_ports[:4])
                    observed_flows_text = ", ".join(_fmt_int(x) for x in observed_flows[:4])
                    st.caption(
                        f"Учтено несколько окон анализа: {window_count}. "
                        f"В карточке показан максимум по подтверждённым окнам. "
                        f"Порты по окнам: {observed_ports_text}; flow по окнам: {observed_flows_text}."
                    )

                st.markdown(f"**Значение для SOC:** {_soc_group_interpretation_p6(group)}")
                _render_group_evidence_p5(group)
        return True

    def _render_mixed_technical_cards_p5(payload: Dict[str, Any]) -> None:
        groups = _build_soc_attack_groups_p5(payload)
        rendered = False

        ddos_groups = [g for g in groups if g.get("family") == "DDoS"]
        if ddos_groups:
            st.markdown("**DDoS-цели**")
            for idx, group in enumerate(ddos_groups, start=1):
                _render_service_attack_group_p5(group, idx)
            rendered = True

        dos_groups = [g for g in groups if g.get("family") == "DoS"]
        if dos_groups:
            st.markdown("**DoS-цели**")
            for idx, group in enumerate(dos_groups, start=1):
                _render_service_attack_group_p5(group, idx)
            rendered = True

        password_groups = [g for g in groups if g.get("family") == "Password"]
        if password_groups:
            st.markdown("**Подбор пароля SSH**")
            for idx, group in enumerate(password_groups, start=1):
                _render_auth_attack_group_p5(group, idx)
            rendered = True

        brute_groups = [g for g in groups if g.get("family") == "Brute Force SSH"]
        if brute_groups:
            st.markdown("**Brute Force SSH**")
            for idx, group in enumerate(brute_groups, start=1):
                _render_auth_attack_group_p5(group, idx)
            rendered = True

        rendered = _render_discovery_attack_groups_p5([g for g in groups if g.get("family") == "Scanning"], "Сканирование") or rendered
        rendered = _render_discovery_attack_groups_p5([g for g in groups if g.get("family") == "Reconnaissance"], "Разведка") or rendered

        if not rendered:
            st.info("Структурированные карточки по группам атак не построены; см. подтверждённые находки ниже.")

    def _render_evidence_audit_p6(payload: Dict[str, Any], report: Dict[str, Any]) -> None:
        st.caption(
            "Этот блок нужен для аудита и сверки с PCAP/backend. "
            "Основные SOC-выводы находятся в карточках выше; ниже показан технический след."
        )

        groups = _build_soc_attack_groups_p5(payload)
        rows: List[Dict[str, Any]] = []

        for group in groups:
            family = str(group.get("family") or "—")
            target = _target_label_for_group_p5(group)
            mitre = str(group.get("mitre") or "—")
            flows = _fmt_int(group.get("flow_count"))
            risk = _best_risk_p5(group.get("severities", []))

            detail = "—"
            if family in {"DDoS", "DoS"}:
                unique = group.get("unique_src_ips")
                share = group.get("target_share")
                parts = []
                if unique not in (None, "", "-", "—"):
                    parts.append(f"уникальные источники: {_fmt_int(unique)}")
                if share not in (None, "", "-", "—"):
                    parts.append(f"доля цели в группе/окне: {_fmt_next_probability_p5(share)}")
                detail = "; ".join(parts) if parts else "—"

            elif family in {"Scanning", "Reconnaissance"}:
                ports = ", ".join(sorted(group.get("ports") or [])) or "—"
                windows_count = _to_int(group.get("discovery_window_count"))
                if windows_count > 1:
                    detail = f"порты: {ports}; окон анализа: {windows_count}; показан максимум"
                else:
                    detail = f"порты: {ports}"

            elif family in {"Password", "Brute Force SSH"}:
                detail = f"оповещения: {_alert_count_for_group_p5(group)}"

            rows.append({
                "Группа": _attack_label_p5(family),
                "MITRE": mitre,
                "Цель / направление": target,
                "Flow": flows,
                "Риск": risk,
                "Техническая метрика": detail,
            })

        if rows:
            st.markdown("**Сводка технического evidence**")
            _display_full_text_table(pd.DataFrame(rows), max_html_rows=30)
        else:
            st.info("Структурированная сводка evidence не построена.")

        raw_text = report.get("confirmed_findings_ru")
        if raw_text:
            st.markdown("**Исходные строки backend / PCAP evidence**")
            st.code(str(raw_text), language="text")


    def _report_first_text(*keys: str) -> str:
        for key in keys:
            value = report.get(key)
            if isinstance(value, list):
                cleaned = [str(x).strip() for x in value if str(x).strip()]
                if cleaned:
                    return "\n".join(cleaned)
            elif value is not None and str(value).strip():
                return str(value).strip()
        return ""

    def _summary_payload_ref() -> Dict[str, Any]:
        value = globals().get("summary_payload", {})
        return value if isinstance(value, dict) else {}

    def _mitre_name_map() -> Dict[str, str]:
        return {
            "T1498": "Network Denial of Service",
            "T1499": "Endpoint Denial of Service",
            "T1046": "Network Service Discovery",
            "T1595": "Active Scanning",
            "T1110.001": "Password Guessing",
            "T1110": "Brute Force",
            "T1190": "Exploit Public-Facing Application",
            "T1133": "External Remote Services",
            "T1078": "Valid Accounts",
        }

    def _mitre_ru_map() -> Dict[str, str]:
        return {
            "T1498": "сетевая атака на доступность ресурса или сервиса.",
            "T1499": "отказ в обслуживании конечного узла, приложения или сервиса.",
            "T1046": "обнаружение сетевых сервисов и открытых портов.",
            "T1595": "активное сканирование инфраструктуры для разведки.",
            "T1110.001": "подбор пароля SSH или другой учётной записи.",
            "T1110": "попытки подбора или перебора учётных данных.",
            "T1190": "возможная эксплуатация доступного web/app-сервиса или открытого сервиса после разведки.",
            "T1133": "возможная попытка доступа через внешние удалённые сервисы: RDP, SSH, VPN, SMB или админ-панель.",
            "T1078": "возможное использование валидных учётных записей после получения или подбора доступа.",
        }

    def _next_step_details(code: str) -> Dict[str, str]:
        details = {
            "T1498": {
                "check": "PPS/flow rate, множество источников, перегрузка канала, firewall/upstream логи.",
                "response": "Rate limiting, upstream filtering, проверка spoofed/random-source traffic; не блокировать один IP без PCAP-валидации.",
            },
            "T1499": {
                "check": "Логи сервиса, число соединений, timeout/reset, CPU/RAM, лимиты подключений.",
                "response": "Ограничить источник или порт на firewall/WAF/сервисе, если источник подтверждён как нелегитимный.",
            },
            "T1046": {
                "check": "Список портов, источник сканирования, разрешённость активности, последующие обращения к найденным сервисам.",
                "response": "Если сканирование несанкционированное — ограничить источник и проверить открытые сервисы цели.",
            },
            "T1190": {
                "check": "Логи web/app/server, необычные URI, payload-паттерны, 4xx/5xx и обращения к найденным портам/сервисам.",
                "response": "Сохранить web/app-логи, включить WAF-правила при наличии web-сервиса, проверить уязвимый сервис и при необходимости изолировать endpoint.",
            },
            "T1133": {
                "check": "RDP/SSH/VPN/SMB/админ-панели, успешные/неуспешные логины, новые внешние источники.",
                "response": "Ограничить внешний доступ, проверить MFA/ACL, закрыть подозрительные сессии.",
            },
            "T1078": {
                "check": "Успешные логины, необычные учётные записи, входы с новых IP, нестандартное время входа.",
                "response": "При подтверждении — заблокировать/сбросить сессии, сменить пароль, проверить дальнейшие действия пользователя.",
            },
            "T1110": {
                "check": "Серии неуспешных логинов, частота попыток, один источник против многих пользователей или наоборот.",
                "response": "Rate limit, lockout policy, блокировка источника после проверки, усиление MFA.",
            },
            "T1110.001": {
                "check": "SSH/auth logs по цели, неуспешные попытки входа, целевая учётная запись и легитимность источника.",
                "response": "При подтверждении нелегитимности — временно ограничить источник, включить rate limiting/MFA/key-only auth.",
            },
        }
        return details.get(code, {
            "check": "Проверить связанные логи, PCAP evidence, SIEM-события и временную последовательность после текущего incident.",
            "response": "Не выполнять блокировку автоматически; использовать как гипотезу для ручной проверки.",
        })

    def _all_mitre_sources(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        sources: List[Dict[str, Any]] = []

        for candidate in [payload, _summary_payload_ref(), report, report.get("source_payload")]:
            if isinstance(candidate, dict):
                sources.append(candidate)

        expanded: List[Dict[str, Any]] = list(sources)
        for src in sources:
            for key in ["mitre", "mitre_context"]:
                value = src.get(key)
                if isinstance(value, dict):
                    expanded.append(value)

        return expanded

    def _extract_code_from_item(item: Any) -> str:
        if not isinstance(item, dict):
            return ""

        technique = item.get("technique") if isinstance(item.get("technique"), dict) else {}

        code = (
            item.get("short_id")
            or item.get("id")
            or item.get("technique_id")
            or item.get("step_id")
            or technique.get("short_id")
            or technique.get("id")
            or technique.get("technique_id")
        )

        if not code:
            return ""

        raw = str(code).strip()
        match = re.search(r"T\d{4}(?:\.\d{3})?", raw)
        return match.group(0) if match else raw


    def _extract_name_from_item(item: Any, code: str) -> str:
        if not isinstance(item, dict):
            return _mitre_name_map().get(code, "MITRE ATT&CK technique")

        technique = item.get("technique") if isinstance(item.get("technique"), dict) else {}

        return str(
            item.get("name")
            or item.get("technique_name")
            or technique.get("name")
            or technique.get("technique_name")
            or _mitre_name_map().get(code, "MITRE ATT&CK technique")
        )

    def _fmt_probability(value: Any) -> str:
        if value is None or value == "":
            return "—"
        try:
            return f"{float(value):.2f}"
        except Exception:
            return str(value)

    def _fmt_next_probability_p5(value: Any) -> str:
        if value is None or value == "":
            return "—"
        if isinstance(value, str) and value.strip().endswith("%"):
            return value.strip()
        try:
            number = float(str(value).replace(",", "."))
        except Exception:
            return str(value)
        if 0.0 <= number <= 1.0:
            number *= 100.0
        return f"{number:.1f}%"

    def _next_score_sort_value_p5(value: Any) -> float:
        if value is None or value == "":
            return -1.0
        try:
            text = str(value).strip().replace(",", ".")
            is_percent = text.endswith("%")
            number = float(text.rstrip("%"))
            if is_percent:
                return number
            if 0.0 <= number <= 1.0:
                return number * 100.0
            return number
        except Exception:
            return -1.0

    def _collect_next_steps(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}

        step_sources: List[Any] = [payload.get("predicted_next_steps")]
        for key in ["mitre_context", "mitre"]:
            section = payload.get(key)
            if isinstance(section, dict):
                step_sources.append(section.get("predicted_next_steps"))

        for steps in step_sources:
            if not isinstance(steps, list):
                continue

            for item in steps:
                if not isinstance(item, dict):
                    continue

                relation_type = str(
                    item.get("relation_type")
                    or item.get("relationship_type")
                    or item.get("edge_type")
                    or item.get("relationship")
                    or ""
                ).strip().upper()

                if relation_type and relation_type != "NEXT_TECHNIQUE":
                    continue

                code = _extract_code_from_item(item)
                if not code:
                    continue

                prob = item.get("probability")
                if prob is None:
                    prob = item.get("score")

                source_classes = item.get("source_attack_classes") or [item.get("source_attack_class")]
                source_ids = item.get("source_technique_ids") or [item.get("source_technique_id")]
                if code not in found:
                    found[code] = {
                        "technique_id": code,
                        "short_id": code,
                        "technique_name": _extract_name_from_item(item, code),
                        "name": _extract_name_from_item(item, code),
                        "probability": prob,
                        "score": item.get("score", prob),
                        "source_attack_classes": [str(x) for x in source_classes if x],
                        "source_technique_ids": [str(x) for x in source_ids if x],
                        "confidence": item.get("confidence"),
                        "reason": item.get("reason") or item.get("explanation") or item.get("rationale") or "переход в графе техник",
                    }
                else:
                    existing = found[code]
                    for source_class in source_classes:
                        if source_class and str(source_class) not in existing["source_attack_classes"]:
                            existing["source_attack_classes"].append(str(source_class))
                    for source_id in source_ids:
                        if source_id and str(source_id) not in existing["source_technique_ids"]:
                            existing["source_technique_ids"].append(str(source_id))
                    old_score = _next_score_sort_value_p5(existing.get("probability") if existing.get("probability") is not None else existing.get("score"))
                    new_score = _next_score_sort_value_p5(prob)
                    if new_score > old_score:
                        existing["probability"] = prob
                        existing["score"] = item.get("score", prob)
                        existing["confidence"] = item.get("confidence")
                        existing["reason"] = item.get("reason") or item.get("explanation") or item.get("rationale") or existing.get("reason")

        return sorted(found.values(), key=lambda x: _next_score_sort_value_p5(x.get("probability") if x.get("probability") is not None else x.get("score")), reverse=True)

    def _find_mitre_codes(payload: Dict[str, Any]) -> List[str]:
        codes: List[str] = []

        for src in _all_mitre_sources(payload):
            current = src.get("current_technique")
            if isinstance(current, dict):
                code = _extract_code_from_item(current)
                if code:
                    codes.append(code)

            for key in ["techniques", "mitre_techniques", "mitre_coverage"]:
                value = src.get(key)
                if isinstance(value, list):
                    for item in value:
                        code = _extract_code_from_item(item)
                        if code:
                            codes.append(code)

        groups = _detected_groups_p5(payload)
        if "DDoS" in groups:
            codes.append("T1498")
        if "DoS" in groups:
            codes.append("T1499")
        if "Scanning" in groups:
            codes.append("T1046")
        if "Reconnaissance" in groups:
            codes.append("T1595")
        if "password" in groups:
            codes.append("T1110.001")
        if "Brute Force" in groups:
            codes.append("T1110")

        allowed = {"T1498", "T1499", "T1046", "T1595", "T1110.001", "T1110", "T1190", "T1133", "T1078"}
        preferred_order = ["T1498", "T1499", "T1046", "T1595", "T1110.001", "T1110", "T1190", "T1133", "T1078"]

        found = {str(c) for c in codes if str(c) in allowed}
        return [code for code in preferred_order if code in found]

    def _render_mitre_ru(payload: Dict[str, Any]) -> None:
        name_map = _mitre_name_map()
        ru_map = _mitre_ru_map()

        codes = _find_mitre_codes(payload)
        next_steps = _collect_next_steps(payload)
        current_codes = codes

        if not current_codes and not next_steps:
            st.info("MITRE-коды и возможное развитие по графу техник не найдены в отчёте.")
            return

        if current_codes:
            st.markdown("**Текущая MITRE-техника / техники**")
            for code in current_codes:
                st.markdown(
                    f"**{code} ({name_map.get(code, 'MITRE ATT&CK technique')})** — "
                    f"{ru_map.get(code, 'аналитическое сопоставление с техникой MITRE ATT&CK; требуется ручная проверка.')}"
                )

        st.divider()

        st.markdown("**Возможное развитие атаки**")
        st.caption(
            "Это гипотезы для ручной проверки по связям техник MITRE ATT&CK. "
            "Они не являются подтверждёнными действиями атакующего."
        )

        current_set = set(current_codes)
        filtered_next_steps = []
        for step in next_steps:
            code = str(step.get("technique_id") or step.get("short_id") or "")
            if not code:
                continue
            if code in current_set:
                continue
            filtered_next_steps.append(step)

        if not filtered_next_steps:
            st.info("Дополнительное возможное развитие не определено: текущие техники уже покрывают найденные attack groups.")
            return

        for idx, step in enumerate(filtered_next_steps[:6], start=1):
            code = str(step.get("technique_id") or step.get("short_id") or "")
            name = str(step.get("technique_name") or step.get("name") or name_map.get(code, "MITRE ATT&CK technique"))

            source_classes = step.get("source_attack_classes") or [step.get("source_attack_class")]
            source_class = ", ".join(str(x) for x in source_classes if x) or "—"

            source_ids = step.get("source_technique_ids") or [step.get("source_technique_id")]
            source_id = ", ".join(str(x) for x in source_ids if x) or "—"

            score = step.get("probability")
            if score is None:
                score = step.get("score")

            details = _next_step_details(code)

            with st.container(border=True):
                st.markdown(f"**{idx}. `{code}` — {name}**")

                cols = st.columns([1, 2])
                cols[0].metric("Оценка по графу", _soc_probability_text(score))
                cols[1].markdown(f"**Основание в текущей сессии:** {source_class} / {source_id}")


                st.markdown(f"**Что проверить заранее:** {details.get('check')}")
                st.markdown(f"**Возможная реакция при подтверждении:** {details.get('response')}")


    def _render_response_by_attack_groups_p5(payload: Dict[str, Any], report: Dict[str, Any]) -> None:
        groups = _build_soc_attack_groups_p5(payload)

        if not groups:
            _render_llm_text_section(
                "Рекомендации по реагированию",
                _report_first_text("recommendation_text_ru", "recommended_actions_ru", "recommendations_ru"),
            )
            _render_llm_text_section(
                "Чек-лист ручной проверки",
                _report_first_text("manual_validation_points_ru", "manual_validation_plan_ru"),
            )
            return

        st.markdown("**Рекомендации по реагированию**")
        st.write(
            "Действия сгруппированы по подтверждённым группам атак из incidents/alerts. "
            "LLM не переопределяет verdict и не добавляет новые цели."
        )

        def _emit_unique(items: List[str]) -> None:
            seen: set[str] = set()
            for item in items:
                normalized = re.sub(r"\s+", " ", str(item).strip().lower())
                if not normalized or normalized in seen:
                    continue
                seen.add(normalized)
                st.markdown(f"- {item}")

        def _target(group: Dict[str, Any]) -> str:
            value = _target_label_for_group_p5(group)
            return value if value and value != "—" else "указанная цель"

        ordered = [
            ("DDoS", "DDoS / Network Denial of Service"),
            ("DoS", "DoS / Service pressure"),
            ("Password", "Подбор пароля SSH"),
            ("Brute Force SSH", "Brute Force SSH"),
            ("Scanning", "Сканирование"),
            ("Reconnaissance", "Разведка"),
        ]

        for family, title in ordered:
            family_groups = [g for g in groups if g.get("family") == family]
            if not family_groups:
                continue

            st.markdown(f"**{title}**")

            actions: List[str] = []

            if family == "DDoS":
                targets: List[str] = []
                for group in family_groups:
                    target = _target(group)
                    if target and target not in targets:
                        targets.append(target)

                target_text = ", ".join(f"`{target}`" for target in targets) if targets else "указанные сервисы"

                actions.extend([
                    f"Проверить доступность DDoS-целей: {target_text}; сопоставить PPS/flow rate, логи firewall/upstream и фактическую доступность сервисов.",
                    "Проверить распределённость источников и признаки подменённых/случайных источников (spoofed/random-source traffic).",
                    "Не ограничиваться блокировкой одного IP: для DDoS сначала проверить rate limiting, upstream filtering и сетевые лимиты.",
                ])

                _emit_unique(actions)
                continue

            for group in family_groups:
                target = _target(group)

                if family == "DoS":
                    actions.extend([
                        f"Проверить логи сервиса {target}: таймауты/сбросы соединений, число соединений, ошибки приложения и доступность для легитимных клиентов.",
                        "Определить, один источник или малое число источников создают концентрированную нагрузку на сервис.",
                        "При подтверждении нелегитимности включить rate limiting или временное ограничение источника/порта.",
                    ])

                elif family == "Password":
                    actions.extend([
                        f"Проверить SSH/auth logs по направлению {target}: неуспешные входы, частоту попыток и целевые учётные записи.",
                        "Отдельно проверить, был ли успешный вход после серии отказов.",
                        "При подтверждении нелегитимности усилить MFA/lockout policy или временно ограничить источник.",
                    ])

                elif family == "Brute Force SSH":
                    actions.extend([
                        f"Проверить brute-force признаки по направлению {target}: серию попыток, частоту, IP-источник и логи SSH-сервиса.",
                        "Проверить, не было ли успешного входа после brute-force попыток.",
                        "При подтверждении атаки применить rate limiting, lockout policy и проверить связанные учётные записи.",
                    ])

                elif family == "Scanning":
                    actions.extend([
                        f"Проверить источник и цель сканирования {target}; сопоставить список портов с инвентарём разрешённых сервисов.",
                        "Проверить, были ли после сканирования обращения к найденным открытым портам.",
                        "Если активность не является плановой проверкой уязвимостей или администраторским сканированием — ограничить источник и сохранить PCAP evidence.",
                    ])

                elif family == "Reconnaissance":
                    actions.extend([
                        f"Проверить разведывательную активность {target}: масштаб портов/сервисов и временную последовательность событий.",
                        "Проверить, не перешла ли разведка в эксплуатацию, подбор учётных данных или обращения к внешним удалённым сервисам.",
                        "При неподтверждённой легитимности ограничить источник и проверить доступные сервисы на целевом узле.",
                    ])


            _emit_unique(actions)

        current_codes = set(_find_mitre_codes(payload))
        next_steps = [
            step for step in _collect_next_steps(payload)
            if str(step.get("technique_id") or step.get("short_id") or "") not in current_codes
        ]

        if next_steps:
            st.markdown("**Превентивные проверки по возможному развитию**")
            for step in next_steps[:5]:
                code = str(step.get("technique_id") or step.get("short_id") or "")
                if not code:
                    continue

                name = str(step.get("technique_name") or step.get("name") or _mitre_name_map().get(code, "MITRE ATT&CK technique"))
                score = step.get("probability")
                if score is None:
                    score = step.get("score")

                details = _next_step_details(code)
                st.markdown(
                    f"- `{code}` **{name}** — оценка по графу: {_soc_probability_text(score)}. "
                    f"Ручная проверка: {details.get('check')}"
                )


    def _normalize_exec_summary_for_markdown(value: Any) -> str:
        raw = str(value or "").strip()
        if not raw:
            return ""

        raw = raw.replace("\r\n", "\n").replace("\r", "\n")

        # Секции переносим на новые строки
        labels = [
            "Наблюдение:",
            "Риск:",
            "Next steps:",
            "Проверка:",
            "Реагирование:",
        ]

        for label in labels:
            raw = re.sub(
                rf"\s*{re.escape(label)}\s*",
                f"\n\n{label}\n",
                raw,
                flags=re.IGNORECASE,
            )

        # Если модель пишет 1) 2) 3) подряд в одной строке — разрываем
        raw = re.sub(r"\s+(\d+)[\)\.]\s+", r"\n\1. ", raw)

        # Нормализация пустых строк
        raw = re.sub(r"\n{3,}", "\n\n", raw).strip()

        out_lines = []
        for line in raw.split("\n"):
            s = line.strip()
            if not s:
                out_lines.append("")
                continue

            if re.match(r"^(Наблюдение|Риск|Next steps|Проверка|Реагирование):$", s, flags=re.IGNORECASE):
                out_lines.append(f"**{s}**")
                continue

            m = re.match(r"^(\d+)[\.\)]\s+(.*)$", s)
            if m:
                out_lines.append(f"{m.group(1)}. {m.group(2).strip()}")
                continue

            out_lines.append(s)

        # Для Streamlit markdown делаем явные line breaks
        return "  \n".join(out_lines)


    ok = bool(report.get("ok"))
    llm_used = bool(report.get("llm_used"))
    llm_error = report.get("llm_error")
    model = report.get("model") or "-"
    current_session = str(report.get("session_id") or globals().get("session_id") or "-")
    payload = _payload()

    st.markdown("### Сводка LLM-отчёта")

    status_cols = st.columns(4)
    status_cols[0].metric("Статус отчёта", "OK" if ok else "Ошибка")
    status_cols[1].metric("LLM использована", "Да" if llm_used else "Нет")
    status_cols[2].metric("Модель", str(model))
    status_cols[3].metric("Сессия", str(current_session))

    if llm_error:
        st.warning(f"Ошибка LLM или причина fallback: {llm_error}")

    # === BENIGN LLM GUARDRAIL START ===
    # Для нормального live-трафика нельзя рендерить шаблон атакующего SOC-отчёта.
    # Backend/LLM могут вернуть diagnostic/suspicious/noise строки, но итоговая
    # сессия остаётся benign, если summary не создал alerts/incidents и не подтвердил attack windows.
    def _llm_summary_ref() -> Dict[str, Any]:
        value = globals().get("summary_payload", {})
        return value if isinstance(value, dict) else {}

    def _llm_list(value: Any) -> List[Any]:
        if isinstance(value, list):
            return [x for x in value if str(x).strip() and str(x).strip() not in {"-", "—"}]
        if isinstance(value, str) and value.strip() and value.strip() not in {"-", "—"}:
            return [x.strip() for x in value.split(",") if x.strip()]
        return []

    def _llm_global_count(name: str) -> int:
        value = globals().get(name, [])
        return len(value) if isinstance(value, list) else 0

    def _llm_summary_value(summary: Dict[str, Any], key: str, fallback: Any = None) -> Any:
        # Важно: если backend явно вернул пустой список [], это осознанное значение.
        # Нельзя делать "summary.get(...) or payload.get(...)", иначе benign [] заменится на старые LLM hints.
        if isinstance(summary, dict) and key in summary:
            return summary.get(key)
        return fallback

    def _llm_is_benign_session() -> bool:
        summary = _llm_summary_ref()

        verdict = str(
            _llm_summary_value(summary, "session_verdict", payload.get("session_verdict"))
            or ""
        ).strip().lower()

        risk = str(
            _llm_summary_value(summary, "session_risk_level", payload.get("session_risk_level"))
            or ""
        ).strip().lower()

        detected = _llm_list(
            _llm_summary_value(summary, "detected_attack_types", payload.get("detected_attack_types"))
        )

        techniques = _llm_list(
            _llm_summary_value(
                summary,
                "techniques",
                payload.get("techniques") or payload.get("mitre_techniques")
            )
        )

        alerts_count = _to_int(
            summary.get("alerts_open")
            or summary.get("alerts_total")
            or payload.get("alerts_open")
            or payload.get("alerts_total")
            or _llm_global_count("alerts")
        )

        incidents_count = _to_int(
            summary.get("incidents_open")
            or summary.get("incidents_total")
            or payload.get("incidents_open")
            or payload.get("incidents_total")
            or _llm_global_count("incidents")
        )

        attack_windows = [
            w for w in globals().get("valid_windows", [])
            if isinstance(w, dict) and _soc_is_attack_window(w)
        ]

        benign_verdicts = {
            "benign",
            "нормальный трафик",
            "normal traffic",
            "benign-dominant",
            "benign-dominant with minor suspicious noise",
        }

        return (
            verdict in benign_verdicts
            and risk in {"", "низкий", "low"}
            and not detected
            and not techniques
            and alerts_count == 0
            and incidents_count == 0
            and len(attack_windows) == 0
        )

    def _render_benign_llm_report() -> None:
        summary = _llm_summary_ref()

        valid_count = _to_int(summary.get("valid_windows") or len(globals().get("valid_windows", [])))
        windows_total = _to_int(summary.get("windows_total") or valid_count)
        pending = _to_int(summary.get("pcap_chunks_pending"))

        model_ready = _to_int(
            summary.get("model_ready_flows")
            or summary.get("model_ready_flow_count")
            or payload.get("model_ready_flows")
            or payload.get("model_ready_flow_count")
        )

        if model_ready <= 0:
            text_blob = " ".join(
                [
                    str(report.get("executive_summary_ru") or ""),
                    str(report.get("plain_language_interpretation_ru") or ""),
                ]
            )
            match = re.search(r"Обработано\s+(\d+)\s+model-ready\s+flow", text_blob, re.IGNORECASE)
            if match:
                model_ready = _to_int(match.group(1))

        top_services_text = "—"
        try:
            services = _get_services(payload)
            if services:
                parts = []
                for svc in services[:3]:
                    dst_ip = _txt(svc.get("dst_ip") or svc.get("ip") or svc.get("target_ip"))
                    dst_port = _txt(svc.get("dst_port") or svc.get("port"))
                    proto = _txt(svc.get("protocol") or svc.get("proto"))
                    flows = _fmt_int(svc.get("flow_count") or svc.get("flows") or svc.get("total_flows"))
                    parts.append(f"{dst_ip}:{dst_port}/proto {proto} — {flows} flow")
                top_services_text = "; ".join(parts)
        except Exception:
            top_services_text = "—"

        tab_summary, tab_technical, tab_mitre, tab_response, tab_raw = st.tabs(
            ["Кратко", "Технические детали", "MITRE ATT&CK", "Реагирование", "Raw / Экспорт"]
        )

        with tab_summary:
            st.success("Итоговая сессия классифицирована как нормальный трафик. Alerts и incidents не созданы.")

            st.markdown("**Краткий вывод**")
            st.write(
                f"Live-сессия {current_session} завершена с итоговым verdict: Нормальный трафик. "
                f"Общий риск: Низкий. Обработано валидных окон: {valid_count} из {windows_total}. "
                f"Необработанные PCAP chunks: {pending}. Подтверждённые атакующие паттерны не выявлены."
            )

            st.markdown("**Объяснение простыми словами**")
            st.write(
                "Система обработала live-трафик и не нашла устойчивых признаков flood, scanning, brute force "
                "или другой подтверждённой атаки на уровне сессии. Отдельные suspicious flow могут появляться "
                "в обычном Wi-Fi/интернет-трафике из-за DNS, HTTPS, фоновых соединений или малого объёма окна, "
                "но без подтверждённого паттерна они не эскалируются."
            )

            st.markdown("**Обнаруженные классы**")
            st.write("Атакующие классы в live session summary не выделены.")

        with tab_technical:
            st.info("Для benign-сессии технический блок показывает диагностические наблюдения, а не подтверждённые атаки.")

            st.markdown("**Диагностические наблюдения**")
            st.write(
                f"Model-ready flow: {model_ready if model_ready > 0 else '—'}. "
                f"Основные сервисы по числу flow: {top_services_text}."
            )

            st.write(
                "Паттерны атаки не применены: нет подтверждённого inbound flood, port scan, service pressure "
                "или password/brute-force сценария."
            )

            with st.expander("Raw diagnostic findings from LLM/backend", expanded=False):
                _render_llm_text_section("Исходные наблюдения", report.get("confirmed_findings_ru"))

        with tab_mitre:
            st.info("MITRE ATT&CK не применяется: для Benign/нормального трафика техника противника не назначается.")

            st.markdown("**MITRE ATT&CK**")
            st.write("Текущая техника: —")
            st.write("Следующие шаги по MITRE: —")

            st.write(
                "Это сделано специально: ATT&CK описывает действия противника. Если атака не подтверждена, "
                "назначать T1046/T1498/T1499/T1110 нельзя, иначе отчёт будет противоречить verdict системы."
            )

        with tab_response:
            st.markdown("**Рекомендации по реагированию**")
            st.markdown("1. Реагирование и блокировки не требуются.")
            st.markdown("2. Не блокировать IP-адреса по этой сессии: подтверждённых malicious-паттернов нет.")
            st.markdown("3. Сохранить session export/PCAP только для документации или сравнения с тестовыми атаками.")
            st.markdown("4. Если похожие suspicious/noise окна повторяются часто, сверить PCAP/Wireshark, DNS/firewall-логи и фоновые процессы хоста.")



        with tab_raw:
            st.caption("Raw JSON нужен для отладки, экспорта и документирования. В обычной демонстрации его лучше держать закрытым.")

            with st.expander("Raw JSON LLM-отчёта", expanded=False):
                st.json(report)

            try:
                report_json = json.dumps(report, ensure_ascii=False, indent=2)
                st.download_button(
                    "Скачать JSON SOC-отчёта",
                    data=report_json,
                    file_name=f"llm_soc_report_{current_session}.json",
                    mime="application/json",
                    width="stretch",
                )
            except Exception as exc:
                st.warning(f"Не удалось подготовить JSON для скачивания: {exc}")

    def _bot_like_is_confirmed_p5(value: Any) -> bool:
        if not isinstance(value, dict):
            return False
        return (
            str(value.get("pattern_type") or "").strip().lower() == "confirmed_bot_like_beaconing"
            and str(value.get("detection_stage") or "").strip().lower() == "confirmed"
        )

    def _bot_like_list_p5(value: Any) -> List[Any]:
        if isinstance(value, list):
            return value
        if isinstance(value, tuple):
            return list(value)
        if isinstance(value, dict):
            return [value]
        return []

    def _bot_like_ports_p5(value: Any) -> List[str]:
        if isinstance(value, (list, tuple, set)):
            raw_ports = [str(x).strip() for x in value if str(x).strip()]
        else:
            raw_ports = re.findall(r"\d{1,5}", str(value or ""))
        seen: set[str] = set()
        ports: List[str] = []
        for raw_port in raw_ports:
            try:
                port_num = int(raw_port)
            except Exception:
                continue
            if port_num < 1 or port_num > 65535:
                continue
            port = str(port_num)
            if port not in seen:
                seen.add(port)
                ports.append(port)
        return sorted(ports, key=lambda item: int(item))

    def _bot_like_metric_p5(value: Any, suffix: str = "") -> str:
        if value in [None, "", [], {}]:
            return "—"
        try:
            number = float(str(value).replace(",", "."))
            rendered = f"{int(number):,}".replace(",", " ") if number.is_integer() else f"{number:.1f}".rstrip("0").rstrip(".")
            return f"{rendered}{suffix}"
        except Exception:
            text = str(value).strip()
            return f"{text}{suffix}" if text else "—"

    def _bot_like_pattern_p5(value: Any, *, incident_id: Any = None, alert_id: Any = None) -> Dict[str, Any]:
        if not _bot_like_is_confirmed_p5(value):
            return {}

        item = dict(value)
        target_key = item.get("target_key")
        parsed = _atlas_soc_parse_target_key(target_key)
        parsed_ports = parsed.get("dst_ports") if isinstance(parsed, dict) else []
        ports = _bot_like_ports_p5(item.get("dst_ports") or item.get("ports") or parsed_ports)

        return {
            "pattern_type": "confirmed_bot_like_beaconing",
            "detection_stage": "confirmed",
            "label": item.get("label") or "Bot-like / C2-like beaconing",
            "src_ip": item.get("src_ip") or item.get("source_ip") or parsed.get("source_ip") or "—",
            "dst_ip": item.get("dst_ip") or item.get("target_ip") or parsed.get("dst_ip") or "—",
            "protocol": _proto_label_p5(item.get("protocol") or parsed.get("protocol") or "TCP"),
            "dst_ports": ports,
            "candidate_windows": item.get("candidate_windows"),
            "total_candidate_flows": item.get("total_candidate_flows"),
            "span_seconds": item.get("span_seconds"),
            "median_interval_sec": item.get("median_interval_sec"),
            "interval_jitter_sec": item.get("interval_jitter_sec"),
            "total_bytes": item.get("total_bytes"),
            "total_pkts": item.get("total_pkts"),
            "evidence_window_ids": item.get("evidence_window_ids") if isinstance(item.get("evidence_window_ids"), list) else [],
            "evidence_chunk_paths": item.get("evidence_chunk_paths") if isinstance(item.get("evidence_chunk_paths"), list) else [],
            "caveat": item.get("caveat") or "Это network-flow evidence; оно не является доказательством компрометации хоста.",
            "incident_id": incident_id or item.get("incident_id"),
            "alert_id": alert_id or item.get("alert_id"),
            "target_key": target_key,
            "severity": item.get("severity"),
        }

    def _bot_like_key_p5(pattern: Dict[str, Any]) -> tuple:
        return (
            str(pattern.get("src_ip") or "").lower(),
            str(pattern.get("dst_ip") or "").lower(),
            str(pattern.get("protocol") or "").upper(),
            tuple(_bot_like_ports_p5(pattern.get("dst_ports"))),
        )

    def _bot_like_score_p5(pattern: Dict[str, Any]) -> tuple:
        try:
            span = float(str(pattern.get("span_seconds") or 0).replace(",", ".") or 0)
        except Exception:
            span = 0.0
        return (
            _to_int(pattern.get("candidate_windows")),
            _to_int(pattern.get("total_candidate_flows")),
            span,
            len(pattern.get("evidence_window_ids") or []),
            len(pattern.get("evidence_chunk_paths") or []),
        )

    def _bot_like_collect_p5(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        net = payload.get("network_context_summary") if isinstance(payload.get("network_context_summary"), dict) else {}
        by_key: Dict[tuple, Dict[str, Any]] = {}

        def add_pattern(value: Any, *, incident_id: Any = None, alert_id: Any = None) -> None:
            for entry in _bot_like_list_p5(value):
                pattern = _bot_like_pattern_p5(entry, incident_id=incident_id, alert_id=alert_id)
                if not pattern:
                    continue
                key = _bot_like_key_p5(pattern)
                existing = by_key.get(key)
                if existing is None or _bot_like_score_p5(pattern) > _bot_like_score_p5(existing):
                    by_key[key] = pattern

        add_pattern(payload.get("bot_like_confirmed_patterns"))
        add_pattern(net.get("bot_like_confirmed_patterns"))

        for incident in payload.get("incidents_preview") or []:
            if not isinstance(incident, dict):
                continue
            evidence = incident.get("evidence") if isinstance(incident.get("evidence"), dict) else {}
            add_pattern(evidence.get("latest_evidence"), incident_id=incident.get("incident_id"))
            add_pattern(evidence, incident_id=incident.get("incident_id"))

        for alert in payload.get("alerts_preview") or []:
            if isinstance(alert, dict):
                add_pattern(alert.get("evidence"), alert_id=alert.get("alert_id"))

        return sorted(by_key.values(), key=_bot_like_score_p5, reverse=True)

    def _bot_like_has_non_bot_groups_p5(payload: Dict[str, Any]) -> bool:
        return bool(_detected_groups_p5(payload) - {"Bot"})

    def _bot_like_ports_text_p5(pattern: Dict[str, Any]) -> str:
        ports = _bot_like_ports_p5(pattern.get("dst_ports"))
        return ", ".join(ports) if ports else "—"

    def _bot_like_direction_p5(pattern: Dict[str, Any]) -> str:
        return f"{_txt(pattern.get('src_ip'), '—')} → {_txt(pattern.get('dst_ip'), '—')} / {_txt(pattern.get('protocol'), 'TCP')}"

    def _bot_like_risk_label_p5(payload: Dict[str, Any]) -> str:
        live_summary = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
        risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
        raw = (
            live_summary.get("session_risk_level")
            or risk.get("risk_level")
            or risk.get("severity")
            or payload.get("session_risk_level")
            or payload.get("risk_level")
        )
        return _atlas_soc_translate_severity(raw) if raw else "Средний"

    def _bot_like_multi_label_p5(payload: Dict[str, Any]) -> str:
        return "Да" if (_is_multi_attack_flag_p5(payload) or _bot_like_has_non_bot_groups_p5(payload)) else "Нет"

    def _bot_like_has_mitre_p5(payload: Dict[str, Any]) -> bool:
        return bool(_find_mitre_codes(payload))

    def _render_bot_like_summary_p5(payload: Dict[str, Any], patterns: List[Dict[str, Any]]) -> None:
        pattern = patterns[0]
        live_summary = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
        verdict = _atlas_soc_translate_verdict(
            live_summary.get("session_verdict")
            or live_summary.get("dominant_attack")
            or "Bot-like / C2-like beaconing"
        )

        st.markdown("**Bot-like / C2-like beaconing**")
        with st.container(border=True):
            cols = st.columns(3)
            cols[0].metric("Итог системы", verdict or "Bot-like / C2-like beaconing")
            cols[1].metric("Уровень риска", _bot_like_risk_label_p5(payload))
            cols[2].metric("Мультиатака", _bot_like_multi_label_p5(payload))

            cols = st.columns(3)
            cols[0].metric("Источник", _txt(pattern.get("src_ip"), "—"))
            cols[1].metric("C2/цель", _txt(pattern.get("dst_ip"), "—"))
            cols[2].metric("Порты", _bot_like_ports_text_p5(pattern))

            cols = st.columns(4)
            cols[0].metric("Окна-кандидаты", _bot_like_metric_p5(pattern.get("candidate_windows")))
            cols[1].metric("Flow-потоки", _bot_like_metric_p5(pattern.get("total_candidate_flows")))
            cols[2].metric("Медианный интервал", _bot_like_metric_p5(pattern.get("median_interval_sec"), " сек."))
            cols[3].metric("Период наблюдения", _bot_like_metric_p5(pattern.get("span_seconds"), " сек."))

            st.warning("Это network-flow evidence; оно не является доказательством компрометации хоста.")

        if _bot_like_has_non_bot_groups_p5(payload):
            groups = ", ".join(sorted(_detected_groups_p5(payload) - {"Bot"}))
            st.info(f"В этой сессии также есть другие SOC-группы: {groups}. Bot-like отображается отдельным подтверждённым паттерном.")

    def _render_bot_like_technical_p5(payload: Dict[str, Any], patterns: List[Dict[str, Any]]) -> None:
        st.caption(
            "Bot-like / C2-like beaconing определяется по повторяемости между несколькими окнами анализа. "
            "Ниже показаны подтверждённые признаки из структурированных данных сессии."
        )

        for idx, pattern in enumerate(patterns[:5], start=1):
            with st.container(border=True):
                st.markdown(f"**{idx}. Bot-like / C2-like beaconing — {_bot_like_direction_p5(pattern)}**")
                st.write(
                    f"Направление: `{_bot_like_direction_p5(pattern)}`. "
                    f"Порты: `{_bot_like_ports_text_p5(pattern)}`."
                )

                cols = st.columns(4)
                cols[0].metric("Окна-кандидаты", _bot_like_metric_p5(pattern.get("candidate_windows")))
                cols[1].metric("Flow-потоки", _bot_like_metric_p5(pattern.get("total_candidate_flows")))
                cols[2].metric("Медианный интервал", _bot_like_metric_p5(pattern.get("median_interval_sec"), " сек."))
                cols[3].metric("Разброс интервала", _bot_like_metric_p5(pattern.get("interval_jitter_sec"), " сек."))

                cols = st.columns(4)
                cols[0].metric("Период наблюдения", _bot_like_metric_p5(pattern.get("span_seconds"), " сек."))
                cols[1].metric("Байты", _bot_like_metric_p5(pattern.get("total_bytes")))
                cols[2].metric("Пакеты", _bot_like_metric_p5(pattern.get("total_pkts")))
                cols[3].metric("Окна подтверждения", _bot_like_metric_p5(len(pattern.get("evidence_window_ids") or [])))

                cols = st.columns(2)
                cols[0].metric("PCAP chunks подтверждения", _bot_like_metric_p5(len(pattern.get("evidence_chunk_paths") or [])))
                cols[1].metric("Incident ID", _txt(pattern.get("incident_id"), "—"))

        if _bot_like_has_non_bot_groups_p5(payload):
            st.markdown("**Другие группы атак в этой сессии**")
            _render_mixed_technical_cards_p5(payload)

        with st.expander("Техническая проверка evidence", expanded=False):
            st.info(
                "Bot-like evidence построена на основе cross-window correlation. "
                "Отдельные окна могут отображаться как Normal/Benign, но включаются в evidence, "
                "если связаны с подтверждённым Bot-like / C2-like beaconing."
            )

    def _render_bot_like_mitre_p5(payload: Dict[str, Any]) -> None:
        st.caption(
            "MITRE ATT&CK используется как аналитическое сопоставление с техниками, "
            "а не как доказательство успешной компрометации."
        )
        if _bot_like_has_mitre_p5(payload):
            _render_mitre_ru(payload)
            st.info(
                "Для Bot-like / C2-like beaconing в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена. "
                "Событие отображается как сетевой C2-like паттерн без утверждения о компрометации."
            )
            return

        st.info(
            "Для Bot-like / C2-like beaconing в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена. "
            "Событие отображается как сетевой C2-like паттерн без утверждения о компрометации."
        )

    def _render_bot_like_response_p5(payload: Dict[str, Any], report: Dict[str, Any]) -> None:
        st.markdown("**Реагирование для Bot-like / C2-like beaconing**")
        st.markdown("- Проверить процесс-источник на endpoint.")
        st.markdown("- Проверить логи endpoint, firewall/proxy и сетевых средств контроля.")
        st.markdown("- Проверить легитимность назначения / C2-цели.")
        st.markdown("- Сопоставить повторяющиеся соединения по времени, портам и направлению.")
        st.markdown("- Сохранить PCAP/evidence ZIP для дальнейшей проверки.")
        st.markdown("- Не изолировать хост автоматически; изоляция только при подтверждении host evidence.")

        if _bot_like_has_non_bot_groups_p5(payload):
            st.markdown("**Реагирование для других SOC-групп этой сессии**")
            _render_response_by_attack_groups_p5(payload, report)

    def _render_bot_like_session_report_p5(payload: Dict[str, Any], report: Dict[str, Any]) -> None:
        patterns = _bot_like_collect_p5(payload)
        if not patterns:
            return

        tab_summary, tab_technical, tab_mitre, tab_response, tab_raw = st.tabs(
            [
                "Кратко",
                "Технические детали",
                "MITRE ATT&CK",
                "Реагирование",
                "Raw / Экспорт",
            ]
        )

        with tab_summary:
            _render_bot_like_summary_p5(payload, patterns)

        with tab_technical:
            _render_bot_like_technical_p5(payload, patterns)

        with tab_mitre:
            _render_bot_like_mitre_p5(payload)

        with tab_response:
            _render_bot_like_response_p5(payload, report)

        with tab_raw:
            st.caption("Raw JSON нужен для отладки, экспорта и документирования. В обычной демонстрации его лучше держать закрытым.")
            with st.expander("Raw JSON LLM-отчёта", expanded=False):
                st.json(report)
            try:
                report_json = json.dumps(report, ensure_ascii=False, indent=2)
                st.download_button(
                    "Скачать JSON SOC-отчёта",
                    data=report_json,
                    file_name=f"llm_soc_report_{current_session}.json",
                    mime="application/json",
                    width="stretch",
                )
            except Exception as exc:
                st.warning(f"Не удалось подготовить JSON для скачивания: {exc}")

    if _bot_like_collect_p5(payload):
        _render_bot_like_session_report_p5(payload, report)
        return

    if _llm_is_benign_session():
        _render_benign_llm_report()
        return

    # === BENIGN LLM GUARDRAIL END ===

    tab_summary, tab_technical, tab_mitre, tab_response, tab_raw = st.tabs(
        [
            "Кратко",
            "Технические детали",
            "MITRE ATT&CK",
            "Реагирование",
            "Raw / Экспорт",
        ]
    )

    with tab_summary:
        _atlas_render_compact_soc_summary(
            report,
            payload,
            attack_groups=_build_soc_attack_groups_p5(payload),
        )

    with tab_technical:
        if _is_mixed_attack_report_p5(payload):
            st.caption(
                "Сначала показаны компактные секции по подтверждённым группам incidents/alerts. "
                "Raw evidence оставлен ниже в отдельном раскрывающемся блоке."
            )
            _render_mixed_technical_cards_p5(payload)
        elif _is_auth_report_p5(payload):
            st.caption(
                "Сначала показаны компактные карточки по SSH-аутентификации. "
                "Длинные evidence-строки оставлены ниже как подтверждённые находки."
            )
            _render_auth_cards_p5(payload)
        else:
            st.caption(
                "Сначала показаны компактные карточки по затронутым сервисам и, если применимо, по разведке/сканированию. "
                "Длинные evidence-строки оставлены ниже как подтверждённые находки."
            )
            _render_service_cards(payload)
            _render_scan_cards(payload)
            if _get_auth_targets_p5(payload):
                _render_auth_cards_p5(payload)

        with st.expander("Техническая проверка evidence", expanded=False):
            _render_evidence_audit_p6(payload, report)

    with tab_mitre:
        st.caption(
            "MITRE ATT&CK используется как аналитическое сопоставление с техниками, а не как доказательство успешной компрометации."
        )
        _render_mitre_ru(payload)

    with tab_response:
        _render_response_by_attack_groups_p5(payload, report)

    with tab_raw:
        st.caption("Raw JSON нужен для отладки, экспорта и документирования. В обычной демонстрации его лучше держать закрытым.")

        with st.expander("Raw JSON LLM-отчёта", expanded=False):
            st.json(report)

        try:
            report_json = json.dumps(report, ensure_ascii=False, indent=2)
            st.download_button(
                "Скачать JSON SOC-отчёта",
                data=report_json,
                file_name=f"llm_soc_report_{current_session}.json",
                mime="application/json",
                width="stretch",
            )
        except Exception as exc:
            st.warning(f"Не удалось подготовить JSON для скачивания: {exc}")




def render_soc_llm_report(
    report: Dict[str, Any],
    *,
    session_id_value: str = "",
    summary_payload_value: Dict[str, Any] | None = None,
    valid_windows_value: List[Dict[str, Any]] | None = None,
    alerts_value: List[Dict[str, Any]] | None = None,
    incidents_value: List[Dict[str, Any]] | None = None,
) -> None:
    """
    Общий renderer SOC/LLM-отчёта.

    Код извлечён из frontend/pages/7_Live_Monitoring.py,
    чтобы Incident Review использовал тот же готовый SOC renderer,
    а не отдельную заново написанную логику.
    """
    globals()["session_id"] = session_id_value or str((report or {}).get("session_id") or "")
    globals()["summary_payload"] = summary_payload_value or {}
    globals()["valid_windows"] = valid_windows_value or []
    globals()["alerts"] = alerts_value or []
    globals()["incidents"] = incidents_value or []

    if not isinstance(report, dict):
        st.warning("LLM-отчёт пустой или некорректный.")
        return

    _render_llm_report(report)

# === ATLAS-GEN LLM TECHNICAL UI PATCH5 APPLIED ===
