import json
import os
from typing import Any, Dict, List, Optional

import pandas as pd
import requests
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

from pathlib import Path
import sys
from time_display_utils import compact_kz_time, format_kz_range

FRONTEND_DIR = Path(__file__).resolve().parents[1]
if str(FRONTEND_DIR) not in sys.path:
    sys.path.insert(0, str(FRONTEND_DIR))

from soc_mitre_graph_ui import render_mitre_graph_block

from pathlib import Path
import sys

_FRONTEND_DIR = Path(__file__).resolve().parents[1]
if str(_FRONTEND_DIR) not in sys.path:
    sys.path.insert(0, str(_FRONTEND_DIR))

def _status_ru(status: str) -> str:
    value = str(status or "").lower().strip()
    mapping = {
        "open": "Открыт",
        "closed": "Закрыт",
    }
    return mapping.get(value, status or "—")


st.set_page_config(
    page_title="ATLAS-Gen | Расследование инцидента",
    page_icon="🧭",
    layout="wide",
)

API_BASE = str(
    st.session_state.get("api_base")
    or os.getenv("ATLAS_API_BASE_URL")
    or "http://127.0.0.1:8000"
).rstrip("/")


def api_get(path: str, timeout: int = 90) -> Dict[str, Any]:
    url = f"{API_BASE}{path}"
    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if isinstance(data, dict):
            return data
        return {"items": data}
    except Exception as exc:
        return {
            "status": "error",
            "url": url,
            "error": str(exc),
        }


def api_post(path: str, payload: Optional[Dict[str, Any]] = None, timeout: int = 60) -> Dict[str, Any]:
    url = f"{API_BASE}{path}"
    try:
        response = requests.post(url, json=payload or {}, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if isinstance(data, dict):
            return data
        return {"result": data}
    except Exception as exc:
        return {
            "status": "error",
            "url": url,
            "error": str(exc),
        }


def normalize_items(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]

    if not isinstance(payload, dict):
        return []

    for key in ["items", "incidents", "alerts", "windows", "pcap_chunks", "chunks", "data", "results"]:
        value = payload.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]

    return []


def first_present(*values: Any) -> Any:
    for value in values:
        if value is not None and value != "":
            return value
    return None


def compact_time(value: Any) -> str:
    return compact_kz_time(value)

def parse_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value

    if value is None:
        return []

    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return parsed
        except Exception:
            return [text]

    return []


def get_query_incident_id() -> str:
    try:
        value = st.query_params.get("incident_id", "")
        if isinstance(value, list):
            return str(value[0]) if value else ""
        return str(value) if value else ""
    except Exception:
        return ""


def get_initial_incident_id() -> str:
    from_state = str(st.session_state.get("review_incident_id") or "").strip()
    from_query = get_query_incident_id().strip()
    return from_state or from_query


def extract_incident(payload: Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(payload.get("incident"), dict):
        return payload["incident"]
    if isinstance(payload.get("item"), dict):
        return payload["item"]
    if payload.get("incident_id"):
        return payload
    return {}


def incident_value(incident: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in incident and incident.get(key) not in [None, ""]:
            return incident.get(key)
    payload = incident.get("payload")
    if isinstance(payload, dict):
        for key in keys:
            if key in payload and payload.get(key) not in [None, ""]:
                return payload.get(key)
    return None


def incident_summary_row(incident: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "incident_id": incident_value(incident, "incident_id"),
        "status": first_present(incident_value(incident, "status"), incident_value(incident, "incident_status"), "unknown"),
        "verdict": first_present(
            incident_value(incident, "dominant_verdict"),
            incident_value(incident, "verdict"),
            incident_value(incident, "final_file_verdict"),
            "unknown",
        ),
        "severity": first_present(
            incident_value(incident, "severity"),
            incident_value(incident, "risk_level"),
            incident_value(incident, "max_severity"),
            "unknown",
        ),
        "target_key": incident_value(incident, "target_key"),
        "session_id": incident_value(incident, "session_id"),
        "created_at": compact_time(incident_value(incident, "created_at")),
        "updated_at": compact_time(first_present(
            incident_value(incident, "updated_at"),
            incident_value(incident, "last_seen_at"),
            incident_value(incident, "created_at"),
        )),
    }


def filter_by_incident_links(
    items: List[Dict[str, Any]],
    *,
    incident_id: str,
    window_ids: List[Any],
    alert_ids: List[Any],
) -> List[Dict[str, Any]]:
    window_id_set = {str(x) for x in window_ids if x}
    alert_id_set = {str(x) for x in alert_ids if x}

    filtered = []

    for item in items:
        item_incident_ids = parse_list(item.get("incident_ids"))
        item_alert_ids = parse_list(item.get("alert_ids"))

        item_incident_id = item.get("incident_id")
        item_window_id = item.get("window_id")
        item_alert_id = item.get("alert_id")

        if str(item_incident_id or "") == incident_id:
            filtered.append(item)
            continue

        if incident_id in {str(x) for x in item_incident_ids}:
            filtered.append(item)
            continue

        if item_window_id and str(item_window_id) in window_id_set:
            filtered.append(item)
            continue

        if item_alert_id and str(item_alert_id) in alert_id_set:
            filtered.append(item)
            continue

        if item_alert_ids and alert_id_set.intersection({str(x) for x in item_alert_ids}):
            filtered.append(item)
            continue

    return filtered





def _atlas_rerun() -> None:
    try:
        st.rerun()
    except Exception:
        try:
            st.experimental_rerun()
        except Exception:
            pass



def render_incident_status_actions(incident_id: str, row: Dict[str, Any]) -> None:
    current_status = str(row.get("status") or "unknown").strip().lower()

    with st.expander("Управление статусом инцидента", expanded=False):
        st.caption(
            "Статус меняет только состояние расследования. Alerts, windows, PCAP evidence "
            "и LLM-отчёты не удаляются."
        )

        col_close, col_open = st.columns(2)

        with col_close:
            close_disabled = current_status == "closed"
            if st.button("Закрыть инцидент", disabled=close_disabled, width="stretch"):
                resp = api_post(
                    f"/live/incidents/{incident_id}/status",
                    payload={"status": "closed"},
                    timeout=15,
                )

                if resp.get("status") == "error":
                    st.error(f"Не удалось закрыть инцидент: {resp.get('error')}")
                else:
                    st.success("Инцидент закрыт.")
                    _atlas_rerun()

        with col_open:
            open_disabled = current_status == "open"
            if st.button("Открыть инцидент", disabled=open_disabled, width="stretch"):
                resp = api_post(
                    f"/live/incidents/{incident_id}/status",
                    payload={"status": "open"},
                    timeout=15,
                )

                if resp.get("status") == "error":
                    st.error(f"Не удалось открыть инцидент: {resp.get('error')}")
                else:
                    st.success("Инцидент снова открыт.")
                    _atlas_rerun()

        st.info(
            "Закрытый инцидент не удаляется. Если позже появится новая атака с тем же target_key, "
            "backend создаст новый incident, а не будет обновлять закрытый."
        )



# === ATLAS-GEN INCIDENT ROLLUPS UI START ===

def _rollup_safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "":
            return default
        return int(float(value))
    except Exception:
        return default


def _rollup_time_range(item: Dict[str, Any]) -> str:
    return format_kz_range(item.get("bucket_start"), item.get("bucket_end"))

def _load_incident_rollups(incident_id: str, session_id: str = "", limit: int = 200) -> List[Dict[str, Any]]:
    if not incident_id:
        return []

    payload = api_get(
        f"/live/incident_rollups?incident_id={incident_id}&limit={limit}",
        timeout=90,
    )
    items = normalize_items(payload)

    if items:
        return items

    if session_id:
        payload = api_get(
            f"/live/incident_rollups?session_id={session_id}&limit={limit}",
            timeout=90,
        )
        all_items = normalize_items(payload)
        items = [
            item for item in all_items
            if str(item.get("incident_id") or "") == incident_id
        ]

    return items


def _render_rollups_summary(rollups: List[Dict[str, Any]]) -> None:
    if not rollups:
        st.info(
            "Минутные rollups для этого incident_id пока не найдены. "
            "Можно пересобрать их кнопкой ниже."
        )
        return

    total_windows = sum(_rollup_safe_int(x.get("window_count")) for x in rollups)
    total_alerts = sum(_rollup_safe_int(x.get("alert_count")) for x in rollups)
    total_chunks = sum(_rollup_safe_int(x.get("chunk_count")) for x in rollups)
    total_flows = sum(_rollup_safe_int(x.get("flow_count_total")) for x in rollups)
    max_flows = max((_rollup_safe_int(x.get("flow_count_total")) for x in rollups), default=0)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Минутных интервалов", len(rollups))
    c2.metric("Windows", total_windows)
    c3.metric("Alerts", total_alerts)
    c4.metric("PCAP chunks", total_chunks)
    c5.metric("Max flows/min", max_flows)

    st.caption(
        f"Всего flow-потоков по rollups: {total_flows}. "
        "Rollup — это агрегированная минутная сводка, а не отдельный сырой flow."
    )




def render_incident_rollups_tab(incident_id: str, session_id: str, rollups: List[Dict[str, Any]]) -> None:
    st.markdown("## Minute Rollups")
    st.caption(
        "Минутная динамика инцидента: сколько окон, alerts, PCAP evidence и flow-потоков "
        "попало в каждый 60-секундный интервал."
    )

    col_reload, col_rebuild = st.columns(2)

    with col_reload:
        if st.button("Обновить rollups", key=f"reload_rollups_{incident_id}", width="stretch"):
            _atlas_rerun()

    with col_rebuild:
        if st.button("Пересобрать rollups", key=f"rebuild_rollups_{incident_id}", width="stretch"):
            with st.spinner("Пересобираю incident rollups..."):
                rebuild_payload = api_post(
                    f"/live/incident_rollups/rebuild?incident_id={incident_id}&bucket_seconds=60&limit=5000",
                    payload={},
                    timeout=60,
                )

            if rebuild_payload.get("status") == "error":
                st.error(f"Не удалось пересобрать rollups: {rebuild_payload.get('error')}")
                _atlas_dev_json("Developer diagnostics: rebuild rollups response", rebuild_payload)
            else:
                st.success("Rollups пересобраны.")
                _atlas_rerun()

    _render_rollups_summary(rollups)
    _render_incident_rollups_table(rollups)

    _atlas_dev_json("Developer diagnostics: raw rollup JSON", rollups)


# === ATLAS-GEN INCIDENT ROLLUPS UI END ===


# ===== ATLAS-GEN INCIDENT REVIEW MAIN SAFE RESTORE =====

def _payload_ok(payload: Dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("status") == "error":
        return False
    return True


def _load_incident_detail(incident_id: str) -> Dict[str, Any]:
    candidates = [
        # Preferred enriched incident-centric endpoint.
        # It adds predicted_next_steps and related_techniques at top-level and inside incident.
        f"/live/incident/{incident_id}",

        # Backward-compatible fallbacks.
        f"/live/incidents/{incident_id}",
        f"/live/incidents/{incident_id}/detail",
    ]

    last_payload: Dict[str, Any] = {}

    for path in candidates:
        payload = api_get(path, timeout=90)
        last_payload = payload

        if not _payload_ok(payload):
            continue

        incident_candidate = extract_incident(payload)
        if incident_candidate:
            return payload

    return last_payload


def _list_from_payload(payload: Dict[str, Any], *keys: str) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict):
        return []

    for key in keys:
        value = payload.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
        if isinstance(value, dict):
            items = normalize_items(value)
            if items:
                return items

    return []


def _fetch_session_items(session_id: str, endpoint_name: str) -> List[Dict[str, Any]]:
    if not session_id:
        return []

    candidates = [
        f"/live/{endpoint_name}/{session_id}",
        f"/live/{endpoint_name}?session_id={session_id}",
    ]

    for path in candidates:
        payload = api_get(path, timeout=90)
        items = normalize_items(payload)
        if items:
            return items

    return []


def _get_mitre_context_safe(
    detail: Dict[str, Any],
    incident: Dict[str, Any],
    windows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    if "get_mitre_context" in globals() and callable(globals().get("get_mitre_context")):
        try:
            return globals()["get_mitre_context"](detail, incident, windows)
        except Exception:
            pass

    verdict = str(first_present(
        incident_value(incident, "dominant_verdict"),
        incident_value(incident, "verdict"),
        incident_value(incident, "final_file_verdict"),
        "unknown",
    )).lower()

    fallback = {
        "ddos": ("T1498", "Network Denial of Service", "сетевая атака на доступность ресурса или сервиса."),
        "dos": ("T1499", "Endpoint Denial of Service", "отказ в обслуживании конечного узла, приложения или сервиса."),
        "scanning": ("T1046", "Network Service Discovery", "обнаружение сетевых сервисов и открытых портов."),
        "reconnaissance": ("T1595", "Active Scanning", "активное сканирование инфраструктуры для сбора информации перед дальнейшими действиями."),
        "brute force": ("T1110", "Brute Force", "попытка подбора или перебора учётных данных."),
        "password": ("T1110.001", "Password Guessing", "попытка подбора пароля с меньшей интенсивностью по SSH/auth-паттерну."),
    }

    technique_id, technique_name, description = fallback.get(
        verdict,
        ("—", "Unknown", "MITRE-техника не определена.")
    )

    mitre = detail.get("mitre") if isinstance(detail.get("mitre"), dict) else {}

    technique_id = first_present(
        mitre.get("technique_id"),
        mitre.get("technique"),
        mitre.get("id"),
        incident_value(incident, "mitre_technique"),
        incident_value(incident, "mitre_id"),
        technique_id,
    )

    technique_name = first_present(
        mitre.get("technique_name"),
        mitre.get("name"),
        incident_value(incident, "mitre_name"),
        technique_name,
    )

    target_key = str(first_present(incident_value(incident, "target_key"), detail.get("target_key"), ""))

    observed_context = {
        "dst_ip": "—",
        "dst_port": "—",
        "protocol": "—",
    }

    if target_key:
        try:
            parts = target_key.split(":")
            if "->" in target_key:
                observed_context["dst_ip"] = parts[1].split("->")[-1]
                observed_context["protocol"] = parts[-1]
            elif len(parts) >= 4:
                observed_context["dst_ip"] = parts[1]
                observed_context["dst_port"] = parts[2]
                observed_context["protocol"] = "TCP" if parts[3] == "6" else parts[3]
        except Exception:
            pass

    next_steps = detail.get("next_steps")
    if not isinstance(next_steps, list):
        next_steps = []

    # Frontend не должен создавать synthetic NEXT_TECHNIQUE.
    # Источник истины для возможного развития — backend/graph payload.
    if not next_steps:
        next_steps = []

    return {
        "technique_id": technique_id,
        "technique": technique_id,
        "current_technique": technique_id,
        "technique_name": technique_name,
        "name": technique_name,
        "description": first_present(mitre.get("description"), mitre.get("explanation"), description),
        "explanation": first_present(mitre.get("description"), mitre.get("explanation"), description),
        "confidence": first_present(mitre.get("confidence"), "medium"),
        "observed_context": observed_context,
        "target_key": target_key,
        "next_steps": next_steps,
        "windows_count": len(windows),
    }



# === ATLAS-GEN INCIDENT REVIEW UI PATCH6 START ===
# Frontend-only SOC UX patch for Incident Review:
# - replaces raw wide tables with readable cards + technical expanders;
# - shortens long IDs/paths;
# - keeps backend, detection, LLM, Telegram, retention, evidence ZIP and SQLite schema unchanged.

import re as _ir_re
from html import escape as _ir_escape


def _ir_txt(value: Any, default: str = "—") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _ir_short(value: Any, left: int = 30, right: int = 10) -> str:
    text = _ir_txt(value, "")
    if not text:
        return "—"
    if len(text) <= left + right + 3:
        return text
    return f"{text[:left]}...{text[-right:]}"


def _ir_protocol(value: Any) -> str:
    raw = _ir_txt(value, "")
    if raw == "6":
        return "TCP"
    if raw == "17":
        return "UDP"
    if raw == "1":
        return "ICMP"
    return raw or "—"


def _ir_attack_ru(value: Any) -> str:
    raw = _ir_txt(value, "unknown")
    mapping = {
        "scanning": "Сканирование",
        "Reconnaissance": "Разведка",
        "DDoS": "DDoS",
        "DoS": "DoS",
        "Brute Force": "Brute Force SSH",
        "password": "Подбор пароля SSH",
        "Bot": "Bot-like / C2-like beaconing",
        "bot_like": "Bot-like / C2-like beaconing",
        "bot_like_beaconing": "Bot-like / C2-like beaconing",
        "confirmed_bot_like_beaconing": "Bot-like / C2-like beaconing",
        "Benign": "Benign",
        "unknown": "Не определено",
    }
    return mapping.get(raw, raw)


def _ir_status_ru(value: Any) -> str:
    raw = _ir_txt(value, "unknown").lower()
    mapping = {
        "open": "Открыт",
        "cooldown": "Открыт",
        "closed": "Закрыт",
        "new": "Новый",
        "unknown": "Не определён",
    }
    return mapping.get(raw, _ir_txt(value))


def _ir_severity_ru(value: Any) -> str:
    raw = _ir_txt(value, "unknown").lower()
    mapping = {
        "critical": "Критическая",
        "high": "Высокая",
        "medium": "Средняя",
        "low": "Низкая",
        "info": "Информационная",
        "unknown": "Не определена",
        "высокий": "Высокая",
        "средний": "Средняя",
        "низкий": "Низкая",
    }
    return mapping.get(raw, _ir_txt(value))


def _ir_category_ru(value: Any) -> str:
    raw = _ir_txt(value, "")
    mapping = {
        "reconnaissance": "Разведка",
        "impact": "Воздействие",
        "credential_access": "Доступ к учётным данным",
        "network": "Сетевая активность",
    }
    return mapping.get(raw, raw or "—")


def _ir_retention_ru(value: Any) -> str:
    raw = _ir_txt(value, "").lower()
    mapping = {
        "attack": "Атака",
        "pre_attack_context": "Контекст до атаки",
        "benign": "Benign",
        "noise": "Шум",
    }
    return mapping.get(raw, _ir_txt(value))


def _ir_clean_text(value: Any) -> str:
    text = _ir_txt(value, "")
    text = text.replace("/proto 6", "/TCP").replace("/proto 17", "/UDP")
    text = text.replace("proto 6", "TCP").replace("proto 17", "UDP")
    text = text.replace("final_file_verdict", "итоговый verdict")
    text = text.replace("flow_count", "flow-потоки")
    text = text.replace("model_ready_flow_count", "готово для модели")
    text = text.replace("target_key", "ключ цели")
    text = text.replace("credential_access", "доступ к учётным данным")

    # User-facing cleanup: не показываем backend/debug terms как готовый SOC-текст.
    text = text.replace("по портам из sample_ports", "по портам, указанным в evidence")
    text = text.replace("из sample_ports", "из evidence")
    text = text.replace("sample_ports", "порты из evidence")

    # Убираем старые рискованные формулировки, которые не должны звучать как факт.
    text = text.replace(
        "без утверждения компрометации",
        "без утверждения факта успешного входа",
    )
    text = text.replace(
        "признаки компрометации",
        "признаки несанкционированного использования",
    )
    text = text.replace(
        "успешные и неуспешные входы",
        "события входа по auth logs",
    )
    text = text.replace("telemetry", "данные мониторинга")
    return text


def _ir_target_direction(target_key: Any, fallback: str = "—") -> str:
    text = _ir_txt(target_key, "")
    if not text:
        return fallback

    auth = _ir_re.match(
        r"^auth:ssh:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<port>\d+):(?P<proto>\d+)$",
        text,
    )
    if auth:
        return (
            f"{auth.group('src')} → {auth.group('dst')}:{auth.group('port')}/"
            f"{_ir_protocol(auth.group('proto'))}"
        )

    scan = _ir_re.match(r"^scan:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<proto>\d+)$", text)
    if scan:
        return f"{scan.group('src')} → {scan.group('dst')} / {_ir_protocol(scan.group('proto'))}"

    flood = _ir_re.match(r"^(?:dos|flood):(?P<dst>[^:]+):(?P<port>\d+):(?P<proto>\d+)$", text)
    if flood:
        return f"цель {flood.group('dst')}:{flood.group('port')}/{_ir_protocol(flood.group('proto'))}"

    return _ir_short(text, 50, 18)


def _ir_get_technique(incident: Dict[str, Any]) -> str:
    for container in [
        incident,
        incident.get("mitre") if isinstance(incident.get("mitre"), dict) else None,
        incident.get("mitre_context") if isinstance(incident.get("mitre_context"), dict) else None,
        incident.get("payload") if isinstance(incident.get("payload"), dict) else None,
    ]:
        if not isinstance(container, dict):
            continue
        nested = container.get("current_technique")
        if isinstance(nested, dict):
            tid = first_present(nested.get("technique_id"), nested.get("short_id"), nested.get("id"), "")
            name = first_present(nested.get("technique_name"), nested.get("name"), "")
            if tid and name:
                return f"{tid} — {name}"
            if tid or name:
                return tid or name

    tid = first_present(
        incident_value(incident, "current_technique_id"),
        incident_value(incident, "technique_id"),
        incident_value(incident, "mitre_id"),
        incident_value(incident, "mitre_technique_id"),
        incident_value(incident, "mitre_technique"),
        "",
    )
    name = first_present(
        incident_value(incident, "current_technique_name"),
        incident_value(incident, "technique_name"),
        incident_value(incident, "mitre_name"),
        incident_value(incident, "mitre_technique_name"),
        "",
    )
    if tid and name:
        return f"{tid} — {name}"
    if tid or name:
        return tid or name

    raw_attack = _ir_txt(first_present(
        incident_value(incident, "dominant_verdict"),
        incident_value(incident, "final_file_verdict"),
        incident_value(incident, "verdict"),
        incident_value(incident, "attack_class"),
        incident_value(incident, "type"),
    ), "").lower()
    if "benign" in raw_attack or raw_attack == "bot" or raw_attack.startswith("bot"):
        return "—"
    if "ddos" in raw_attack:
        return "T1498 — Network Denial of Service"
    if "dos" in raw_attack:
        return "T1499 — Endpoint Denial of Service"
    if "recon" in raw_attack or "развед" in raw_attack:
        return "T1595 — Active Scanning"
    if "scan" in raw_attack or "скан" in raw_attack:
        return "T1046 — Network Service Discovery"
    if "password" in raw_attack or "подбор" in raw_attack:
        return "T1110.001 — Password Guessing"
    if "brute" in raw_attack:
        return "T1110 — Brute Force"
    return "—"


def _ir_to_df(rows: List[Dict[str, Any]], columns: Optional[List[str]] = None) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()

    normalized = []

    for item in rows:
        if not isinstance(item, dict):
            continue

        row = dict(item)

        for key in list(row.keys()):
            if key in {"chunk_path", "path", "file_path", "pcap_path"}:
                row[key] = _ir_short(row.get(key), 55, 22)
            elif key.endswith("_id") or key in {"session_id", "window_id", "alert_id", "incident_id", "rollup_id"}:
                row[key] = _ir_short(row.get(key), 42, 14)
            elif isinstance(row.get(key), (dict, list)):
                row[key] = _ir_short(json.dumps(row.get(key), ensure_ascii=False), 80, 20)
            else:
                row[key] = _ir_clean_text(row.get(key))

        normalized.append(row)

    df = pd.DataFrame(normalized)

    if columns:
        available = [c for c in columns if c in df.columns]
        rest = [c for c in df.columns if c not in available]
        df = df[available + rest]

    return df


def _ir_raw_table(title: str, rows: List[Dict[str, Any]], columns: Optional[List[str]] = None) -> None:
    if not rows:
        return

    with st.expander(title, expanded=False):
        st.dataframe(_ir_to_df(rows, columns), width="stretch", hide_index=True)


def _ir_summary_text(incident: Dict[str, Any]) -> str:
    return _ir_clean_text(first_present(
        incident_value(incident, "summary"),
        incident_value(incident, "description"),
        incident_value(incident, "title"),
        "Описание инцидента отсутствует.",
    ))


def render_header(
    incident_id: str,
    incident: Dict[str, Any],
    facts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    row = incident_summary_row(incident)

    attack = _ir_attack_ru(row.get("verdict"))
    status = _ir_status_ru(row.get("status"))
    severity = _ir_severity_ru(row.get("severity"))
    technique = _ir_get_technique(incident)
    session_short = _ir_short(row.get("session_id"), 34, 10)

    facts = facts or {}
    is_bot = bool(facts.get("is_confirmed_bot_like"))
    if is_bot:
        attack = "Bot-like / C2-like beaconing"
        technique = "не назначена"
        if str(row.get("severity") or "").strip().lower() in {"", "unknown", "none"}:
            severity = "Средняя"

    family = _ir_attack_family(row.get("verdict"))
    unique_count = _ir_count_value(facts.get("unique_sources"))

    if is_bot:
        source_label = _ir_txt(facts.get("source"), "—")
    elif family == "ddos" and unique_count is not None and unique_count > 10:
        source_label = "множественные источники"
    else:
        source_label = _ir_txt(facts.get("source"), "—")

    if is_bot:
        target_label = _ir_txt(facts.get("target"), "—")
        ports_label = _ir_bot_ports_text(facts)
    elif family in {"scan", "recon"}:
        target_host = _ir_txt(facts.get("target"), "")
        ports_count = _ir_format_number(facts.get("scanned_ports_count"))
        if target_host and target_host != "—" and ports_count != "—":
            target_label = f"{target_host} / {ports_count} портов"
        elif target_host and target_host != "—":
            target_label = target_host
        else:
            target_label = _ir_target_direction(row.get("target_key"))
    else:
        target_label = _ir_service_label(facts) if facts else _ir_target_direction(row.get("target_key"))

    st.markdown("### Карточка расследования")

    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([1.55, 1, 1, 1])
        c1.metric("Incident ID", _ir_short(incident_id, 38, 14))
        c2.metric("Тип атаки", attack)
        c3.metric("Статус", status)
        c4.metric("Критичность", severity)

        if is_bot:
            c5, c6, c7, c8, c9 = st.columns([1.1, 1.05, 1.05, 1.05, 1.1])
            c5.metric("MITRE", technique)
            c6.metric("Session ID", session_short)
            c7.metric("Источник", _ir_short(source_label, 30, 10))
            c8.metric("C2/цель", _ir_short(target_label, 34, 12))
            c9.metric("Порты", _ir_short(ports_label, 34, 12))
        else:
            c5, c6, c7, c8 = st.columns([1.35, 1.05, 1.05, 1.2])
            c5.metric("MITRE", technique)
            c6.metric("Сессия", session_short)
            c7.metric("Источник", _ir_short(source_label, 30, 10))
            c8.metric("Цель", _ir_short(target_label, 34, 12))

        st.caption(f"Обновлено: {row.get('updated_at') or row.get('created_at') or '—'}")

    render_incident_status_actions(incident_id, row)
    return row


def render_human_overview(
    *,
    incident_id: str,
    incident: Dict[str, Any],
    summary: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    chunks: List[Dict[str, Any]],
    mitre: Dict[str, Any],
) -> None:
    st.markdown("### Обзор инцидента")

    direction = _ir_target_direction(incident_value(incident, "target_key"))
    attack = _ir_attack_ru(summary.get("verdict"))
    severity = _ir_severity_ru(summary.get("severity"))
    technique = _ir_get_technique(incident)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Alerts", len(alerts))
    c2.metric("Окна", len(windows))
    c3.metric("PCAP evidence", len(chunks))
    c4.metric("Критичность", severity)

    col_a, col_b = st.columns([1.45, 1])

    with col_a:
        with st.container(border=True):
            st.markdown("#### Что произошло")
            st.write(_ir_summary_text(incident))
            st.markdown(f"**Класс:** {attack}")
            st.markdown(f"**Направление:** `{direction}`")

    with col_b:
        with st.container(border=True):
            st.markdown("#### MITRE / расследование")
            st.markdown(f"**Техника:** {technique}")

            next_steps = mitre.get("next_steps") if isinstance(mitre, dict) else None
            if isinstance(next_steps, list) and next_steps:
                st.markdown("**Следующие проверки:**")
                for step in next_steps[:4]:
                    st.markdown(f"- {_ir_clean_text(step)}")
            else:
                st.caption("MITRE-контекст доступен ниже или в SOC-отчёте.")


def render_alerts(alerts: List[Dict[str, Any]]) -> None:
    st.markdown("### Оповещения инцидента")

    if not alerts:
        st.info("Связанные alerts для этого инцидента не найдены.")
        return

    for idx, alert in enumerate(alerts, start=1):
        if not isinstance(alert, dict):
            continue

        title = _ir_clean_text(first_present(alert.get("title"), alert.get("summary"), "Alert"))
        severity = _ir_severity_ru(first_present(alert.get("severity"), alert.get("risk_level")))
        category = _ir_category_ru(alert.get("category"))
        time_value = compact_time(first_present(alert.get("created_at"), alert.get("updated_at")))
        target = _ir_target_direction(alert.get("target_key"), _ir_short(alert.get("target_key"), 45, 15))
        summary_text = _ir_clean_text(alert.get("summary") or "")

        with st.container(border=True):
            st.markdown(f"**{idx}. {title}**")
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Критичность", severity)
            c2.metric("Категория", category)
            c3.metric("Время", time_value or "—")
            c4.metric("Направление", target)

            if summary_text:
                st.markdown(f"**Описание:** {summary_text}")

            st.caption(f"alert_id: `{_ir_short(alert.get('alert_id'), 50, 16)}`")

    _ir_raw_table(
        "Техническая таблица alerts",
        alerts,
        columns=["created_at", "severity", "category", "title", "summary", "alert_id", "target_key"],
    )


def _ir_window_summary(window: Dict[str, Any]) -> str:
    for key in ["summary", "final_file_reason", "reason"]:
        if window.get(key):
            return _ir_clean_text(window.get(key))

    raw = window.get("postprocess_summary")
    if isinstance(raw, dict):
        return _ir_clean_text(first_present(raw.get("final_file_reason"), raw.get("reason"), raw.get("summary"), ""))
    if isinstance(raw, str) and raw:
        return _ir_short(raw, 150, 20)

    return "Краткое описание окна отсутствует."


def render_windows(windows: List[Dict[str, Any]]) -> None:
    st.markdown("### Окна live-анализа")

    if not windows:
        st.info("Связанные windows для этого инцидента не найдены.")
        return

    for idx, win in enumerate(windows, start=1):
        if not isinstance(win, dict):
            continue

        started = compact_time(first_present(win.get("started_at"), win.get("created_at"), win.get("received_at")))
        verdict = _ir_attack_ru(first_present(win.get("final_file_verdict"), win.get("verdict"), win.get("dominant_attack")))
        risk = _ir_severity_ru(first_present(win.get("risk_level"), win.get("severity")))
        flows = first_present(win.get("flow_count"), win.get("model_ready_flow_count"), win.get("flows"), 0)
        model_ready = first_present(win.get("model_ready_flow_count"), win.get("model_ready"), flows)

        with st.container(border=True):
            st.markdown(f"**{idx}. Окно анализа — {verdict}**")
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Время начала", started or "—")
            c2.metric("Критичность", risk)
            c3.metric("Flow-потоки", flows)
            c4.metric("Готово для модели", model_ready)
            st.markdown(f"**Доказательство:** {_ir_window_summary(win)}")
            st.caption(f"window_id: `{_ir_short(win.get('window_id'), 55, 16)}`")

    _ir_raw_table(
        "Техническая таблица windows",
        windows,
        columns=[
            "started_at",
            "ended_at",
            "final_file_verdict",
            "risk_level",
            "flow_count",
            "model_ready_flow_count",
            "window_id",
            "chunk_path",
        ],
    )


def render_pcap_chunks(chunks: List[Dict[str, Any]]) -> None:
    st.markdown("### PCAP evidence")

    global session_id
    sid = ""

    if chunks and isinstance(chunks[0], dict):
        sid = _ir_txt(chunks[0].get("session_id"), "")

    if not sid:
        sid = _ir_txt(globals().get("session_id"), "")

    if sid:
        st.link_button(
            "Скачать evidence ZIP по сессии",
            f"{API_BASE}/live/export_evidence_zip/{sid}",
            width="stretch",
        )

    if not chunks:
        st.info("PCAP evidence для этого инцидента не найден.")
        return

    for idx, chunk in enumerate(chunks, start=1):
        if not isinstance(chunk, dict):
            continue

        filename = first_present(
            chunk.get("filename"),
            Path(str(first_present(chunk.get("path"), chunk.get("chunk_path"), "unknown.pcapng"))).name,
        )
        retention = _ir_retention_ru(chunk.get("retention_class"))
        deleted_at = chunk.get("deleted_at")
        exists = chunk.get("file_exists")
        exists_text = "Удалён по retention" if deleted_at else ("Да" if exists is not False else "Не найден")
        verdict = _ir_attack_ru(first_present(chunk.get("final_file_verdict"), chunk.get("verdict"), "—"))

        with st.container(border=True):
            st.markdown(f"**{idx}. {filename}**")
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Retention", retention)
            c2.metric("Verdict", verdict)
            c3.metric("Файл доступен", exists_text)
            c4.metric("Удалён", compact_time(deleted_at) if deleted_at else "Нет")

            path_value = first_present(chunk.get("path"), chunk.get("chunk_path"), chunk.get("file_path"), chunk.get("pcap_path"), "")
            if path_value:
                st.caption(f"Путь: `{_ir_short(path_value, 80, 24)}`")

            st.caption(f"chunk_id: `{_ir_short(chunk.get('chunk_id'), 55, 16)}`")

    _ir_raw_table(
        "Техническая таблица PCAP evidence",
        chunks,
        columns=[
            "filename",
            "retention_class",
            "final_file_verdict",
            "risk_level",
            "file_exists",
            "deleted_at",
            "delete_after",
            "chunk_id",
            "path",
            "chunk_path",
        ],
    )


def _render_incident_rollups_table(rollups: List[Dict[str, Any]]) -> None:
    if not rollups:
        return

    st.markdown("### Минутная динамика")

    for idx, item in enumerate(rollups[:30], start=1):
        if not isinstance(item, dict):
            continue

        time_range = _rollup_time_range(item)
        attack = _ir_attack_ru(item.get("attack_type"))
        severity = _ir_severity_ru(item.get("severity"))
        flows = _rollup_safe_int(item.get("flow_count_total"))
        windows_count = _rollup_safe_int(item.get("window_count"))
        alerts_count = _rollup_safe_int(item.get("alert_count"))
        chunks_count = _rollup_safe_int(item.get("chunk_count"))

        with st.container(border=True):
            st.markdown(f"**{idx}. {time_range} — {attack}**")
            c1, c2, c3, c4, c5 = st.columns(5)
            c1.metric("Критичность", severity)
            c2.metric("Окна", windows_count)
            c3.metric("Alerts", alerts_count)
            c4.metric("PCAP", chunks_count)
            c5.metric("Flows", flows)

            if item.get("summary"):
                st.caption(_ir_clean_text(item.get("summary")))

            st.caption(f"rollup_id: `{_ir_short(item.get('rollup_id'), 55, 16)}`")

    _ir_raw_table(
        "Техническая таблица minute rollups",
        rollups,
        columns=[
            "bucket_start",
            "bucket_end",
            "attack_type",
            "severity",
            "window_count",
            "alert_count",
            "chunk_count",
            "flow_count_total",
            "model_ready_total",
            "summary",
            "rollup_id",
        ],
    )
# === ATLAS-GEN INCIDENT REVIEW UI PATCH6 END ===


def _ir_number(value: Any) -> Optional[float]:
    if value in [None, ""]:
        return None
    try:
        if isinstance(value, str):
            value = value.replace("%", "").replace(" ", "").replace(",", ".")
        return float(value)
    except Exception:
        return None


def _ir_format_number(value: Any) -> str:
    number = _ir_number(value)
    if number is None:
        return "—"
    if number.is_integer():
        return f"{int(number):,}".replace(",", " ")
    return f"{number:,.2f}".replace(",", " ")


def _ir_format_percent(value: Any) -> str:
    if value in [None, ""]:
        return "—"
    text = str(value).strip()
    if text.endswith("%"):
        return text
    number = _ir_number(value)
    if number is None:
        return text
    if number <= 1:
        number *= 100
    return f"{number:.1f}%"


def _ir_attack_family(value: Any) -> str:
    raw = _ir_txt(value, "").lower()
    if "ddos" in raw:
        return "ddos"
    if "brute" in raw or "password" in raw or "ssh" in raw:
        return "auth"
    if "recon" in raw or "развед" in raw:
        return "recon"
    if "scan" in raw or "скан" in raw:
        return "scan"
    if "dos" in raw:
        return "dos"
    return "generic"


def _ir_count_value(value: Any) -> Optional[int]:
    if isinstance(value, list):
        return len([x for x in value if x not in [None, ""]])
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        parsed = parse_list(text)
        if len(parsed) > 1:
            return len(parsed)
        if "," in text:
            return len([x for x in text.split(",") if x.strip()])
        number = _ir_number(text)
        return int(number) if number is not None else None
    number = _ir_number(value)
    return int(number) if number is not None else None


def _ir_render_list_value(value: Any, limit: int = 8) -> str:
    if isinstance(value, list):
        items = [str(x).strip() for x in value if str(x).strip()]
    elif isinstance(value, str) and value.strip().startswith("["):
        items = [str(x).strip() for x in parse_list(value) if str(x).strip()]
    elif isinstance(value, str) and "," in value:
        items = [x.strip() for x in value.split(",") if x.strip()]
    else:
        return _ir_txt(value, "—")

    if not items:
        return "—"
    shown = items[:limit]
    suffix = f" +{len(items) - limit}" if len(items) > limit else ""
    return ", ".join(shown) + suffix


def _ir_confirmed_bot_evidence(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    if str(value.get("pattern_type") or "").strip() != "confirmed_bot_like_beaconing":
        return {}
    if str(value.get("detection_stage") or "").strip().lower() != "confirmed":
        return {}
    return value


def _ir_bot_latest_evidence(incident: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(incident, dict):
        return {}

    containers = [incident]
    payload = incident.get("payload")
    if isinstance(payload, dict):
        containers.append(payload)

    for container in containers:
        evidence = container.get("evidence") if isinstance(container.get("evidence"), dict) else {}
        latest = evidence.get("latest_evidence") if isinstance(evidence.get("latest_evidence"), dict) else {}
        confirmed = _ir_confirmed_bot_evidence(latest)
        if confirmed:
            return confirmed

    for container in containers:
        evidence = container.get("evidence") if isinstance(container.get("evidence"), dict) else {}
        confirmed = _ir_confirmed_bot_evidence(evidence)
        if confirmed:
            return confirmed

    return {}


def _ir_is_confirmed_bot_like(incident: Dict[str, Any]) -> bool:
    return bool(_ir_bot_latest_evidence(incident))


def _ir_bot_parse_target_key(target_key: Any) -> Dict[str, Any]:
    text = _ir_txt(target_key, "")
    match = _ir_re.match(
        r"^bot_like:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<proto>[^:]+):(?P<ports>.+)$",
        text,
        _ir_re.IGNORECASE,
    )
    if not match:
        return {}

    return {
        "src_ip": match.group("src").strip(),
        "dst_ip": match.group("dst").strip(),
        "protocol": _ir_protocol(match.group("proto")),
        "dst_ports": _ir_bot_ports_value(match.group("ports").split(",")),
    }


def _ir_bot_ports_value(value: Any) -> List[str]:
    raw_values = value if isinstance(value, (list, tuple, set)) else parse_list(value)
    if not raw_values and value not in [None, "", [], {}]:
        raw_values = [value]
    if len(raw_values) == 1 and isinstance(raw_values[0], str) and "," in raw_values[0]:
        raw_values = [item.strip() for item in raw_values[0].split(",") if item.strip()]

    ports: List[str] = []
    seen = set()
    for item in raw_values:
        try:
            port = int(float(str(item).strip()))
        except Exception:
            continue
        if port < 1 or port > 65535:
            continue
        text = str(port)
        if text not in seen:
            seen.add(text)
            ports.append(text)

    return sorted(ports, key=lambda item: int(item))


def _ir_bot_ports(evidence: Dict[str, Any], incident: Dict[str, Any]) -> List[str]:
    evidence = evidence if isinstance(evidence, dict) else {}
    ports = _ir_bot_ports_value(first_present(evidence.get("dst_ports"), evidence.get("ports")))
    if ports:
        return ports

    target_key = first_present(
        evidence.get("target_key"),
        incident_value(incident, "target_key"),
    )
    parsed = _ir_bot_parse_target_key(target_key)
    return _ir_bot_ports_value(parsed.get("dst_ports"))


def _ir_bot_metric(value: Any, suffix: str = "") -> str:
    if value in [None, "", [], {}]:
        return "—"
    number = _ir_number(value)
    if number is not None:
        rendered = f"{int(number):,}".replace(",", " ") if number.is_integer() else f"{number:.1f}".rstrip("0").rstrip(".")
        return f"{rendered}{suffix}"
    text = _ir_txt(value, "")
    return f"{text}{suffix}" if text else "—"


def _ir_bot_count(value: Any) -> Optional[int]:
    if isinstance(value, (list, tuple, set)):
        return len(value)
    if value in [None, "", {}]:
        return None
    parsed = parse_list(value)
    if parsed:
        return len(parsed)
    return None


def _ir_bot_ports_text(facts: Dict[str, Any]) -> str:
    ports = facts.get("dst_ports") if isinstance(facts.get("dst_ports"), list) else []
    if not ports:
        return "—"
    protocol = _ir_protocol(facts.get("protocol"))
    if protocol and protocol != "—":
        return ", ".join(f"{port}/{protocol}" for port in ports)
    return ", ".join(str(port) for port in ports)


def _ir_bot_direction(facts: Dict[str, Any]) -> str:
    source = _ir_txt(facts.get("source"), "")
    target = _ir_txt(facts.get("target"), "")
    protocol = _ir_protocol(facts.get("protocol"))
    ports = _ir_bot_ports_text(facts)

    if source and target:
        direction = f"{source} → {target}"
    elif source or target:
        direction = source or target
    else:
        direction = "—"

    details = []
    if protocol and protocol != "—":
        details.append(protocol)
    if ports != "—":
        details.append(f"порты {ports}")
    return f"{direction} / {', '.join(details)}" if details and direction != "—" else direction


def _ir_bot_facts(incident: Dict[str, Any], facts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    evidence = _ir_bot_latest_evidence(incident)
    if not evidence:
        return {}

    target_key = first_present(
        evidence.get("target_key"),
        incident_value(incident, "target_key"),
    )
    parsed = _ir_bot_parse_target_key(target_key)
    raw_window_ids = evidence.get("evidence_window_ids")
    raw_chunk_paths = evidence.get("evidence_chunk_paths")
    evidence_window_ids = raw_window_ids if isinstance(raw_window_ids, list) else parse_list(raw_window_ids)
    evidence_chunk_paths = raw_chunk_paths if isinstance(raw_chunk_paths, list) else parse_list(raw_chunk_paths)
    evidence_window_count = _ir_bot_count(evidence_window_ids) if raw_window_ids is not None else None
    evidence_chunk_count = _ir_bot_count(evidence_chunk_paths) if raw_chunk_paths is not None else None

    bot = {
        "is_confirmed_bot_like": True,
        "bot_evidence": evidence,
        "source": first_present(evidence.get("src_ip"), evidence.get("source_ip"), parsed.get("src_ip")),
        "target": first_present(evidence.get("dst_ip"), evidence.get("target_ip"), parsed.get("dst_ip")),
        "protocol": _ir_protocol(first_present(evidence.get("protocol"), parsed.get("protocol"))),
        "dst_ports": _ir_bot_ports(evidence, incident),
        "candidate_windows": evidence.get("candidate_windows"),
        "total_candidate_flows": evidence.get("total_candidate_flows"),
        "median_interval_sec": evidence.get("median_interval_sec"),
        "interval_jitter_sec": evidence.get("interval_jitter_sec"),
        "span_seconds": evidence.get("span_seconds"),
        "total_bytes": evidence.get("total_bytes"),
        "total_pkts": evidence.get("total_pkts"),
        "evidence_window_ids": evidence_window_ids,
        "evidence_chunk_paths": evidence_chunk_paths,
        "evidence_window_count": evidence_window_count,
        "evidence_chunk_count": evidence_chunk_count,
    }

    bot["ports_text"] = _ir_bot_ports_text(bot)
    bot["direction"] = _ir_bot_direction(bot)
    return bot


def _ir_deep_values(obj: Any, keys: set, limit: int = 20) -> List[Any]:
    found: List[Any] = []

    def walk(value: Any) -> None:
        if len(found) >= limit:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                if key in keys and item not in [None, ""]:
                    found.append(item)
                    if len(found) >= limit:
                        return
                if isinstance(item, (dict, list)):
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
                if len(found) >= limit:
                    return

    walk(obj)
    return found


def _ir_first_fact(sources: List[Any], *keys: str) -> Any:
    key_set = set(keys)
    for source in sources:
        values = _ir_deep_values(source, key_set, limit=1)
        if values:
            return values[0]
    return None


def _ir_first_named_nested_fact(sources: List[Any], container_names: set, *keys: str) -> Any:
    key_set = set(keys)
    found: List[Any] = []

    def walk(value: Any) -> None:
        if found:
            return

        if isinstance(value, dict):
            for key, item in value.items():
                if key in container_names and isinstance(item, dict):
                    for wanted_key in key_set:
                        candidate = item.get(wanted_key)
                        if candidate not in [None, ""]:
                            found.append(candidate)
                            return

                if isinstance(item, (dict, list)):
                    walk(item)
                    if found:
                        return

        elif isinstance(value, list):
            for item in value:
                walk(item)
                if found:
                    return

    walk(sources)
    return found[0] if found else None

def _ir_parse_target_key(target_key: Any) -> Dict[str, Any]:
    text = _ir_txt(target_key, "")
    result: Dict[str, Any] = {}

    auth = _ir_re.match(
        r"^auth:ssh:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<port>\d+):(?P<proto>\d+)$",
        text,
    )
    if auth:
        result.update({
            "source": auth.group("src"),
            "target": auth.group("dst"),
            "port": auth.group("port"),
            "protocol": _ir_protocol(auth.group("proto")),
        })
        return result

    scan = _ir_re.match(r"^scan:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<proto>\d+)$", text)
    if scan:
        result.update({
            "source": scan.group("src"),
            "target": scan.group("dst"),
            "protocol": _ir_protocol(scan.group("proto")),
        })
        return result

    flood = _ir_re.match(r"^(?:dos|flood):(?P<dst>[^:]+):(?P<port>\d+):(?P<proto>\d+)$", text)
    if flood:
        result.update({
            "target": flood.group("dst"),
            "port": flood.group("port"),
            "protocol": _ir_protocol(flood.group("proto")),
        })

    return result


def _ir_collect_facts(
    detail: Dict[str, Any],
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    rollups: List[Dict[str, Any]],
) -> Dict[str, Any]:
    sources: List[Any] = [detail, incident, alerts, windows, rollups]
    target_key = first_present(
        incident_value(incident, "target_key"),
        _ir_first_fact(sources, "target_key"),
    )
    parsed = _ir_parse_target_key(target_key)

    rollup_flows = sum(_rollup_safe_int(x.get("flow_count_total")) for x in rollups if isinstance(x, dict))
    rollup_alerts = sum(_rollup_safe_int(x.get("alert_count")) for x in rollups if isinstance(x, dict))

    flow_value = first_present(
        incident_value(incident, "flow_count"),
        incident_value(incident, "flow_count_total"),
        incident_value(incident, "model_ready_flow_count"),
        _ir_first_fact(sources, "flow_count", "flow_count_total", "flows", "model_ready_flow_count"),
        rollup_flows if rollup_flows else None,
    )
    ports_value = first_present(
        incident_value(incident, "example_ports"),
        _ir_first_fact(sources, "example_ports", "ports", "dst_ports", "scanned_ports"),
    )
    ports_count = first_present(
        incident_value(incident, "scanned_ports_count"),
        _ir_first_fact(sources, "scanned_ports_count", "unique_dst_ports", "port_count", "dst_port_count"),
        _ir_count_value(ports_value),
    )

    facts = {
        "target_key": target_key,
        "direction": _ir_target_direction(target_key),
        "source": first_present(
            incident_value(incident, "src_ip"),
            incident_value(incident, "source_ip"),
            parsed.get("source"),
            _ir_first_named_nested_fact(
                sources,
                {"auth_attack_details", "top_scan_pair", "scan_like_details"},
                "src_ip",
                "source_ip",
                "source",
            ),
            _ir_first_fact(sources, "src_ip", "source_ip", "source"),
        ),
        "target": first_present(
            incident_value(incident, "dst_ip"),
            incident_value(incident, "target_ip"),
            parsed.get("target"),
            _ir_first_fact(sources, "dst_ip", "target_ip", "destination_ip"),
        ),
        "port": first_present(
            incident_value(incident, "dst_port"),
            incident_value(incident, "target_port"),
            parsed.get("port"),
            _ir_first_fact(sources, "dst_port", "target_port", "port"),
        ),
        "protocol": _ir_protocol(first_present(
            incident_value(incident, "protocol"),
            parsed.get("protocol"),
            _ir_first_fact(sources, "protocol", "proto"),
        )),
        "flows": flow_value,
        "unique_sources": first_present(
            incident_value(incident, "unique_src_ips"),
            incident_value(incident, "unique_sources"),
            _ir_first_fact(sources, "unique_src_ips", "unique_sources", "unique_source_ips"),
        ),
        "target_share": first_present(
            incident_value(incident, "target_share"),
            _ir_first_fact(sources, "target_share", "target_share_pct", "dst_share"),
        ),
        "source_pattern": first_present(
            incident_value(incident, "source_pattern"),
            _ir_first_fact(sources, "source_pattern", "src_pattern"),
        ),
        "attempts": first_present(
            incident_value(incident, "attempts"),
            incident_value(incident, "attempt_count"),
            _ir_first_fact(sources, "attempts", "attempt_count", "auth_attempts"),
            flow_value,
        ),
        "unique_source_ports": first_present(
            incident_value(incident, "unique_source_ports"),
            _ir_first_fact(sources, "unique_source_ports", "unique_src_ports"),
        ),
        "duration": first_present(
            incident_value(incident, "duration_seconds"),
            incident_value(incident, "duration"),
            _ir_first_fact(sources, "duration_seconds", "duration"),
        ),
        "scanned_ports_count": ports_count,
        "example_ports": ports_value,
        "rollup_alerts": rollup_alerts,
        "alerts_count": len(alerts),
        "windows_count": len(windows),
        "mitre": _ir_get_technique(incident),
    }

    bot_facts = _ir_bot_facts(incident, facts)
    if bot_facts.get("is_confirmed_bot_like"):
        facts.update(bot_facts)
        facts["flows"] = bot_facts.get("total_candidate_flows")
        facts["example_ports"] = bot_facts.get("dst_ports")
        facts["scanned_ports_count"] = len(bot_facts.get("dst_ports") or []) or None
        facts["mitre"] = "не назначена"

    return facts


def _ir_service_label(facts: Dict[str, Any]) -> str:
    target = _ir_txt(facts.get("target"), "")
    port = _ir_txt(facts.get("port"), "")
    protocol = _ir_txt(facts.get("protocol"), "")
    if target and port and protocol and protocol != "—":
        return f"{target}:{port}/{protocol}"
    if target:
        return target
    return _ir_txt(facts.get("direction"), "—")


def render_what_happened(incident: Dict[str, Any], summary: Dict[str, Any], facts: Dict[str, Any]) -> None:
    attack = _ir_attack_ru(summary.get("verdict"))
    service = _ir_service_label(facts)
    family = _ir_attack_family(summary.get("verdict"))
    source = _ir_txt(facts.get("source"), "")

    if facts.get("is_confirmed_bot_like"):
        direction = _ir_bot_direction(facts)
        protocol = _ir_protocol(facts.get("protocol"))
        connection_text = "TCP-соединения" if protocol == "TCP" else "сетевые соединения"
        direction_text = f" ({direction})" if direction != "—" else ""
        bullets = [
            f"Зафиксированы повторяющиеся низкообъёмные {connection_text} между одним источником и одним узлом назначения{direction_text}.",
            "Подтверждение сформировано cross-window анализом: паттерн повторяется в нескольких окнах.",
            "Отдельные окна могут отображаться как Normal/Benign, но вместе образуют подтверждённый Bot-like / C2-like pattern.",
            "Это network-flow evidence; оно не является доказательством компрометации хоста.",
        ]

        st.markdown("### Что произошло")
        with st.container(border=True):
            for item in bullets:
                st.markdown(f"- {item}")
        return

    flows_text = _ir_format_number(facts.get("flows"))
    unique_text = _ir_format_number(facts.get("unique_sources"))
    share_text = _ir_format_percent(facts.get("target_share"))
    ports_text = _ir_format_number(facts.get("scanned_ports_count"))

    if family == "ddos":
        parts = [f"Зафиксирована DDoS-активность против сервиса {service}."]
        if flows_text != "—" and unique_text != "—":
            parts.append(
                f"В связанном окне анализа обнаружено {flows_text} flow-потоков "
                f"и {unique_text} уникальных источников."
            )
        elif flows_text != "—":
            parts.append(f"В связанном окне анализа обнаружено {flows_text} flow-потоков.")
        if share_text != "—":
            parts.append(f"Доля трафика на цель — {share_text}.")
        unique_count = _ir_count_value(facts.get("unique_sources"))
        if unique_count is not None and unique_count > 10:
            parts.append("Источник: множественные источники; возможен spoofed/random-source traffic.")
    elif family == "dos":
        unique_count = _ir_count_value(facts.get("unique_sources"))
        if unique_count is not None and unique_count > 1:
            source_text = f"{_ir_format_number(unique_count)} источников"
        else:
            source_text = source or "один/малое число источников, если точный источник не выделен"
        parts = [f"Зафиксирована DoS-активность против сервиса {service}."]
        if flows_text != "—":
            parts.append(f"В связанном окне анализа обнаружено {flows_text} flow-потоков.")
        parts.append(f"Источник: {source_text}.")
    elif family == "auth":
        if source and service != "—":
            parts = [f"Зафиксированы повторные SSH-подключения от {source} к {service}."]
        else:
            parts = [f"Зафиксирована активность класса {attack}."]
        if flows_text != "—":
            parts.append(f"Объём наблюдения: {flows_text}.")
        parts.append("Поведение соответствует попыткам подбора учётных данных.")
    elif family in {"scan", "recon"}:
        target = _ir_txt(facts.get("target"), service)
        activity = "сканирование" if family == "scan" else "разведывательная активность"
        if source and target:
            verb = "Зафиксировано" if family == "scan" else "Зафиксирована"
            parts = [f"{verb} {activity} от {source} к {target}."]
        else:
            parts = [f"Зафиксирована активность класса {attack}: {_ir_txt(facts.get('direction'), service)}."]
        if ports_text != "—" and flows_text != "—":
            parts.append(f"Обнаружено обращение к {ports_text} портам, flow-потоков: {flows_text}.")
        elif ports_text != "—":
            parts.append(f"Обнаружено обращение к {ports_text} портам.")
        elif flows_text != "—":
            parts.append(f"Flow-потоков: {flows_text}.")
    elif service != "—":
        parts = [f"Зафиксирована {attack}-активность против {service}."]
        if flows_text != "—":
            parts.append(f"Объём наблюдения: {flows_text} flow-потоков.")
    else:
        parts = [f"Зафиксирована активность класса {attack}."]

    if len(parts) == 1 or (len(parts) == 2 and parts[-1].startswith("Поведение соответствует")):
        fallback = _ir_summary_text(incident)
        if fallback and fallback != "Описание инцидента отсутствует.":
            parts.append(fallback)

    st.markdown("### Что произошло")
    with st.container(border=True):
        st.write(" ".join(parts))


def render_key_signals(summary: Dict[str, Any], facts: Dict[str, Any]) -> None:
    family = _ir_attack_family(summary.get("verdict"))
    rows: List[tuple] = []
    service = _ir_service_label(facts)
    proto_port = "/".join(
        x for x in [_ir_txt(facts.get("port"), ""), _ir_txt(facts.get("protocol"), "")]
        if x and x != "—"
    )

    if facts.get("is_confirmed_bot_like"):
        rows = [
            ("Источник", _ir_txt(facts.get("source"), "—")),
            ("C2/цель", _ir_txt(facts.get("target"), "—")),
            ("Порты", _ir_bot_ports_text(facts)),
            ("Окна-кандидаты", _ir_bot_metric(facts.get("candidate_windows"))),
            ("Flow-потоки", _ir_bot_metric(facts.get("total_candidate_flows"))),
            ("Медианный интервал", _ir_bot_metric(facts.get("median_interval_sec"), " сек.")),
            ("Разброс интервала", _ir_bot_metric(facts.get("interval_jitter_sec"), " сек.")),
            ("Период наблюдения", _ir_bot_metric(facts.get("span_seconds"), " сек.")),
            ("Байты", _ir_bot_metric(facts.get("total_bytes"))),
            ("Пакеты", _ir_bot_metric(facts.get("total_pkts"))),
            ("Окна подтверждения", _ir_bot_metric(facts.get("evidence_window_count"))),
            ("PCAP chunks подтверждения", _ir_bot_metric(facts.get("evidence_chunk_count"))),
        ]

        st.markdown("### Ключевые признаки")
        cols = st.columns(4)
        for idx, (label, value) in enumerate(rows):
            cols[idx % 4].metric(label, value)
        return

    unique_count = _ir_count_value(facts.get("unique_sources"))
    if unique_count is None:
        source_profile = "неизвестно"
    elif unique_count <= 1:
        source_profile = "один"
    elif unique_count < 20:
        source_profile = "малое число"
    else:
        source_profile = "множественные"

    if family in {"ddos", "dos"}:
        if family == "ddos" and unique_count is not None and unique_count > 10:
            source_value = "множественные источники"
        elif family == "dos" and unique_count is not None and unique_count > 1:
            source_value = f"{_ir_format_number(unique_count)} источников"
        else:
            source_value = _ir_txt(facts.get("source"), source_profile)
        rows = [
            ("Цель", service),
            ("Flow-потоки", _ir_format_number(facts.get("flows"))),
            ("Уникальные источники", _ir_format_number(facts.get("unique_sources"))),
            ("Доля цели", _ir_format_percent(facts.get("target_share"))),
            ("Протокол/порт", proto_port or "—"),
            ("Источник", source_value),
        ]
    elif family == "auth":
        rows = [
            ("Источник", _ir_txt(facts.get("source"), "—")),
            ("Цель", service),
            ("Попытки / Flow", _ir_format_number(facts.get("attempts"))),
            ("Уникальные исходные порты", _ir_format_number(facts.get("unique_source_ports"))),
            ("Протокол/порт", proto_port or "—"),
            ("Окна анализа / alerts", f"{_ir_format_number(facts.get('windows_count'))} / {_ir_format_number(facts.get('alerts_count'))}"),
        ]
    elif family in {"scan", "recon"}:
        rows = [
            ("Источник", _ir_txt(facts.get("source"), "—")),
            ("Цель", _ir_txt(facts.get("target"), "—")),
            ("Количество портов", _ir_format_number(facts.get("scanned_ports_count"))),
            ("Flow-потоки", _ir_format_number(facts.get("flows"))),
            ("Примеры портов", _ir_render_list_value(facts.get("example_ports"))),
            ("MITRE", _ir_txt(facts.get("mitre"), "—")),
        ]
    else:
        rows = [
            ("Направление", _ir_txt(facts.get("direction"), "—")),
            ("Flow-потоки", _ir_format_number(facts.get("flows"))),
            ("Источник", _ir_txt(facts.get("source"), "—")),
            ("Цель", service),
        ]

    rows = [(label, value) for label, value in rows if value not in [None, "", "—"]]

    st.markdown("### Ключевые признаки")
    if not rows:
        st.info("Ключевые признаки не выделены в payload.")
        return

    cols = st.columns(min(4, len(rows)))
    for idx, (label, value) in enumerate(rows):
        cols[idx % len(cols)].metric(label, value)


def render_classification_reason(summary: Dict[str, Any], facts: Dict[str, Any]) -> None:
    family = _ir_attack_family(summary.get("verdict"))
    service = _ir_service_label(facts)
    flows = _ir_format_number(facts.get("flows"))
    unique_sources = _ir_format_number(facts.get("unique_sources"))
    share = _ir_format_percent(facts.get("target_share"))
    source = _ir_txt(facts.get("source"), "")
    ports = _ir_format_number(facts.get("scanned_ports_count"))

    if facts.get("is_confirmed_bot_like"):
        direction = _ir_bot_direction(facts)
        reason_parts = [
            "ATLAS-Gen классифицировал инцидент как Bot-like / C2-like beaconing, потому что один источник повторно обращался к одному узлу назначения по TCP через устойчивый набор портов.",
            "Подтверждение сформировано не по одному окну, а по корреляции нескольких окон анализа.",
            "Отдельные окна могут выглядеть как Normal/Benign, но вместе образуют повторяющийся beaconing-паттерн.",
            "Это network-flow evidence, а не доказательство компрометации хоста.",
        ]
        if direction != "—":
            reason_parts.insert(1, f"Наблюдаемое направление: {direction}.")

        st.markdown("### Почему ATLAS-Gen так классифицировал")
        with st.container(border=True):
            st.write(" ".join(reason_parts))
        return

    if family == "ddos":
        signals = []
        if flows != "—":
            signals.append(f"{flows} flow-потоков")
        if unique_sources != "—":
            signals.append(f"{unique_sources} уникальных источников")
        if share != "—":
            signals.append(f"доля цели {share}")
        reason = (
            f"ATLAS-Gen связал событие с DDoS, потому что трафик концентрируется на одном сервисе {service}"
            + (f": {', '.join(signals)}." if signals else ".")
        )
    elif family == "dos":
        reason = (
            f"ATLAS-Gen связал событие с DoS, потому что нагрузка сконцентрирована на одном сервисе {service} "
            "и не выглядит как распределённый DDoS-профиль по доступным признакам."
        )
    elif family == "auth":
        direction = f" от {source}" if source else ""
        reason = (
            f"ATLAS-Gen связал событие с подбором учётных данных, потому что видны повторные SSH/auth-like подключения{direction} "
            f"к одной цели {service}."
        )
    elif family == "scan":
        reason = (
            "ATLAS-Gen связал событие со сканированием, потому что один источник обращается к множеству целевых портов"
            + (f" ({ports})" if ports != "—" else "")
            + " на выбранной цели."
        )
    elif family == "recon":
        reason = (
            "ATLAS-Gen связал событие с разведкой, потому что payload показывает разведывательный охват портов или сервисов "
            "перед возможными последующими действиями."
        )
    else:
        reason = "ATLAS-Gen классифицировал incident по совокупности verdict, severity, alerts, windows и PCAP evidence в payload."

    st.markdown("### Почему ATLAS-Gen так классифицировал")
    with st.container(border=True):
        st.write(reason)


def _ir_extract_technique_id(value: Any) -> str:
    text = _ir_txt(value, "")
    match = _ir_re.search(r"\bT\d{4}(?:\.\d{3})?\b", text)
    return match.group(0) if match else ""


def _ir_next_step_id(step: Dict[str, Any]) -> str:
    if not isinstance(step, dict):
        return ""
    return _ir_txt(first_present(
        step.get("technique_id"),
        step.get("short_id"),
        step.get("id"),
        step.get("technique"),
        step.get("step_id"),
    ), "")


def _ir_next_step_source_id(step: Dict[str, Any], current_technique_label: str) -> str:
    if not isinstance(step, dict):
        return _ir_extract_technique_id(current_technique_label)
    return _ir_txt(first_present(
        step.get("source_technique_id"),
        step.get("source_current_technique_id"),
        step.get("source_technique"),
        _ir_extract_technique_id(current_technique_label),
    ), "")


def _ir_is_valid_predicted_next_step(step: Dict[str, Any], current_technique_label: str) -> bool:
    step_id = _ir_next_step_id(step)
    if not step_id:
        return False

    relationship_type = _ir_txt(first_present(
        step.get("relationship_type"),
        step.get("relationship"),
        step.get("edge_type"),
        step.get("relation_type"),
    ), "").upper()

    if relationship_type == "RELATED_TECHNIQUE":
        return False

    if relationship_type and relationship_type not in {"NEXT_TECHNIQUE", "GRAPH_TRANSITION"}:
        return False

    source_id = _ir_next_step_source_id(step, current_technique_label)

    if source_id and step_id == source_id:
        return False

    # По новой логике ATLAS-Gen T1498/T1499 — смежный Impact-контекст,
    # но не predicted NEXT_TECHNIQUE. Отсекаем старые snapshot-значения.
    if source_id == "T1498" and step_id == "T1499":
        return False
    if source_id == "T1499" and step_id == "T1498":
        return False

    return True


def _ir_next_step_score(step: Dict[str, Any]) -> float:
    score = _ir_number(first_present(step.get("probability"), step.get("score"), step.get("confidence")))
    return float(score) if score is not None else 0.0


def _ir_normalize_next_step(step: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(step, dict):
        return None
    tid = _ir_txt(first_present(
        step.get("technique_id"),
        step.get("short_id"),
        step.get("id"),
        step.get("technique"),
    ), "")
    if not tid:
        return None
    score = first_present(step.get("probability"), step.get("score"))
    return {
        "technique_id": tid,
        "short_id": _ir_txt(first_present(step.get("short_id"), step.get("id"), tid), tid),
        "id": _ir_txt(first_present(step.get("id"), step.get("short_id"), tid), tid),
        "name": _ir_txt(first_present(step.get("technique_name"), step.get("name")), ""),
        "technique_name": _ir_txt(first_present(step.get("technique_name"), step.get("name")), ""),
        "probability": score,
        "score": score,
        "source": _ir_txt(step.get("source"), ""),
        "confidence": _ir_txt(step.get("confidence"), ""),
        "rationale_ru": _ir_clean_text(first_present(step.get("rationale_ru"), step.get("rationale"), "")),
        "reason": _ir_clean_text(first_present(step.get("reason"), "graph_transition")),

        # Важно: не теряем тип связи и source technique.
        # Иначе RELATED_TECHNIQUE может случайно попасть в predicted NEXT.
        "relationship_type": _ir_txt(first_present(
            step.get("relationship_type"),
            step.get("relationship"),
            step.get("edge_type"),
            step.get("relation_type"),
        ), ""),
        "source_technique_id": _ir_txt(first_present(
            step.get("source_technique_id"),
            step.get("source_current_technique_id"),
            step.get("source_technique"),
        ), ""),
    }


def _ir_add_next_step_candidates(candidates: List[Any], container: Any) -> None:
    if not isinstance(container, dict):
        return
    candidates.extend([container.get("predicted_next_steps"), container.get("next_steps")])
    for key in ["mitre", "mitre_context", "source_payload", "payload", "narrative_payload"]:
        nested = container.get(key)
        if isinstance(nested, dict):
            candidates.extend([nested.get("predicted_next_steps"), nested.get("next_steps")])
            nested_mitre = nested.get("mitre")
            if isinstance(nested_mitre, dict):
                candidates.extend([nested_mitre.get("predicted_next_steps"), nested_mitre.get("next_steps")])


def _collect_predicted_next_steps_for_incident(
    detail: Dict[str, Any],
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    pcap_chunks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    current_technique_label = _ir_get_technique(incident)

    candidates: List[Any] = []
    _ir_add_next_step_candidates(candidates, detail)
    _ir_add_next_step_candidates(candidates, incident)
    for item in alerts + windows + pcap_chunks:
        _ir_add_next_step_candidates(candidates, item)

    by_id: Dict[str, Dict[str, Any]] = {}
    for candidate in candidates:
        items = candidate if isinstance(candidate, list) else [candidate]
        for item in items:
            normalized = _ir_normalize_next_step(item) if isinstance(item, dict) else None
            if not normalized:
                continue

            if not _ir_is_valid_predicted_next_step(normalized, current_technique_label):
                continue

            key = normalized["technique_id"] or normalized["short_id"] or normalized["id"]
            current = by_id.get(key)
            if current is None or _ir_next_step_score(normalized) > _ir_next_step_score(current):
                by_id[key] = normalized

    return sorted(by_id.values(), key=_ir_next_step_score, reverse=True)[:5]

def _ir_related_technique_id(item: Dict[str, Any]) -> str:
    if not isinstance(item, dict):
        return ""
    return _ir_txt(first_present(
        item.get("technique_id"),
        item.get("short_id"),
        item.get("id"),
        item.get("technique"),
        item.get("related_id"),
    ), "")


def _ir_normalize_related_technique(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(item, dict):
        return None

    tid = _ir_related_technique_id(item)
    if not tid:
        return None

    name = _ir_txt(first_present(
        item.get("technique_name"),
        item.get("name"),
        item.get("related_name"),
    ), "")

    return {
        "technique_id": tid,
        "short_id": _ir_txt(first_present(item.get("short_id"), tid), tid),
        "id": _ir_txt(first_present(item.get("id"), tid), tid),
        "name": name,
        "technique_name": name,
        "relation": _ir_txt(item.get("relation"), ""),
        "confidence": _ir_txt(item.get("confidence"), ""),
        "rationale_ru": _ir_clean_text(first_present(item.get("rationale_ru"), item.get("rationale"), "")),
        "reason": _ir_clean_text(first_present(item.get("reason"), "related_context")),
        "relationship_type": "RELATED_TECHNIQUE",
        "source_technique_id": _ir_txt(item.get("source_technique_id"), ""),
        "tactics": item.get("tactics") if isinstance(item.get("tactics"), list) else [],
    }


def _ir_add_related_candidates(candidates: List[Any], container: Any) -> None:
    if not isinstance(container, dict):
        return

    candidates.extend([
        container.get("related_techniques"),
        container.get("related_mitre"),
        container.get("related_context"),
    ])

    relationship_type = _ir_txt(first_present(
        container.get("relationship_type"),
        container.get("relationship"),
        container.get("edge_type"),
        container.get("relation_type"),
    ), "").upper()

    if relationship_type == "RELATED_TECHNIQUE":
        candidates.append(container)

    for key in ["mitre", "mitre_context", "source_payload", "payload", "narrative_payload"]:
        nested = container.get(key)
        if isinstance(nested, dict):
            candidates.extend([
                nested.get("related_techniques"),
                nested.get("related_mitre"),
                nested.get("related_context"),
            ])

            nested_mitre = nested.get("mitre")
            if isinstance(nested_mitre, dict):
                candidates.extend([
                    nested_mitre.get("related_techniques"),
                    nested_mitre.get("related_mitre"),
                    nested_mitre.get("related_context"),
                ])


def _collect_related_techniques_for_incident(
    detail: Dict[str, Any],
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    pcap_chunks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    candidates: List[Any] = []

    _ir_add_related_candidates(candidates, detail)
    _ir_add_related_candidates(candidates, incident)

    for item in alerts + windows + pcap_chunks:
        _ir_add_related_candidates(candidates, item)

    by_id: Dict[str, Dict[str, Any]] = {}

    for candidate in candidates:
        items = candidate if isinstance(candidate, list) else [candidate]

        for item in items:
            normalized = _ir_normalize_related_technique(item) if isinstance(item, dict) else None
            if not normalized:
                continue

            key = normalized["technique_id"] or normalized["short_id"] or normalized["id"]
            if not key:
                continue

            by_id.setdefault(key, normalized)

    return list(by_id.values())[:5]


def _ir_related_precheck(item: Dict[str, Any], facts: Optional[Dict[str, Any]] = None) -> str:
    tid = _ir_txt(item.get("technique_id"), "").upper()
    service = _ir_service_label(facts or {}) if facts else "целевого сервиса"

    if tid.startswith("T1499"):
        return (
            f"Проверить, не появляются ли признаки давления на конкретный endpoint/service: "
            f"доступность {service}, ошибки приложения, timeout/reset и лимиты подключений."
        )

    if tid.startswith("T1498"):
        return (
            "Проверить, не появляются ли признаки сетевого отказа в обслуживании: "
            "рост PPS/flow rate, множество источников, перегрузка канала и данные firewall/upstream."
        )

    if tid.startswith("T1078"):
        return (
            "Проверить события входа, новые сессии и легитимность источника; "
            "не утверждать успешный вход без auth logs."
        )

    if tid.startswith("T1110"):
        return "Проверить последующие SSH/auth-попытки только если они есть в alerts/windows/auth logs."

    if tid.startswith("T1046") or tid.startswith("T1595"):
        return "Проверить новые обращения к портам и сервисам после текущего окна анализа."

    if tid.startswith("T1190"):
        return "Проверить попытки подключения или эксплуатации найденных открытых сервисов."

    if tid.startswith("T1133"):
        return (
            "Проверить правила доступа к удалённым сервисам и связанные события аутентификации; "
            "не утверждать внешний доступ без evidence."
        )

    return "Проверить, не появляются ли признаки смежного сценария в новых alerts/windows/PCAP evidence."



def _ir_next_step_soc_meaning(step: Dict[str, Any]) -> str:
    rationale = _ir_txt(step.get("rationale_ru"), "")
    if rationale:
        return rationale
    tid = _ir_txt(step.get("technique_id"), "").upper()
    if tid.startswith("T1499"):
        return "Возможный переход от сетевого flood к давлению на конкретный сервис или приложение."
    if tid.startswith("T1498"):
        return "Возможное усиление impact-профиля на уровне сетевого отказа в обслуживании."
    if tid.startswith("T1078"):
        return "Возможная проверяемая гипотеза о попытке использования действительных учётных данных."
    if tid.startswith("T1087"):
        return "Возможная разведка учётных записей после authentication-like активности."
    if tid.startswith("T1021"):
        return "Возможная проверка удалённых сервисов после получения доступа."
    if tid.startswith("T1190"):
        return "Возможная попытка эксплуатации найденного открытого сервиса."
    if tid.startswith("T1046") or tid.startswith("T1595"):
        return "Возможное расширение разведки сервисов и портов."
    return "Возможное развитие из Neo4j NEXT_TECHNIQUE graph; требуется ручная проверка."


def _ir_next_step_precheck(step: Dict[str, Any], facts: Optional[Dict[str, Any]] = None) -> str:
    tid = _ir_txt(step.get("technique_id"), "").upper()
    service = _ir_service_label(facts or {}) if facts else "целевого сервиса"

    if tid.startswith("T1499"):
        return f"Проверить доступность {service}, timeout/reset, лимиты подключений и ошибки приложения."

    if tid.startswith("T1498"):
        return "Проверить PPS/flow rate, upstream filtering, rate limiting и признаки spoofed/random-source traffic."

    if tid.startswith("T1078"):
        return "Проверить события входа, новые сессии и легитимность учётной записи; не утверждать успешный вход без auth logs."

    if tid.startswith("T1087"):
        return "Проверить обращения к account/user enumeration и журналы аутентификации по данным мониторинга."

    if tid.startswith("T1021"):
        return "Проверить новые подключения к удалённым сервисам после текущего incident snapshot."

    if tid.startswith("T1190"):
        return "Проверить попытки подключения или эксплуатации найденных открытых сервисов."

    if tid.startswith("T1046") or tid.startswith("T1595"):
        return "Проверить новые обращения к портам и сервисам после текущего окна анализа."

    if tid.startswith("T1133"):
        return "Проверить правила доступа к удалённым сервисам и связанные события аутентификации; не утверждать внешний доступ без evidence."

    if tid.startswith("T1110"):
        return "Проверить последующие SSH/auth-попытки только если они есть в alerts/windows/auth logs."

    return "Проверить данные по указанной технике и сопоставить с alerts/windows/PCAP evidence."

def render_mitre_development(
    detail: Dict[str, Any],
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    pcap_chunks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    st.markdown("### MITRE ATT&CK")

    if _ir_is_confirmed_bot_like(incident):
        with st.container(border=True):
            st.info(
                "Для Bot-like / C2-like beaconing в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена. "
                "Событие отображается как сетевой C2-like паттерн без утверждения о компрометации."
            )
        return []

    technique = _ir_get_technique(incident)
    steps = _collect_predicted_next_steps_for_incident(detail, incident, alerts, windows, pcap_chunks)
    related = _collect_related_techniques_for_incident(detail, incident, alerts, windows, pcap_chunks)

    with st.container(border=True):
        st.markdown("#### Текущая техника")
        st.markdown(f"**{_ir_txt(technique, '—')}**")

        if steps:
            st.markdown("#### Возможное развитие по графу")

            for idx, step in enumerate(steps, start=1):
                tid = first_present(step.get("technique_id"), step.get("short_id"), step.get("id"), "—")
                name = first_present(step.get("technique_name"), step.get("name"), "—")
                score = first_present(step.get("probability"), step.get("score"))
                score_text = _ir_format_percent(score) if _ir_number(score) is not None else "—"

                with st.container(border=True):
                    st.markdown(f"**{idx}. {tid} — {name}**")
                    if score_text != "—":
                        st.caption(f"Вероятность по графу: **{score_text}**")

                    st.markdown("**Что проверить заранее:**")
                    st.write(_ir_next_step_precheck(step, facts=None))

        if related:
            st.markdown("#### Смежный MITRE-контекст")

            for idx, item in enumerate(related, start=1):
                tid = first_present(item.get("technique_id"), item.get("short_id"), item.get("id"), "—")
                name = first_present(item.get("technique_name"), item.get("name"), "—")

                with st.container(border=True):
                    st.markdown(f"**{idx}. {tid} — {name}**")
                    st.markdown("**Что дополнительно контролировать:**")
                    st.write(_ir_related_precheck(item))

    return steps


def render_response_actions(
    summary: Dict[str, Any],
    facts: Dict[str, Any],
    predicted_next_steps: Optional[List[Dict[str, Any]]] = None,
    related_techniques: Optional[List[Dict[str, Any]]] = None,
) -> None:
    st.markdown("### Реагирование")
    family = _ir_attack_family(summary.get("verdict"))
    service = _ir_service_label(facts)
    source = _ir_txt(facts.get("source"), "")
    unique_count = _ir_count_value(facts.get("unique_sources"))

    if facts.get("is_confirmed_bot_like"):
        actions = [
            "Проверить процесс-источник на endpoint.",
            "Проверить логи endpoint, firewall/proxy и сетевых средств контроля.",
            "Проверить легитимность назначения / C2-цели.",
            "Сопоставить повторяющиеся соединения по времени, портам и направлению.",
            "Сохранить PCAP/evidence ZIP для дальнейшей проверки.",
            "Не изолировать хост автоматически; изоляция только при подтверждении host evidence.",
        ]
    elif family == "ddos":
        actions = [
            f"Проверить доступность сервиса {service}." if service != "—" else "Проверить доступность затронутого сервиса.",
            "Проверить firewall, upstream filtering и rate limiting.",
            "Проверить PPS/flow rate и признаки перегрузки сервиса.",
            "Если источников много, не ограничиваться блокировкой одного IP; проверить spoofed/random-source traffic." if unique_count is None or unique_count > 1 else "Проверить, не скрывается ли распределённый трафик за агрегированным источником.",
            "Сохранить PCAP evidence для подтверждения характера flood-трафика.",
        ]
    elif family == "dos":
        actions = [
            f"Проверить доступность сервиса {service}." if service != "—" else "Проверить доступность затронутого сервиса.",
            "Проверить количество соединений к целевому сервису и лимиты подключений.",
            "Проверить логи приложения/сервиса.",
            f"Если источник {source} нелегитимный — ограничить его на firewall/WAF или уровне сервиса." if source else "Если источник один и нелегитимный — ограничить его на firewall/WAF или уровне сервиса.",
            "Сохранить PCAP evidence.",
        ]
    elif family == "auth":
        actions = [
            f"Проверить SSH/OpenSSH/auth logs по цели {service}." if service != "—" else "Проверить SSH/OpenSSH/auth logs по цели.",
            "Проверить успешность входа только по auth logs, без вывода результата по flow/PCAP.",
            f"Проверить легитимность источника {source}." if source else "Проверить легитимность источника.",
            "Проверить целевую учётную запись и связать её с реальной схемой доступа.",
            "При неподтверждённой легитимности рассмотреть rate limiting для SSH/22, key-only auth или другие утверждённые SSH access controls.",
        ]
    elif family in {"scan", "recon"}:
        actions = [
            f"Проверить, является ли источник {source} легитимным сканером." if source else "Проверить, является ли источник легитимным сканером.",
            "Проверить список портов и затронутые сервисы.",
            "При нелегитимности ограничить источник на firewall.",
            "Проверить, были ли после сканирования попытки подключения/эксплуатации.",
        ]
    else:
        actions = [
            "Проверить target/source по evidence.",
            "Сверить alerts/windows/PCAP.",
            "Сохранить evidence.",
            "Не выполнять блокировки без подтверждения.",
        ]

    with st.container(border=True):
        for item in dict.fromkeys(actions):
            st.markdown(f"- {item}")

        steps = predicted_next_steps or []
        if steps:
            st.markdown("#### Превентивные проверки по возможному развитию")
            for step in steps:
                tid = first_present(step.get("technique_id"), step.get("short_id"), step.get("id"), "—")
                name = first_present(step.get("technique_name"), step.get("name"), "—")
                score = first_present(step.get("probability"), step.get("score"))
                score_text = _ir_format_percent(score) if _ir_number(score) is not None else _ir_txt(score, "—")
                st.markdown(
                    f"- **{tid} — {name}**. "
                    f"Вероятность по графу: {score_text}. "
                    f"{_ir_next_step_precheck(step, facts)} "
                    "Ограничения применять только после подтверждения по evidence."
                )




def _ir_unwrap_llm_report(report_payload: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(report_payload, dict):
        return {}
    for key in ["report", "llm_report", "data", "result"]:
        nested = report_payload.get(key)
        if isinstance(nested, dict) and (
            nested.get("executive_summary_ru")
            or nested.get("llm_notes_ru")
            or nested.get("source_payload")
        ):
            return nested
    return report_payload


def _ir_llm_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return "\n".join(str(x).strip() for x in value if str(x).strip())
    if isinstance(value, dict):
        return "\n".join(f"{k}: {v}" for k, v in value.items() if v not in [None, ""])
    return str(value).strip()


_IR_LLM_SKIP_HEADERS = (
    "mitre",
    "mitre att&ck",
    "рекомендации",
    "реагирование",
    "технические детали",
    "raw",
    "export",
    "top threats",
    "next steps",
    "затронутые сервисы",
    "сводка llm",
    "кратко",
    "pcap evidence",
    "alerts",
    "windows",
    "ограничения",
)


def _ir_clean_llm_line(line: str) -> str:
    text = _ir_clean_text(line)
    text = text.strip().strip("|").strip()
    text = _ir_re.sub(r"^\s{0,3}#{1,6}\s*", "", text)
    text = _ir_re.sub(r"^\s*[-*]\s+", "", text)
    text = _ir_re.sub(r"^\s*\d+[\.)]\s*", "", text)
    text = text.replace("Открыть вкладку PCAP Evidence", "Проверить PCAP evidence в технических деталях")
    return text.strip()


def _ir_compact_llm_text(value: Any, *, max_lines: int = 4, max_chars: int = 900) -> str:
    raw = _ir_llm_text(value)
    if not raw:
        return ""

    if "Дополнительные LLM-заметки:" in raw:
        raw = raw.split("Дополнительные LLM-заметки:", 1)[0]

    raw = _ir_re.sub(r"\s+(\d+[\.)]\s+)", r"\n\1", raw.replace("\r", "\n"))

    lines: List[str] = []
    for line in raw.split("\n"):
        clean = _ir_clean_llm_line(line)
        if not clean:
            continue
        low = clean.lower().strip(":")
        if clean.startswith("|") or set(clean) <= {"-", "|", " "}:
            continue
        if any(low.startswith(header) for header in _IR_LLM_SKIP_HEADERS):
            continue
        if len(clean) > 500:
            clean = _ir_short(clean, 420, 40)
        lines.append(clean)
        if len(lines) >= max_lines:
            break

    text = "\n".join(dict.fromkeys(lines)).strip()
    if len(text) > max_chars:
        text = text[:max_chars].rsplit(" ", 1)[0].strip() + "..."
    return text


def _ir_extract_llm_section(text: Any, names: List[str], *, max_lines: int = 3) -> str:
    raw = _ir_llm_text(text)
    if not raw:
        return ""
    raw = _ir_re.sub(r"\s+(\d+[\.)]\s+)", r"\n\1", raw.replace("\r", "\n"))

    wanted = {name.lower().strip(":") for name in names}
    collected: List[str] = []
    active = False

    for line in raw.split("\n"):
        clean = _ir_clean_llm_line(line)
        if not clean:
            continue
        marker = clean.split(":", 1)[0].lower().strip()
        if marker in wanted:
            active = True
            tail = clean.split(":", 1)[1].strip() if ":" in clean else ""
            if tail:
                collected.append(tail)
            continue
        if ":" in clean and len(clean.split(":", 1)[0]) <= 28 and active:
            break
        if active:
            collected.append(clean)
            if len(collected) >= max_lines:
                break

    return "\n".join(dict.fromkeys(collected)).strip()


def _ir_render_compact_text_section(title: str, text: str) -> None:
    compact = _ir_compact_llm_text(text)
    if not compact:
        return
    st.markdown(f"#### {title}")
    for line in compact.split("\n"):
        if line:
            st.write(line)


def _ir_llm_is_confirmed_bot_evidence(evidence: Any) -> bool:
    if not isinstance(evidence, dict):
        return False
    return (
        str(evidence.get("pattern_type") or "").strip() == "confirmed_bot_like_beaconing"
        and str(evidence.get("detection_stage") or "").strip().lower() == "confirmed"
    )


def _ir_llm_bot_evidence(report: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(report, dict):
        return {}
    source_payload = report.get("source_payload")
    if not isinstance(source_payload, dict):
        return {}
    evidence = source_payload.get("bot_like_beaconing_evidence")
    return evidence if _ir_llm_is_confirmed_bot_evidence(evidence) else {}


def _ir_llm_bot_metric(value: Any, suffix: str = "") -> str:
    if value in [None, ""]:
        return "—"
    if isinstance(value, float):
        text = str(int(value)) if value.is_integer() else f"{value:.3f}".rstrip("0").rstrip(".")
    else:
        text = str(value).strip()
    if not text:
        return "—"
    return f"{text}{suffix}"


def _ir_llm_bot_list(value: Any) -> List[Any]:
    if value in [None, ""]:
        return []
    parsed = value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = [part for part in _ir_re.split(r"[\s,;]+", text) if part]
    if isinstance(parsed, list):
        return [item for item in parsed if item not in [None, ""]]
    return [parsed]


def _ir_llm_bot_ports_text(evidence: Dict[str, Any]) -> str:
    ports_text = str(evidence.get("ports_text") or "").strip()
    if ports_text:
        return ports_text

    ports = _ir_llm_bot_list(first_present(evidence.get("dst_ports"), evidence.get("ports")))
    if not ports:
        return "—"

    protocol = str(evidence.get("protocol") or "").strip().upper()
    suffix = f"/{protocol}" if protocol in {"TCP", "UDP"} else ""
    return ", ".join(f"{port}{suffix}" for port in ports)


def _ir_render_llm_bot_evidence_block(evidence: Dict[str, Any]) -> None:
    if not _ir_llm_is_confirmed_bot_evidence(evidence):
        return

    src_ip = _ir_llm_bot_metric(evidence.get("src_ip"))
    dst_ip = _ir_llm_bot_metric(evidence.get("dst_ip"))
    protocol = _ir_llm_bot_metric(evidence.get("protocol"))
    direction = f"{src_ip} → {dst_ip} / {protocol}"
    ports = _ir_llm_bot_ports_text(evidence)
    candidate_windows = _ir_llm_bot_metric(evidence.get("candidate_windows"))
    flows = _ir_llm_bot_metric(evidence.get("total_candidate_flows"))
    median_interval = _ir_llm_bot_metric(evidence.get("median_interval_sec"))
    interval_jitter = _ir_llm_bot_metric(evidence.get("interval_jitter_sec"))
    span_seconds = _ir_llm_bot_metric(evidence.get("span_seconds"))

    st.markdown("#### Ключевые факты evidence")
    st.markdown(
        "\n".join([
            f"- Направление: {direction}",
            f"- Порты: {ports}",
            f"- Подтверждение: {candidate_windows} окон-кандидатов, {flows} flow-потоков",
            f"- Интервал: медиана {median_interval} сек., разброс {interval_jitter} сек.",
            f"- Период наблюдения: {span_seconds} сек.",
        ])
    )
    

    st.write(
        "MITRE ATT&CK: для Bot-like / C2-like beaconing в текущей версии ATLAS-Gen техника не назначена. "
        "Событие отображается как сетевой C2-like паттерн без утверждения о компрометации."
    )


def render_compact_incident_llm_report(report_payload: Dict[str, Any]) -> None:
    report = _ir_unwrap_llm_report(report_payload)
    if not report:
        return
    bot_evidence = _ir_llm_bot_evidence(report)

    notes = _ir_llm_text(first_present(
        report.get("plain_language_interpretation_ru"),
        report.get("llm_notes_ru"),
        report.get("llm_additional_notes_ru"),
    ))
    interpretation = first_present(
        _ir_extract_llm_section(notes, ["Краткая интерпретация", "Наблюдение"], max_lines=3),
        _ir_compact_llm_text(notes, max_lines=3, max_chars=700),
        _ir_compact_llm_text(report.get("executive_summary_ru"), max_lines=3, max_chars=700),
    )
    risk = _ir_extract_llm_section(notes, ["Риск"], max_lines=2)
    recommendations = first_present(
        _ir_extract_llm_section(notes, ["Реагирование", "Рекомендации"], max_lines=4),
        _ir_compact_llm_text(first_present(
            report.get("recommended_actions_ru"),
            report.get("recommendations_ru"),
            report.get("recommendation_text_ru"),
        ), max_lines=4, max_chars=700),
    )
    checks = first_present(
        _ir_extract_llm_section(notes, ["Проверка", "Что проверить"], max_lines=4),
        _ir_compact_llm_text(first_present(
            report.get("manual_validation_points_ru"),
            report.get("manual_validation_plan_ru"),
        ), max_lines=4, max_chars=700),
    )

    preventive = _ir_extract_llm_section(
        notes,
        ["Превентивные проверки по возможному развитию", "Превентивные проверки"],
        max_lines=4,
    )

    if not any([interpretation, risk, recommendations, checks, preventive]):
        raw_fallback = _ir_compact_llm_text(report.get("raw_text"), max_lines=4, max_chars=700)
        if raw_fallback:
            interpretation = raw_fallback

    if not any([interpretation, risk, recommendations, checks, preventive]):
        st.info("SOC-отчёт сформирован, но компактных аналитических полей для отображения нет.")
        return

    with st.container(border=True):
        _ir_render_compact_text_section("Краткая интерпретация", interpretation)
        _ir_render_llm_bot_evidence_block(bot_evidence)
        _ir_render_compact_text_section("Риск", risk)
        _ir_render_compact_text_section("Рекомендации по реагированию", recommendations)
        _ir_render_compact_text_section("Что проверить", checks)
        _ir_render_compact_text_section("Превентивные проверки по возможному развитию", preventive)


def render_llm_incident_report_block(
    incident_id: str,
    session_id: str,
    summary: Dict[str, Any],
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
) -> None:
    st.markdown("### SOC-отчёт по инциденту")

    report_key = f"incident_llm_report::{incident_id}"
    col_make_report, col_clear_report = st.columns(2)

    with col_make_report:
        if st.button("Сформировать SOC-отчёт", key=f"make_llm_report_{incident_id}", width="stretch"):
            with st.spinner("Формирую SOC-отчёт по incident_id..."):
                report_payload = api_post(
                    f"/live/incident_llm_report/{incident_id}",
                    payload={"session_id": session_id, "use_llm": True, "timeout": 120},
                    timeout=180,
                )

            if report_payload.get("status") == "error" or report_payload.get("ok") is False:
                st.error(f"Не удалось сформировать LLM-отчёт: {report_payload.get('error') or report_payload.get('detail') or report_payload}")
            else:
                st.session_state[report_key] = report_payload
                st.success("SOC-отчёт сформирован.")
                _atlas_rerun()

    with col_clear_report:
        clear_disabled = report_key not in st.session_state
        if st.button("Очистить отчёт", key=f"clear_llm_report_{incident_id}", disabled=clear_disabled, width="stretch"):
            st.session_state.pop(report_key, None)
            st.success("SOC-отчёт очищен из текущего интерфейса.")
            _atlas_rerun()

    report_payload = st.session_state.get(report_key)
    if isinstance(report_payload, dict) and report_payload:
        render_compact_incident_llm_report(report_payload)
    else:
        st.info("Нажми «Сформировать SOC-отчёт», чтобы получить SOC-анализ именно по этому incident_id.")


def render_technical_evidence_expander(
    *,
    session_id: str,
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    chunks: List[Dict[str, Any]],
    rollups: List[Dict[str, Any]],
) -> None:
    with st.expander("Технические детали / raw evidence", expanded=False):
        if session_id:
            st.link_button(
                "Скачать evidence ZIP по сессии",
                f"{API_BASE}/live/export_evidence_zip/{session_id}",
                width="stretch",
            )
            st.caption(
                "ZIP формируется по session_id и может включать evidence других incident из этой же live-сессии."
            )

        st.markdown("#### Оповещения")
        if alerts:
            st.dataframe(
                _ir_to_df(alerts, ["created_at", "severity", "category", "title", "summary", "alert_id", "target_key"]),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("Оповещения для incident_id не найдены.")

        st.markdown("#### Окна анализа")
        if windows:
            st.dataframe(
                _ir_to_df(windows, ["started_at", "ended_at", "final_file_verdict", "risk_level", "flow_count", "model_ready_flow_count", "window_id"]),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("Окна анализа для incident_id не найдены.")

        st.markdown("#### PCAP evidence")
        if chunks:
            st.dataframe(
                _ir_to_df(chunks, ["filename", "retention_class", "final_file_verdict", "risk_level", "file_exists", "deleted_at", "chunk_id", "path", "chunk_path"]),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("PCAP evidence для incident_id не найден.")

        st.markdown("#### Минутная динамика")
        if rollups:
            st.dataframe(
                _ir_to_df(
                    rollups,
                    [
                        "bucket_start",
                        "bucket_end",
                        "attack_type",
                        "severity",
                        "window_count",
                        "alert_count",
                        "chunk_count",
                        "flow_count_total",
                        "model_ready_total",
                        "summary",
                        "rollup_id",
                    ],
                ),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("Минутная динамика для incident_id не найдена.")


st.title("Расследование инцидента")

initial_incident_id = get_initial_incident_id().strip()

incident_id = st.text_input(
    "Incident ID",
    value=initial_incident_id,
    placeholder="Вставь incident_id вручную или открой инцидент через SOC Incident Inbox",
).strip()

if not incident_id:
    st.warning("Выбери incident через SOC Incident Inbox или вставь incident_id вручную.")
    st.stop()

detail = _load_incident_detail(incident_id)

if not _payload_ok(detail):
    st.error("Не удалось загрузить данные incident. Проверь backend и повтори обновление.")
    _atlas_dev_json("Developer diagnostics: incident detail error", detail)
    st.stop()

incident = extract_incident(detail)

if not incident:
    st.error("Backend вернул ответ, но объект incident не найден.")
    _atlas_dev_json("Developer diagnostics: incident detail without incident object", detail)
    st.stop()

summary = incident_summary_row(incident)
session_id = str(summary.get("session_id") or incident_value(incident, "session_id") or "").strip()

alerts = _list_from_payload(detail, "alerts")
windows = _list_from_payload(detail, "windows")
chunks = _list_from_payload(detail, "pcap_chunks", "chunks", "evidence_chunks", "evidence")

if not alerts and session_id:
    all_alerts = _fetch_session_items(session_id, "alerts")
    alerts = filter_by_incident_links(
        all_alerts,
        incident_id=incident_id,
        window_ids=[],
        alert_ids=[],
    ) or [a for a in all_alerts if str(a.get("incident_id") or "") == incident_id]

if not windows and session_id:
    all_windows = _fetch_session_items(session_id, "windows")
    windows = filter_by_incident_links(
        all_windows,
        incident_id=incident_id,
        window_ids=[],
        alert_ids=[],
    ) or [w for w in all_windows if str(w.get("incident_id") or "") == incident_id]

if not chunks:
    # First try direct incident-specific endpoints, if they exist.
    for path in [
        f"/live/incidents/{incident_id}/pcap_chunks",
        f"/live/incidents/{incident_id}/evidence",
        f"/live/pcap_chunks/{incident_id}",
    ]:
        payload = api_get(path, timeout=90)
        items = normalize_items(payload)
        if items:
            chunks = items
            break

if not chunks and session_id:
    # Fallback: pull all registered PCAP chunks for the session and link them
    # to this incident by window_ids / alert_ids / incident_ids.
    incident_window_ids = parse_list(incident.get("window_ids"))
    incident_alert_ids = parse_list(incident.get("alert_ids"))

    if not incident_window_ids and windows:
        incident_window_ids = [
            w.get("window_id")
            for w in windows
            if isinstance(w, dict) and w.get("window_id")
        ]

    if not incident_alert_ids and alerts:
        incident_alert_ids = [
            a.get("alert_id")
            for a in alerts
            if isinstance(a, dict) and a.get("alert_id")
        ]

    all_chunks = _fetch_session_items(session_id, "pcap_chunks")

    chunks = filter_by_incident_links(
        all_chunks,
        incident_id=incident_id,
        window_ids=incident_window_ids,
        alert_ids=incident_alert_ids,
    )

# If chunk list is still unavailable, use count fields from incident/detail as display fallback.
pcap_evidence_count = first_present(
    len(chunks) if chunks else None,
    incident_value(incident, "pcap_evidence_count"),
    incident_value(incident, "pcap_evidence_chunks"),
    incident_value(incident, "evidence_chunk_count"),
    incident_value(incident, "pcap_chunks_count"),
    detail.get("pcap_evidence_count") if isinstance(detail, dict) else None,
    detail.get("pcap_evidence_chunks") if isinstance(detail, dict) else None,
    detail.get("evidence_chunk_count") if isinstance(detail, dict) else None,
    0,
)

try:
    pcap_evidence_count = int(pcap_evidence_count)
except Exception:
    pcap_evidence_count = len(chunks) if chunks else 0

rollups = _load_incident_rollups(incident_id, session_id, limit=200)

facts = _ir_collect_facts(detail, incident, alerts, windows, rollups)
row = render_header(incident_id, incident, facts=facts)

render_what_happened(incident, summary, facts)
render_key_signals(summary, facts)
render_classification_reason(summary, facts)
predicted_next_steps = render_mitre_development(detail, incident, alerts, windows, chunks)
related_techniques = _collect_related_techniques_for_incident(detail, incident, alerts, windows, chunks)
render_response_actions(
    summary,
    facts,
    predicted_next_steps,
    related_techniques=related_techniques,
)
render_llm_incident_report_block(
    incident_id=incident_id,
    session_id=session_id,
    summary=summary,
    incident=incident,
    alerts=alerts,
    windows=windows,
)
render_technical_evidence_expander(
    session_id=session_id,
    alerts=alerts,
    windows=windows,
    chunks=chunks,
    rollups=rollups,
)

if _atlas_frontend_debug_enabled():
    _atlas_dev_json("Developer diagnostics: incident detail raw JSON", detail)
