import json
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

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

from time_display_utils import compact_kz_time, parse_utc_datetime


DEFAULT_API_BASE = os.getenv("ATLAS_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


def _get_api_base() -> str:
    return str(st.session_state.get("api_base") or DEFAULT_API_BASE).rstrip("/")


st.set_page_config(
    page_title="ATLAS-Gen | Центр SOC-инцидентов",
    page_icon="🛡️",
    layout="wide",
)


def api_get(path: str, timeout: int = 20) -> Dict[str, Any]:
    url = f"{_get_api_base()}{path}"
    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if isinstance(data, dict):
            return data
        return {"items": data}
    except Exception as exc:
        return {
            "ok": False,
            "status": "error",
            "url": url,
            "error": str(exc),
        }


def normalize_items(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]

    if not isinstance(payload, dict):
        return []

    for key in ["items", "incidents", "data", "results"]:
        value = payload.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]

    if payload.get("incident_id"):
        return [payload]

    return []


def first_present(*values: Any, default: Any = None) -> Any:
    for value in values:
        if value not in [None, "", [], {}]:
            return value
    return default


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
            return [parsed]
        except Exception:
            return [text]

    return []


def incident_value(incident: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in incident and incident.get(key) not in [None, "", [], {}]:
            return incident.get(key)

    payload = incident.get("payload")
    if isinstance(payload, dict):
        for key in keys:
            if key in payload and payload.get(key) not in [None, "", [], {}]:
                return payload.get(key)

    return None


def compact_time(value: Any) -> str:
    return compact_kz_time(value)

def parse_dt(value: Any):
    return parse_utc_datetime(value)

def normalize_status(value: Any) -> str:
    text = str(value or "unknown").strip()
    low = text.lower()

    if low in {"open", "active", "running"} or "cooldown" in low:
        return "open"
    if low in {"closed", "resolved", "done"}:
        return "closed"

    return text


def status_label(value: Any) -> str:
    status = normalize_status(value).lower()

    if status == "open":
        return "Открыт"
    if status == "closed":
        return "Закрыт"

    return "Не определён"


def normalize_severity(value: Any) -> str:
    text = str(value or "unknown").strip()
    low = text.lower()

    if not text or low in {"unknown", "none", "null", "n/a", "-"}:
        return "Не определена"

    if "high" in low or "выс" in low:
        return "Высокий"
    if "medium" in low or "сред" in low:
        return "Средний"
    if "low" in low or "низ" in low:
        return "Низкий"

    return text if text else "Не определена"


def severity_rank(value: Any) -> int:
    sev = normalize_severity(value).lower()

    if "выс" in sev or "high" in sev:
        return 3
    if "сред" in sev or "medium" in sev:
        return 2
    if "низ" in sev or "low" in sev:
        return 1

    return 0


def attack_label(value: Any) -> str:
    text = str(value or "unknown").strip()

    mapping = {
        "DDoS": "DDoS",
        "DoS": "DoS",
        "scanning": "Scanning",
        "Reconnaissance": "Reconnaissance",
        "password": "Password",
        "Brute Force": "Brute Force",
        "Bot": "Bot",
        "Benign": "Benign",
    }

    return mapping.get(text, text)


def protocol_label(value: Any) -> str:
    try:
        number = int(float(value))
    except Exception:
        return str(value or "—")

    if number == 6:
        return "TCP"
    if number == 17:
        return "UDP"
    if number == 1:
        return "ICMP"

    return str(number)


def _inbox_first_present(*values: Any, default: Any = None) -> Any:
    for value in values:
        if value not in [None, "", [], {}]:
            return value
    return default


def _inbox_value(item: Dict[str, Any], *keys: str) -> Any:
    if not isinstance(item, dict):
        return None

    for key in keys:
        value = item.get(key)
        if value not in [None, "", [], {}]:
            return value

    payload = item.get("payload")
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if value not in [None, "", [], {}]:
                return value

    raw = item.get("_raw")
    if isinstance(raw, dict):
        for key in keys:
            value = incident_value(raw, key)
            if value not in [None, "", [], {}]:
                return value

    return None


def _inbox_proto_label(value: Any) -> str:
    return protocol_label(value)


def _inbox_count_value(value: Any) -> Optional[int]:
    if value in [None, "", [], {}]:
        return None
    if isinstance(value, list):
        return len(value)
    try:
        return int(float(value))
    except Exception:
        return None


def _inbox_ports_label(value: Any) -> str:
    count = _inbox_count_value(value)
    if count is None:
        return ""
    if count == 1:
        return "1 порт"
    return f"{count} портов"


def _inbox_parse_target_key(target_key: Any) -> Dict[str, str]:
    text = str(target_key or "").strip()
    result = {"kind": "", "source": "", "target": "", "port": "", "protocol": ""}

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
            "source": auth.group("src"),
            "target": auth.group("dst"),
            "port": auth.group("port"),
            "protocol": _inbox_proto_label(auth.group("proto")),
        })
        return result

    scan = re.match(r"^(?:scan|scanning):(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<proto>[^:]+)$", text, re.IGNORECASE)
    if scan:
        result.update({
            "kind": "scan",
            "source": scan.group("src"),
            "target": scan.group("dst"),
            "protocol": _inbox_proto_label(scan.group("proto")),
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
            "target": service.group("dst"),
            "port": service.group("port"),
            "protocol": _inbox_proto_label(service.group("proto")),
        })

    return result


def _inbox_attack_family(row: Dict[str, Any], parsed: Optional[Dict[str, str]] = None) -> str:
    parsed = parsed or {}
    text = " ".join([
        str(_inbox_value(row, "verdict", "attack_class", "final_file_verdict", "dominant_verdict") or ""),
        str(_inbox_value(row, "target_key") or ""),
        str(parsed.get("kind") or ""),
    ]).lower()

    if "flood" in text or "ddos" in text:
        return "ddos"
    if "dos" in text:
        return "dos"
    if "password" in text or "brute" in text or "auth" in text or "ssh" in text:
        return "auth"
    if "recon" in text or "развед" in text:
        return "recon"
    if "scan" in text or "скан" in text:
        return "scan"
    return ""


def _inbox_target_label(row: Dict[str, Any]) -> str:
    target_key = _inbox_value(row, "target_key")
    parsed = _inbox_parse_target_key(target_key)

    target = _inbox_first_present(
        _inbox_value(row, "target_ip", "dst_ip", "destination_ip"),
        parsed.get("target"),
        default="",
    )
    port = _inbox_first_present(
        _inbox_value(row, "target_port", "dst_port", "port"),
        parsed.get("port"),
        default="",
    )
    protocol = _inbox_first_present(
        _inbox_value(row, "protocol", "proto", "protocol_label"),
        parsed.get("protocol"),
        default="",
    )
    protocol = _inbox_proto_label(protocol) if protocol else ""

    ports_count = _inbox_first_present(
        _inbox_value(row, "scanned_ports_count", "unique_dst_ports", "port_count", "dst_port_count"),
        default=None,
    )
    family = _inbox_attack_family(row, parsed)

    if target and family in {"scan", "recon"}:
        ports_label = _inbox_ports_label(ports_count)
        if ports_label:
            return f"{target} / {ports_label}"
        if protocol:
            return f"{target}/{protocol}"
        return str(target)

    if target and port:
        return f"{target}:{port}/{protocol or '—'}"
    if target:
        return str(target)

    return "—"


def _inbox_source_label(row: Dict[str, Any]) -> str:
    target_key = _inbox_value(row, "target_key")
    parsed = _inbox_parse_target_key(target_key)
    family = _inbox_attack_family(row, parsed)
    unique_sources = _inbox_count_value(_inbox_first_present(
        _inbox_value(row, "unique_src_ips"),
        _inbox_value(row, "unique_sources"),
        _inbox_value(row, "unique_source_ips"),
        default=None,
    ))
    source_pattern = str(_inbox_value(row, "source_pattern", "src_pattern") or "").lower()
    source = _inbox_first_present(
        _inbox_value(row, "src_ip", "source_ip", "source", "attacker_ip"),
        parsed.get("source"),
        default="",
    )

    if family == "ddos":
        if unique_sources is not None and unique_sources > 1:
            return "множественные источники"
        if any(marker in source_pattern for marker in ["many", "spoof", "random"]):
            return "множественные источники"
        if unique_sources == 1 and source:
            return str(source)
        return "множественные источники"

    if family in {"dos", "auth", "scan", "recon"} and source:
        return str(source)

    return "—"


def count_from_item(item: Dict[str, Any], count_keys: List[str], list_keys: List[str]) -> int:
    for key in count_keys:
        value = incident_value(item, key)

        if value in [None, "", [], {}]:
            continue

        if isinstance(value, list):
            return len(value)

        if isinstance(value, dict):
            for nested_key in ["count", "total", "value", "items"]:
                nested = value.get(nested_key)
                if isinstance(nested, list):
                    return len(nested)
                if nested not in [None, "", [], {}]:
                    try:
                        return int(float(nested))
                    except Exception:
                        pass
            return len(value)

        try:
            return int(float(value))
        except Exception:
            pass

    for key in list_keys:
        value = incident_value(item, key)
        items = parse_list(value)
        if items:
            return len(items)

    return 0


def incident_to_row(item: Dict[str, Any]) -> Dict[str, Any]:
    incident_id = first_present(
        incident_value(item, "incident_id"),
        item.get("id"),
        default="",
    )

    verdict = first_present(
        incident_value(item, "dominant_verdict"),
        incident_value(item, "primary_attack_verdict"),
        incident_value(item, "verdict"),
        incident_value(item, "attack_class"),
        incident_value(item, "final_file_verdict"),
        default="unknown",
    )

    severity = first_present(
        incident_value(item, "severity"),
        incident_value(item, "risk_level"),
        incident_value(item, "max_severity"),
        default="unknown",
    )

    status = first_present(
        incident_value(item, "status"),
        incident_value(item, "incident_status"),
        default="unknown",
    )

    current_technique = first_present(
        incident_value(item, "current_technique_id"),
        incident_value(item, "technique_id"),
        default="",
    )

    current_technique_name = first_present(
        incident_value(item, "current_technique_name"),
        incident_value(item, "technique_name"),
        default="",
    )

    created_at = first_present(
        incident_value(item, "created_at"),
        incident_value(item, "first_seen_at"),
        default="",
    )

    updated_at = first_present(
        incident_value(item, "updated_at"),
        incident_value(item, "last_seen_at"),
        incident_value(item, "created_at"),
        default="",
    )
    target_key = first_present(incident_value(item, "target_key"), default="unknown")

    row = {
        "incident_id": incident_id,
        "status": normalize_status(status),
        "verdict": attack_label(verdict),
        "severity": normalize_severity(severity),
        "target_key": target_key,
        "session_id": first_present(incident_value(item, "session_id"), default="unknown"),
        "unique_sources": first_present(
            incident_value(item, "unique_src_ips"),
            incident_value(item, "unique_sources"),
            incident_value(item, "unique_source_ips"),
            default=None,
        ),
        "source_pattern": first_present(incident_value(item, "source_pattern"), incident_value(item, "src_pattern"), default=""),
        "source_ip": first_present(
            incident_value(item, "src_ip"),
            incident_value(item, "source_ip"),
            incident_value(item, "source"),
            incident_value(item, "attacker_ip"),
            default="",
        ),
        "target_ip": first_present(
            incident_value(item, "target_ip"),
            incident_value(item, "dst_ip"),
            incident_value(item, "destination_ip"),
            default="",
        ),
        "target_port": first_present(incident_value(item, "target_port"), incident_value(item, "dst_port"), incident_value(item, "port"), default=""),
        "protocol": first_present(incident_value(item, "protocol"), incident_value(item, "proto"), incident_value(item, "protocol_label"), default=""),
        "scanned_ports_count": first_present(
            incident_value(item, "scanned_ports_count"),
            incident_value(item, "unique_dst_ports"),
            incident_value(item, "port_count"),
            incident_value(item, "dst_port_count"),
            default=None,
        ),
        "target_share": first_present(
            incident_value(item, "target_share"),
            incident_value(item, "target_share_pct"),
            incident_value(item, "dst_share"),
            default=None,
        ),
        "alerts": count_from_item(item, ["alerts_total", "alert_count", "alerts_count"], ["alert_ids"]),
        "windows": count_from_item(item, ["windows_total", "window_count", "windows_count"], ["window_ids"]),
        "pcap_chunks": count_from_item(
            item,
            [
                "pcap_chunks_total",
                "pcap_chunk_count",
                "pcap_chunks_count",
                "pcap_evidence_count",
                "pcap_evidence_chunks",
                "saved_attack_pcap_chunks",
                "attack_pcap_chunks",
                "evidence_count",
                "chunks_count",
            ],
            [
                "pcap_chunk_ids",
                "pcap_chunks",
                "chunks",
                "evidence_chunks",
                "chunk_ids",
                "evidence_chunk_ids",
            ],
        ),
        "mitre": current_technique,
        "mitre_name": current_technique_name,
        "created_at": compact_time(created_at),
        "updated_at": compact_time(updated_at),
        "_updated_dt": parse_dt(updated_at),
        "_raw": item,
    }
    row["target_label"] = _inbox_target_label(row)
    row["source_label"] = _inbox_source_label(row)

    return row


def build_query(params: Dict[str, Any]) -> str:
    parts = []

    for key, value in params.items():
        if value is None:
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        parts.append(f"{key}={value}")

    return "&".join(parts)


def load_recent_incidents(limit: int, include_noise: bool) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    query = build_query({
        "limit": limit,
        "include_noise": include_noise,
    })

    payload = api_get(f"/live/incidents/recent?{query}", timeout=30)
    items = normalize_items(payload)

    return items, payload


def load_recent_alerts(limit: int, include_noise: bool) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    query = build_query({
        "limit": limit,
        "include_noise": include_noise,
    })

    payload = api_get(f"/live/alerts/recent?{query}", timeout=30)
    items = normalize_items(payload)

    return items, payload


def load_incident_detail(incident_id: str) -> Dict[str, Any]:
    return api_get(f"/live/incident/{incident_id}", timeout=40)


def extract_nested_list(data: Dict[str, Any], keys: List[str]) -> List[Dict[str, Any]]:
    for key in keys:
        value = data.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]

    payload = data.get("payload")
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if isinstance(value, list):
                return [x for x in value if isinstance(x, dict)]

    return []


def render_metric_cards(rows: List[Dict[str, Any]]) -> None:
    total = len(rows)
    open_count = sum(1 for x in rows if normalize_status(x.get("status")) == "open")
    high_count = sum(1 for x in rows if severity_rank(x.get("severity")) == 3)
    medium_count = sum(1 for x in rows if severity_rank(x.get("severity")) == 2)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Всего инцидентов", total)
    c2.metric("Открытые", open_count)
    c3.metric("Высокий риск", high_count)
    c4.metric("Средний риск", medium_count)


def render_filters(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    st.markdown("### Фильтры")

    verdicts = sorted({str(x.get("verdict") or "unknown") for x in rows})

    col1, col2, col3, col4 = st.columns([1, 1, 1, 2])

    with col1:
        status_filter = st.selectbox(
            "Статус",
            ["Все", "Открытые", "Закрытые"],
            index=0,
        )

    with col2:
        severity_filter = st.selectbox(
            "Критичность",
            ["Все", "Высокий", "Средний", "Низкий"],
            index=0,
        )

    with col3:
        verdict_filter = st.selectbox(
            "Тип атаки",
            ["Все"] + verdicts,
            index=0,
        )

    with col4:
        search = st.text_input(
            "Поиск по incident_id / target / session",
            placeholder="например: 192.168.100.10 или incident_...",
        ).strip().lower()

    filtered = []

    for row in rows:
        row_status = normalize_status(row.get("status"))
        if status_filter == "Открытые" and row_status != "open":
            continue
        if status_filter == "Закрытые" and row_status != "closed":
            continue

        if severity_filter != "Все" and normalize_severity(row.get("severity")) != severity_filter:
            continue

        if verdict_filter != "Все" and str(row.get("verdict")) != verdict_filter:
            continue

        if search:
            haystack = " ".join([
                str(row.get("incident_id") or ""),
                str(row.get("target_key") or ""),
                str(row.get("target_label") or ""),
                str(row.get("source_label") or ""),
                str(row.get("session_id") or ""),
                str(row.get("verdict") or ""),
                str(row.get("severity") or ""),
            ]).lower()

            if search not in haystack:
                continue

        filtered.append(row)

    return filtered


def severity_badge(severity: str) -> str:
    rank = severity_rank(severity)

    if rank == 3:
        return "Высокий"
    if rank == 2:
        return "Средний"
    if rank == 1:
        return "Низкий"

    return "Не определена"




# === ATLAS-GEN SOC INBOX NEWEST-FIRST SORT START ===






# === ATLAS-GEN SOC INBOX NEWEST-FIRST SORT END ===



# === ATLAS-GEN FORCE INCIDENT TIME SORT START ===




# === ATLAS-GEN FORCE INCIDENT TIME SORT END ===




# === ATLAS-GEN PRESERVE BACKEND INCIDENT ORDER START ===

def _atlas_preserve_backend_incident_order(rows):
    """
    /live/incidents/recent already returns newest-first.
    Frontend must not reorder incidents by severity.
    This keeps the backend order after filters/cards/tables.
    """
    def key(row):
        if not isinstance(row, dict):
            return 10**9

        try:
            return int(row.get("_source_order"))
        except Exception:
            return 10**9

    return sorted(list(rows or []), key=key)

# === ATLAS-GEN PRESERVE BACKEND INCIDENT ORDER END ===


def render_incident_cards(rows: List[Dict[str, Any]]) -> None:
    rows = _atlas_preserve_backend_incident_order(rows)
    if not rows:
        st.info("Инциденты по выбранным фильтрам не найдены.")
        return

    st.markdown("### Инциденты")

    for row in rows:
        incident_id = row.get("incident_id")

        if not incident_id:
            continue

        with st.container(border=True):
            top = st.columns([3.2, 1, 1, 1, 1])

            with top[0]:
                st.markdown(f"#### `{incident_id}`")
                st.caption(f"Цель: `{row.get('target_label') or '—'}`")
                if row.get("source_label") and row.get("source_label") != "—":
                    st.caption(f"Источник: `{row.get('source_label')}`")
                st.caption(f"Сессия: `{row.get('session_id') or 'unknown'}`")
                if row.get("updated_at"):
                    st.caption(f"Обновлён: {row.get('updated_at')}")

            with top[1]:
                st.metric("Тип", str(row.get("verdict") or "unknown"))

            with top[2]:
                st.metric("Статус", status_label(row.get("status")))

            with top[3]:
                st.metric("Критичность", severity_badge(str(row.get("severity") or "unknown")))

            with top[4]:
                pcap_count = int(row.get("pcap_chunks") or 0)
                st.metric("PCAP evidence / доказательства", pcap_count if pcap_count > 0 else "—")

            mid = st.columns([1, 1, 1, 1])
            mid[0].metric("Оповещения", int(row.get("alerts") or 0))
            mid[1].metric("Окна анализа", int(row.get("windows") or 0))
            mid[2].metric("MITRE", row.get("mitre") or "—")
            mid[3].metric("Обновлён", row.get("updated_at") or "—")

            if row.get("mitre_name"):
                st.caption(f"Название MITRE: {row.get('mitre_name')}")

            b1, b2 = st.columns([1.4, 4])

            with b1:
                if st.button("Открыть расследование", key=f"open_review_{incident_id}", width="stretch"):
                    st.session_state["review_incident_id"] = incident_id
                    st.session_state["selected_incident_id"] = incident_id

                    try:
                        st.query_params["incident_id"] = incident_id
                    except Exception:
                        pass

                    try:
                        st.switch_page("pages/8_Incident_Review.py")
                    except Exception as exc:
                        st.error(f"Не удалось открыть Incident Review: {exc}")

            with b2:
                _atlas_dev_code("Developer diagnostics: incident_id", incident_id, language="text")


def render_incident_table(rows: List[Dict[str, Any]]) -> None:
    rows = _atlas_preserve_backend_incident_order(rows)
    if not rows:
        return

    st.markdown("### Таблица инцидентов")

    table = []

    for row in rows:
        table.append({
            "incident_id": row.get("incident_id"),
            "severity": row.get("severity"),
            "status": row.get("status"),
            "verdict": row.get("verdict"),
            "Цель": row.get("target_label"),
            "Источник": row.get("source_label"),
            "alerts": row.get("alerts"),
            "windows": row.get("windows"),
            "pcap_chunks": row.get("pcap_chunks"),
            "MITRE": row.get("mitre"),
            "updated_at": row.get("updated_at"),
        })

    st.dataframe(
        pd.DataFrame(table),
        width="stretch",
        hide_index=True,
    )


def render_recent_alerts(alerts: List[Dict[str, Any]]) -> None:
    st.markdown("### Последние alerts")

    if not alerts:
        st.success("Recent alerts отсутствуют.")
        return

    rows = []

    for alert in alerts[:25]:
        rows.append({
            "created_at": compact_time(alert.get("created_at")),
            "severity": normalize_severity(first_present(alert.get("severity"), alert.get("risk_level"))),
            "verdict": first_present(alert.get("verdict"), alert.get("final_file_verdict"), alert.get("category")),
            "Цель": _inbox_target_label(alert),
            "Источник": _inbox_source_label(alert),
            "incident_id": alert.get("incident_id"),
            "alert_id": alert.get("alert_id"),
        })

    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def render_detail(incident_id: str) -> None:
    st.divider()
    st.markdown(f"## Детали incident: `{incident_id}`")

    data = load_incident_detail(incident_id)

    if data.get("status") == "error" or data.get("ok") is False and data.get("error"):
        st.error("Не удалось загрузить данные incident. Проверь backend и повтори обновление.")
        _atlas_dev_json("Developer diagnostics: incident detail error", data)
        return

    incident = data.get("incident") if isinstance(data.get("incident"), dict) else data
    row = incident_to_row(incident)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Тип", row.get("verdict") or "unknown")
    c2.metric("Статус", status_label(row.get("status")))
    c3.metric("Критичность", severity_badge(row.get("severity")))
    c4.metric("Оповещения", row.get("alerts") or 0)
    c5.metric("Окна анализа", row.get("windows") or 0)

    st.caption(f"Цель: `{row.get('target_key') or 'unknown'}`")
    st.caption(f"Сессия: `{row.get('session_id') or 'unknown'}`")

    tabs = st.tabs(["Сводка", "Оповещения", "Окна анализа", "PCAP evidence / доказательства"])

    alerts = extract_nested_list(data, ["alerts", "alert_items"])
    windows = extract_nested_list(data, ["windows", "window_items"])
    chunks = extract_nested_list(data, ["pcap_chunks", "chunks", "evidence_chunks", "evidence"])

    with tabs[0]:
        st.markdown("### Основная сводка")
        st.write(f"**incident_id:** `{incident_id}`")
        st.write(f"**Цель:** `{row.get('target_key') or 'unknown'}`")
        st.write(f"**Сессия:** `{row.get('session_id') or 'unknown'}`")
        st.write(f"**MITRE:** `{row.get('mitre') or '—'}` {row.get('mitre_name') or ''}")
        st.write(f"**created_at:** {row.get('created_at')}")
        st.write(f"**updated_at:** {row.get('updated_at')}")

        st.info(
            "Для полного расследования, LLM-отчёта и MITRE next steps нажми "
            "«Открыть расследование» в карточке инцидента."
        )

    with tabs[1]:
        if not alerts:
            st.info("Оповещения для этого incident не найдены в detail-ответе.")
        else:
            alert_rows = []
            for alert in alerts:
                alert_rows.append({
                    "created_at": compact_time(alert.get("created_at")),
                    "alert_id": alert.get("alert_id"),
                    "severity": normalize_severity(first_present(alert.get("severity"), alert.get("risk_level"))),
                    "verdict": first_present(alert.get("verdict"), alert.get("final_file_verdict")),
                    "target_key": alert.get("target_key"),
                    "window_id": alert.get("window_id"),
                })
            st.dataframe(pd.DataFrame(alert_rows), width="stretch", hide_index=True)

    with tabs[2]:
        if not windows:
            st.info("Окна анализа для этого incident не найдены в detail-ответе.")
        else:
            window_rows = []
            for window in windows:
                pcap_info = window.get("pcap_info") if isinstance(window.get("pcap_info"), dict) else {}
                post = window.get("postprocess_summary") if isinstance(window.get("postprocess_summary"), dict) else {}

                window_rows.append({
                    "started_at": compact_time(window.get("started_at")),
                    "ended_at": compact_time(window.get("ended_at")),
                    "window_id": window.get("window_id"),
                    "verdict": first_present(window.get("final_file_verdict"), post.get("final_file_verdict")),
                    "risk": normalize_severity(first_present(window.get("risk_level"), window.get("severity"))),
                    "flows": first_present(window.get("flow_count_extracted"), pcap_info.get("flow_count_extracted")),
                    "model_ready": first_present(window.get("model_ready_flow_count"), pcap_info.get("model_ready_flow_count")),
                    "attack_pattern": first_present(window.get("attack_pattern_type"), post.get("attack_pattern_type")),
                })

            st.dataframe(pd.DataFrame(window_rows), width="stretch", hide_index=True)

    with tabs[3]:
        if not chunks:
            st.info("PCAP evidence chunks для этого incident не найдены в detail-ответе.")
        else:
            chunk_rows = []
            for chunk in chunks:
                chunk_rows.append({
                    "filename": chunk.get("filename"),
                    "verdict": chunk.get("final_file_verdict"),
                    "risk": normalize_severity(chunk.get("risk_level")),
                    "retention": chunk.get("retention_class"),
                    "linked": chunk.get("is_linked_to_incident"),
                    "is_attack": chunk.get("is_attack"),
                    "size_bytes": chunk.get("size_bytes"),
                    "delete_after": compact_time(chunk.get("delete_after")),
                    "deleted_at": compact_time(chunk.get("deleted_at")),
                })

            st.dataframe(pd.DataFrame(chunk_rows), width="stretch", hide_index=True)

            active_evidence = [
                x for x in chunks
                if x.get("is_attack") is True and not x.get("deleted_at")
            ]

            if active_evidence:
                st.success(f"Attack evidence сохранён: {len(active_evidence)} PCAP chunk(s).")
            else:
                st.warning("Активные attack PCAP chunks не найдены или уже удалены.")

    _atlas_dev_json("Developer diagnostics: incident detail raw JSON", data)


def main() -> None:
    st.title("Центр SOC-инцидентов")
    st.caption(
        "Центр инцидентов: здесь SOC-аналитик видит открытые/последние incidents, "
        "их критичность, evidence и быстрый переход в расследование."
    )

    limit = 200
    include_noise = False
    show_table = False
    show_alerts = False

    refresh_col, _ = st.columns([1, 5])
    with refresh_col:
        if st.button("Обновить", width="stretch"):
            st.rerun()

    incidents_raw, incidents_payload = load_recent_incidents(int(limit), include_noise=include_noise)
    alerts_raw, alerts_payload = load_recent_alerts(100, include_noise=include_noise)

    if incidents_payload.get("status") == "error":
        st.error("Не удалось загрузить список incidents. Проверь backend и нажми «Обновить».")
        _atlas_dev_json("Developer diagnostics: /live/incidents/recent error", incidents_payload)
        st.stop()

    rows = []
    for _source_order, _raw_incident in enumerate(incidents_raw):
        _row = incident_to_row(_raw_incident)
        if isinstance(_row, dict):
            _row["_source_order"] = _source_order
        rows.append(_row)
    rows = [x for x in rows if x.get("incident_id")]
    rows = _atlas_preserve_backend_incident_order(rows)
    rows.sort(key=lambda x: (severity_rank(x.get("severity")), x.get("_updated_dt")), reverse=True)

    render_metric_cards(rows)

    filtered = render_filters(rows)
    filtered.sort(key=lambda x: (severity_rank(x.get("severity")), x.get("_updated_dt")), reverse=True)

    st.caption(f"Показано incidents: {len(filtered)} из {len(rows)}")

    filtered = _atlas_preserve_backend_incident_order(filtered)
    render_incident_cards(filtered)

    if show_table:
        filtered = _atlas_preserve_backend_incident_order(filtered)
        render_incident_table(filtered)

    if show_alerts:
        render_recent_alerts(alerts_raw)



if __name__ == "__main__":
    main()
