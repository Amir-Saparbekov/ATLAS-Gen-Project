from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

import pandas as pd
import requests
import streamlit as st
import ipaddress
import ast

st.set_page_config(page_title="Анализ PCAP", page_icon="🧪", layout="wide")

DEFAULT_API_BASE = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT_SEC = 300
DEFAULT_INCLUDE_ITEMS = False
PCAP_LLM_REPORT_VERSION = "pcap_llm_soc_v5_selected_pcap_guardrails"

def _safe_get(d: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = d
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def _build_items_df(items: List[Dict[str, Any]]) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []

    for item in items:
        raw_ctx = _safe_get(item, "raw_response", "observed_context", default={}) or {}
        payload_ctx = item.get("payload_context", {}) or {}
        raw_response = item.get("raw_response", {}) or {}

        rows.append(
            {
                "row_index": item.get("row_index"),
                "final_class": item.get("final_predicted_class", item.get("predicted_class")),
                "original_class": item.get("original_predicted_class", item.get("predicted_class")),
                "probability": item.get("predicted_probability", item.get("probability")),
                "src_ip": item.get("src_ip") or raw_ctx.get("src_ip") or payload_ctx.get("IPV4_SRC_ADDR"),
                "dst_ip": item.get("dst_ip") or raw_ctx.get("dst_ip") or payload_ctx.get("IPV4_DST_ADDR"),
                "src_port": raw_ctx.get("src_port") or payload_ctx.get("src_port") or payload_ctx.get("L4_SRC_PORT"),
                "dst_port": raw_ctx.get("dst_port") or payload_ctx.get("dst_port") or payload_ctx.get("L4_DST_PORT"),
                "protocol": raw_ctx.get("protocol") or payload_ctx.get("protocol") or payload_ctx.get("PROTOCOL"),
                "l7_label": raw_ctx.get("l7_label_inferred") or payload_ctx.get("l7_label_inferred"),
                "l7_proto": raw_ctx.get("l7_proto_mapped") or payload_ctx.get("l7_proto_mapped") or payload_ctx.get("L7_PROTO"),
                "suppressed": item.get("suppressed_by_guardrail", False),
                "suppression_reason": item.get("suppression_reason"),
                "processing_time_ms": raw_response.get("processing_time_ms"),
            }
        )

    df = pd.DataFrame(rows)
    if not df.empty:
        sort_cols = [c for c in ["final_class", "probability", "row_index"] if c in df.columns]
        ascending = [True, False, True][: len(sort_cols)]
        df = df.sort_values(sort_cols, ascending=ascending)
    return df


def _build_unsupported_df(unsupported_preview: List[Dict[str, Any]]) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []

    for item in unsupported_preview:
        ctx = item.get("context", {}) or {}
        rows.append(
            {
                "src_ip": ctx.get("IPV4_SRC_ADDR") or ctx.get("src_ip"),
                "dst_ip": ctx.get("IPV4_DST_ADDR") or ctx.get("dst_ip"),
                "src_port": ctx.get("src_port"),
                "dst_port": ctx.get("dst_port"),
                "protocol": ctx.get("protocol"),
                "l7_label_inferred": item.get("l7_label_inferred"),
                "reason": item.get("reason"),
                "warnings": " | ".join(item.get("warnings", [])),
            }
        )

    return pd.DataFrame(rows)


def _render_counts(title: str, label_col: str, counts: Dict[str, int]) -> None:
    st.subheader(title)
    if not counts:
        st.info("Нет данных.")
        return

    df = pd.DataFrame(
        [{label_col: k, "count": v} for k, v in counts.items()]
    ).sort_values("count", ascending=False)
    st.dataframe(df, width="stretch", hide_index=True)


def _render_preview_table(title: str, rows: List[Dict[str, Any]]) -> None:
    st.subheader(title)
    if not rows:
        st.info("Нет данных.")
        return

    df = pd.DataFrame(rows)
    st.dataframe(df, width="stretch", hide_index=True)


def _make_request_signature(filename: str, file_bytes: bytes) -> str:
    digest = hashlib.sha256(file_bytes).hexdigest()
    return f"pcap_ui_v1::{filename}::{digest}"


def _call_llm_summary(
    api_base_url: str,
    narrative_payload: Dict[str, Any],
    timeout_sec: int,
    request_signature: str,
) -> Dict[str, Any]:
    response = requests.post(
        f"{api_base_url.rstrip('/')}/predict_pcap_llm_summary",
        json={
            "narrative_payload": narrative_payload,
            "request_signature": f"{request_signature}::{PCAP_LLM_REPORT_VERSION}",
        },
        timeout=timeout_sec,
    )
    response.raise_for_status()
    return response.json()


VERDICT_LABELS = {
    "Benign": "Benign",
    "benign": "Benign",
    "Normal": "Benign",
    "normal": "Benign",
    "Benign-dominant": "Преимущественно benign",
    "Benign-dominant with minor suspicious noise": "Преимущественно benign",

    "DDoS": "DDoS",
    "ddos": "DDoS",

    "DoS": "DoS",
    "dos": "DoS",

    "scanning": "Сканирование",
    "Scanning": "Сканирование",
    "port scanning": "Сканирование",
    "Port scanning": "Сканирование",

    "Reconnaissance": "Разведка",
    "reconnaissance": "Разведка",

    "password": "Подбор пароля SSH",
    "Password": "Подбор пароля SSH",
    "Password attempts": "Подбор пароля SSH",
    "password attempts": "Подбор пароля SSH",
    "Password Guessing": "Подбор пароля SSH",
    "password guessing": "Подбор пароля SSH",

    "Brute Force": "Brute Force SSH",
    "brute force": "Brute Force SSH",
    "brute_force": "Brute Force SSH",
    "Brute Force SSH": "Brute Force SSH",
}

MITRE_REASON_LABELS = {
    "graph_transition": "Переход по графу",
    "fallback": "Fallback",
    "rule": "Правило",
}


def _display_verdict_label(verdict: str) -> str:
    if not verdict:
        return "—"

    raw = str(verdict).strip()
    if not raw:
        return "—"

    if raw in VERDICT_LABELS:
        return VERDICT_LABELS[raw]

    lowered = raw.lower()
    for key, label in VERDICT_LABELS.items():
        if key.lower() == lowered:
            return label

    return raw


def _display_reason_label(reason: str) -> str:
    if not reason:
        return "—"
    return MITRE_REASON_LABELS.get(reason, reason)

def _format_scalar(value: Any) -> str:
    if value is None:
        return "—"

    try:
        if pd.isna(value):
            return "—"
    except Exception:
        pass

    if isinstance(value, float) and value.is_integer():
        return str(int(value))

    text = str(value).strip()
    if text.endswith(".0") and text[:-2].isdigit():
        return text[:-2]

    return text or "—"


def _protocol_label(protocol: Any) -> str:
    value = _format_scalar(protocol)

    if value == "6":
        return "TCP"
    if value == "17":
        return "UDP"
    if value == "1":
        return "ICMP"

    return value


def _endpoint_label(ip: Any, port: Any = None, protocol: Any = None) -> str:
    ip_text = _format_scalar(ip)
    port_text = _format_scalar(port)
    proto_text = _protocol_label(protocol)

    if ip_text == "—":
        return "—"

    if port_text != "—" and proto_text != "—":
        return f"{ip_text}:{port_text}/{proto_text}"

    if port_text != "—":
        return f"{ip_text}:{port_text}"

    if proto_text != "—":
        return f"{ip_text}/{proto_text}"

    return ip_text


def _is_auth_verdict(verdict: str) -> bool:
    raw = str(verdict or "").strip().lower()

    return (
        raw in {
            "password",
            "password attempts",
            "password guessing",
            "brute force",
            "brute_force",
            "bruteforce",
        }
        or "password" in raw
        or "brute" in raw
    )


def _build_auth_directions_df(df_items: pd.DataFrame) -> pd.DataFrame:
    if df_items.empty:
        return pd.DataFrame()

    rows: List[Dict[str, Any]] = []

    for _, row in df_items.iterrows():
        final_class = _format_scalar(row.get("final_class"))
        l7_label_raw = _format_scalar(row.get("l7_label"))
        l7_label = l7_label_raw.lower()
        dst_port = _format_scalar(row.get("dst_port"))

        l7_display = l7_label_raw
        if l7_display.lower() in {"—", "", "unknown", "none"} and dst_port == "22":
            l7_display = "ssh (по порту 22)"

        is_auth_row = (
            final_class in {"password", "Brute Force"}
            or l7_label == "ssh"
            or dst_port == "22"
        )

        if not is_auth_row:
            continue

        rows.append(
            {
                "Тип": _display_verdict_label(final_class),
                "Источник": _format_scalar(row.get("src_ip")),
                "Цель": _endpoint_label(
                    row.get("dst_ip"),
                    row.get("dst_port"),
                    row.get("protocol"),
                ),
                "L7": _format_scalar(l7_display),
                "Исходный порт": _format_scalar(row.get("src_port")),
                "Flow": 1,
            }
        )

    auth_df = pd.DataFrame(rows)
    if auth_df.empty:
        return auth_df

    grouped = (
        auth_df.groupby(["Тип", "Источник", "Цель", "L7"], dropna=False)
        .agg(
            Flow=("Flow", "sum"),
            unique_src_ports=(
                "Исходный порт",
                lambda values: len({v for v in values if v != "—"}),
            ),
        )
        .reset_index()
    )

    grouped = grouped.rename(
        columns={
            "unique_src_ports": "Уникальных исходных портов",
        }
    )

    grouped["Что проверить"] = (
        "SSH/OpenSSH auth logs, неуспешные и успешные входы, "
        "целевые учётные записи и частоту попыток."
    )

    return grouped.sort_values(["Flow", "Источник", "Цель"], ascending=[False, True, True])


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(float(value))
    except Exception:
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except Exception:
        return default


def _is_material_secondary_group(
    group_key: str,
    count: int,
    total_items: int,
    final_group: str,
) -> bool:
    if group_key in {"benign", "unknown"}:
        return False

    if group_key == final_group:
        return True

    total = max(int(total_items or 0), 1)
    share = count / total

    # Для маленьких PCAP не показываем случайный 1-flow шум как отдельную attack group.
    if total <= 20:
        return count >= 3 and share >= 0.25

    # Для больших PCAP вторичный класс должен быть реально заметным.
    return count >= 20 and share >= 0.05

def _format_pct(value: Any) -> str:
    try:
        val = float(value)
        if 0 <= val <= 1:
            val *= 100
        return f"{val:.1f}%"
    except Exception:
        return "—"


def _is_benign_like_verdict(value: Any) -> bool:
    raw = str(value or "").strip().lower()
    return raw in {
        "benign",
        "normal",
        "normal traffic",
        "benign-dominant",
        "benign-dominant with minor suspicious noise",
    }


def _risk_for_verdict(verdict: Any) -> str:
    raw = str(verdict or "").strip().lower()

    if raw in {"ddos", "dos", "brute force"} or "brute" in raw:
        return "Высокий"

    if raw in {"password", "scanning", "reconnaissance"} or "scan" in raw or "recon" in raw:
        return "Средний"

    if _is_benign_like_verdict(raw):
        return "Низкий"

    return "Не определён"

def _display_risk_label(risk: Any) -> str:
    raw = str(risk or "").strip()
    lowered = raw.lower()

    if lowered in {"high", "critical", "высокая", "высокий"}:
        return "Высокий"

    if lowered in {"medium", "moderate", "средняя", "средний"}:
        return "Средний"

    if lowered in {"low", "низкая", "низкий"}:
        return "Низкий"

    if lowered in {"unknown", "none", "", "—"}:
        return "Не определён"

    return raw


def _pcap_items_from_response(response: Dict[str, Any]) -> List[Dict[str, Any]]:
    items = response.get("items")
    if items is None:
        items = response.get("items_preview", []) or []
    return items if isinstance(items, list) else []


def _pcap_current_mitre(response: Dict[str, Any]) -> Dict[str, str]:
    current = _safe_get(response, "mitre_context", "current_technique", default={}) or {}
    short_id = str(current.get("short_id") or current.get("technique_id") or "").strip()
    name = str(current.get("name") or "").strip()

    return {
        "id": short_id,
        "name": name,
        "label": f"{short_id} — {name}" if short_id and name else short_id or "—",
    }


def _pcap_current_mitre_label(response: Dict[str, Any]) -> str:
    current = _pcap_current_mitre(response)
    return current.get("label") or "—"


def _normalize_attack_group(value: Any) -> str:
    raw = str(value or "").strip().lower()

    if not raw:
        return "unknown"

    if raw in {"benign", "normal", "normal traffic"} or raw.startswith("benign"):
        return "benign"

    if "ddos" in raw or "network denial" in raw:
        return "ddos"

    if raw == "dos" or "endpoint denial" in raw or "service-pressure" in raw:
        return "dos"

    if "password" in raw or "guess" in raw or "подбор" in raw:
        return "password"

    if "brute" in raw:
        return "brute_force"

    if "recon" in raw or "развед" in raw:
        return "reconnaissance"

    if "scan" in raw or "скан" in raw:
        return "scanning"

    if "bot" in raw:
        return "bot"

    return raw.replace(" ", "_")


GROUP_LABELS = {
    "ddos": "DDoS",
    "dos": "DoS",
    "password": "Подбор пароля SSH",
    "brute_force": "Brute Force SSH",
    "reconnaissance": "Разведка",
    "scanning": "Сканирование",
    "bot": "Bot",
    "benign": "Benign / нормальный трафик",
    "unknown": "Не определено",
}


GROUP_MITRE_FALLBACKS = {
    "ddos": {"id": "T1498", "name": "Network Denial of Service"},
    "dos": {"id": "T1499", "name": "Endpoint Denial of Service"},
    "password": {"id": "T1110.001", "name": "Password Guessing"},
    "brute_force": {"id": "T1110", "name": "Brute Force"},
    "scanning": {"id": "T1046", "name": "Network Service Discovery"},
    "reconnaissance": {"id": "T1595", "name": "Active Scanning"},
}


def _group_label(group_key: str) -> str:
    return GROUP_LABELS.get(group_key, _display_verdict_label(group_key))


def _risk_rank(risk: Any) -> int:
    order = {"Высокий": 0, "Средний": 1, "Низкий": 2, "Не определён": 3}
    return order.get(_display_risk_label(risk), 3)


def _risk_for_group_key(group_key: str) -> str:
    if group_key in {"ddos", "dos", "brute_force"}:
        return "Высокий"
    if group_key in {"password", "scanning", "reconnaissance", "bot"}:
        return "Средний"
    if group_key == "benign":
        return "Низкий"
    return "Не определён"


def _dedupe_strings(values: List[Any], limit: Optional[int] = None) -> List[str]:
    seen = set()
    result: List[str] = []

    for value in values:
        text = str(value or "").strip()
        if not text or text == "—" or text in seen:
            continue
        seen.add(text)
        result.append(text)
        if limit is not None and len(result) >= limit:
            break

    return result


def _score_value(value: Any) -> float:
    try:
        if value is None:
            return -1.0
        return float(value)
    except Exception:
        return -1.0


def _format_score_percent(step: Dict[str, Any]) -> str:
    value = step.get("probability")
    if value is None:
        value = step.get("score")

    if value is None:
        return "—"

    return _format_pct(value)


def _dedupe_next_steps(steps: List[Dict[str, Any]], limit: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    deduped: List[Dict[str, Any]] = []

    sorted_steps = sorted(
        [step for step in steps if isinstance(step, dict)],
        key=lambda step: _score_value(step.get("probability", step.get("score"))),
        reverse=True,
    )

    for step in sorted_steps:
        technique_id = str(step.get("technique_id") or step.get("short_id") or step.get("id") or "").strip()
        if not technique_id or technique_id in seen:
            continue
        seen.add(technique_id)
        deduped.append(step)
        if len(deduped) >= limit:
            break

    return deduped


def _mitre_for_group(response: Dict[str, Any], group_key: str) -> Dict[str, str]:
    postprocess_summary = response.get("postprocess_summary", {}) or {}
    final_group = _normalize_attack_group(postprocess_summary.get("final_file_verdict"))
    current = _pcap_current_mitre(response)

    if group_key == final_group and current.get("id"):
        return current

    technique_id = ""
    technique_name = ""

    if group_key in {"password", "brute_force"}:
        raw_id = str(
            postprocess_summary.get("current_technique_id")
            or postprocess_summary.get("auth_current_technique_id")
            or postprocess_summary.get("technique_id")
            or ""
        ).strip()
        raw_name = str(
            postprocess_summary.get("current_technique_name")
            or postprocess_summary.get("auth_current_technique_name")
            or postprocess_summary.get("technique_name")
            or ""
        ).strip()
        if group_key == "password" and raw_id == "T1110.001":
            technique_id, technique_name = raw_id, raw_name or "Password Guessing"
        if group_key == "brute_force" and raw_id == "T1110":
            technique_id, technique_name = raw_id, raw_name or "Brute Force"

    if not technique_id:
        fallback = GROUP_MITRE_FALLBACKS.get(group_key, {})
        technique_id = fallback.get("id", "")
        technique_name = fallback.get("name", "")

    return {
        "id": technique_id,
        "name": technique_name,
        "label": f"{technique_id} — {technique_name}" if technique_id and technique_name else technique_id or "—",
    }


def _next_step_soc_check(step: Dict[str, Any]) -> str:
    technique = str(step.get("technique_id") or step.get("short_id") or step.get("id") or "").strip()
    name = str(step.get("name") or "").strip()
    lower_name = name.lower()

    if technique == "T1078" or "valid accounts" in lower_name:
        return "Проверить успешные входы, новые сессии и легитимность источника без утверждения компрометации."
    if technique == "T1087" or "account discovery" in lower_name:
        return "Проверить telemetry по account/user enumeration и журналы аутентификации."
    if technique == "T1021" or "remote services" in lower_name:
        return "Проверить новые подключения к удалённым сервисам после текущего PCAP snapshot."
    if technique == "T1190" or "public-facing" in lower_name:
        return "Проверить попытки подключения или эксплуатации найденного доступного web/app-сервиса."
    if technique == "T1133" or "external remote services" in lower_name:
        return "Проверить telemetry по удалённым сервисам и сопоставить с PCAP evidence."
    if technique == "T1499":
        return "Проверить состояние целевого сервиса: timeout/reset, лимиты соединений, состояние процесса и ошибки приложения."

    rationale = str(step.get("rationale_ru") or step.get("reason") or "").strip()
    if rationale and rationale != "graph_transition":
        return rationale

    return "Проверить, появляются ли признаки этой техники в последующих flow, логах сервисов и PCAP evidence."


def _soc_value_for_group(group_key: str) -> str:
    if group_key == "ddos":
        return (
            "Распределённая нагрузка на одну или несколько целей/сервисов. Проверить доступность сервисов, "
            "распределённость источников и признаки spoofed/random-source traffic."
        )
    if group_key == "dos":
        return (
            "Концентрированная нагрузка на один целевой сервис. Проверить логи сервиса, число соединений, "
            "таймауты/сбросы и доступность для легитимных клиентов."
        )
    if group_key == "password":
        return (
            "Повторные SSH-подключения с признаками подбора пароля. Это отдельная группа от Brute Force SSH; "
            "проверить failed login events и целевые учётные записи."
        )
    if group_key == "brute_force":
        return (
            "Более плотная серия SSH-попыток перебора учётных данных. Проверять частоту попыток, источник, "
            "lockout policy и проверить возможный успешный вход только по SSH/auth logs."
        )
    if group_key == "scanning":
        return (
            "Сканирование сервисов по направлению источник → цель. Проверять разрешённость активности и обращения "
            "к найденным сервисам."
        )
    if group_key == "reconnaissance":
        return (
            "Интенсивная разведка по направлению источник → цель. Проверять масштаб портов/сервисов и возможный "
            "переход к эксплуатации или доступу через внешние сервисы."
        )
    return "Проверить подтверждающие логи, PCAP evidence и связанные события перед реакцией."


def _soc_recommendation_for_group(group_key: str) -> str:
    if group_key == "ddos":
        return (
            "Проверить PPS/flow rate, firewall/upstream logs, rate limiting и фактическую доступность сервисов. "
            "Не блокировать один IP без PCAP/Wireshark-валидации."
        )
    if group_key == "dos":
        return (
            "Проверить сервис, логи приложения, лимиты соединений, таймауты/сбросы и доступность легитимным пользователям."
        )
    if group_key == "password":
        return (
            "Проверить SSH/OpenSSH auth logs, неуспешные входы, наличие успешных входов после серии отказов, "
            "целевые учётные записи и частоту попыток."
        )
    if group_key == "brute_force":
        return (
            "Проверить brute-force признаки по направлению, серию попыток, IP-источник, SSH service logs, "
            "lockout policy и связанные учётные записи."
        )
    if group_key == "scanning":
        return (
            "Проверить источник и цель сканирования, список затронутых портов и разрешённость активности. "
            "При неподтверждённой легитимности ограничить доступ источника."
        )
    if group_key == "reconnaissance":
        return (
            "Проверить разведывательную активность, список портов/сервисов, последовательность событий и последующие "
            "обращения к найденным сервисам."
        )
    return "Проверить подтверждающие логи, PCAP evidence и связанные события перед реакцией."


def _group_items_df(df_items: pd.DataFrame, group_key: str) -> pd.DataFrame:
    if df_items.empty:
        return df_items

    mask = df_items["final_class"].apply(lambda value: _normalize_attack_group(value) == group_key)
    return df_items[mask].copy()


def _targets_from_items_df(df_items: pd.DataFrame, group_key: str) -> List[str]:
    if df_items.empty:
        return []

    targets: List[str] = []

    if group_key in {"ddos", "dos"}:
        for _, row in df_items.iterrows():
            if _is_noise_ip(row.get("dst_ip")):
                continue
            targets.append(_endpoint_label(row.get("dst_ip"), row.get("dst_port"), row.get("protocol")))
        return _clean_target_list(_dedupe_strings(targets, limit=12))

    if group_key in {"password", "brute_force"}:
        for _, row in df_items.iterrows():
            if _is_noise_ip(row.get("src_ip")) or _is_noise_ip(row.get("dst_ip")):
                continue

            src = _format_scalar(row.get("src_ip"))
            dst = _endpoint_label(row.get("dst_ip"), row.get("dst_port"), row.get("protocol"))

            if src != "—" and dst != "—":
                targets.append(f"{src} → {dst}")

        return _clean_target_list(_dedupe_strings(targets, limit=12))

    if group_key in {"scanning", "reconnaissance"}:
        if {"src_ip", "dst_ip", "protocol", "dst_port"}.issubset(df_items.columns):
            grouped = df_items.groupby(["src_ip", "dst_ip", "protocol"], dropna=False)
            for (src, dst, proto), rows in grouped:
                if _is_noise_ip(src) or _is_noise_ip(dst):
                    continue

                src_text = _format_scalar(src)
                dst_text = _format_scalar(dst)
                proto_text = _protocol_label(proto)
                unique_ports = len({str(port) for port in rows["dst_port"].dropna().tolist() if str(port).strip()})

                if src_text != "—" and dst_text != "—":
                    if unique_ports > 1:
                        targets.append(f"{src_text} → {dst_text} / {unique_ports} портов")
                    else:
                        targets.append(f"{src_text} → {dst_text}/{proto_text}")

        return _clean_target_list(_dedupe_strings(targets, limit=12))

    for _, row in df_items.iterrows():
        src = _format_scalar(row.get("src_ip"))
        dst = _endpoint_label(row.get("dst_ip"), row.get("dst_port"), row.get("protocol"))
        targets.append(f"{src} → {dst}" if src != "—" and dst != "—" else dst)

    return _dedupe_strings(targets, limit=12)


def _targets_from_postprocess(response: Dict[str, Any], group_key: str) -> List[str]:
    postprocess_summary = response.get("postprocess_summary", {}) or {}
    targets: List[str] = []

    if group_key in {"ddos", "dos"}:
        for item in postprocess_summary.get("flood_targets_preview", []) or []:
            if not isinstance(item, dict):
                continue

            dst_ip = item.get("dst_ip") or item.get("target_ip")
            if _is_noise_ip(dst_ip):
                continue

            flow_count = _safe_int(item.get("flow_count") or item.get("flows"), 0)
            target_share = _safe_float(item.get("target_share"), 0.0)

            # Отсекаем 1-flow/нулевые технические хвосты.
            if flow_count < 5 and target_share < 0.01:
                continue

            targets.append(
                _endpoint_label(
                    dst_ip,
                    item.get("dst_port") or item.get("port"),
                    item.get("protocol"),
                )
            )

    elif group_key in {"scanning", "reconnaissance"}:
        for item in postprocess_summary.get("scan_pairs_preview", []) or []:
            if not isinstance(item, dict):
                continue

            src_ip = item.get("src_ip")
            dst_ip = item.get("dst_ip")

            if _is_noise_ip(src_ip) or _is_noise_ip(dst_ip):
                continue

            ports = _safe_int(item.get("unique_dst_ports"), 0)
            flow_count = _safe_int(item.get("flow_count") or item.get("flows"), 0)
            pair_share = _safe_float(item.get("pair_share"), 0.0)

            # Отсекаем обратные/случайные 1-port пары.
            if ports < 10 and flow_count < 20 and pair_share < 0.05:
                continue

            src = _format_scalar(src_ip)
            dst = _format_scalar(dst_ip)
            proto = _protocol_label(item.get("protocol"))

            if ports:
                targets.append(f"{src} → {dst} / {_format_scalar(ports)} портов")
            elif proto != "—":
                targets.append(f"{src} → {dst} / {proto}")
            else:
                targets.append(f"{src} → {dst}")

    return _clean_target_list(_dedupe_strings(targets, limit=12))


def _group_key_metrics(response: Dict[str, Any], group_key: str, targets: List[str]) -> List[str]:
    postprocess_summary = response.get("postprocess_summary", {}) or {}
    metrics: List[str] = []

    if group_key in {"ddos", "dos"}:
        for item in postprocess_summary.get("flood_targets_preview", []) or []:
            if not isinstance(item, dict):
                continue

            dst_ip = item.get("dst_ip") or item.get("target_ip")
            if _is_noise_ip(dst_ip):
                continue

            flow_count = _safe_int(item.get("flow_count") or item.get("flows"), 0)
            target_share = _safe_float(item.get("target_share"), 0.0)

            if flow_count < 5 and target_share < 0.01:
                continue

            parts = []

            if item.get("flow_count") is not None:
                parts.append(f"Flow: {_format_scalar(item.get('flow_count'))}")

            if item.get("unique_src_ips") is not None:
                parts.append(f"уникальные источники: {_format_scalar(item.get('unique_src_ips'))}")

            if item.get("target_share") is not None:
                parts.append(f"доля цели: {_format_pct(item.get('target_share'))}")

            target = _endpoint_label(
                dst_ip,
                item.get("dst_port") or item.get("port"),
                item.get("protocol"),
            )

            if parts and target != "—":
                metrics.append(f"{target}: {', '.join(parts)}")

    elif group_key in {"password", "brute_force"}:
        for item in _extract_auth_directions(response):
            if not isinstance(item, dict):
                continue

            source = _format_scalar(item.get("source"))
            target = _format_scalar(item.get("target"))
            flow = _safe_int(item.get("flow"), 0)
            unique_src_ports = _safe_int(item.get("unique_src_ports"), 0)

            if source == "—" or target == "—":
                continue

            label = f"{source} → {target}: Flow/попытки: {flow}"
            if unique_src_ports:
                label += f", уникальные исходные порты: {unique_src_ports}"

            metrics.append(label)

    elif group_key in {"scanning", "reconnaissance"}:
        for item in postprocess_summary.get("scan_pairs_preview", []) or []:
            if not isinstance(item, dict):
                continue

            src_ip = item.get("src_ip")
            dst_ip = item.get("dst_ip")

            if _is_noise_ip(src_ip) or _is_noise_ip(dst_ip):
                continue

            ports = _safe_int(item.get("unique_dst_ports"), 0)
            flow_count = _safe_int(item.get("flow_count") or item.get("flows"), 0)
            pair_share = _safe_float(item.get("pair_share"), 0.0)

            if ports < 10 and flow_count < 20 and pair_share < 0.05:
                continue

            src = _format_scalar(src_ip)
            dst = _format_scalar(dst_ip)

            parts = []

            if item.get("unique_dst_ports") is not None:
                parts.append(f"портов: {_format_scalar(item.get('unique_dst_ports'))}")

            if item.get("flow_count") is not None:
                parts.append(f"Flow: {_format_scalar(item.get('flow_count'))}")

            if parts and src != "—" and dst != "—":
                metrics.append(f"{src} → {dst}: {', '.join(parts)}")

    cleaned = _clean_target_list(metrics)
    if cleaned:
        return _dedupe_strings(cleaned, limit=6)

    return _dedupe_strings(targets, limit=6)


def _build_group_entries_for_record(
    response: Dict[str, Any],
    df_items: pd.DataFrame,
    final_verdict: str,
) -> List[Dict[str, Any]]:
    postprocess_summary = response.get("postprocess_summary", {}) or {}
    final_counts = postprocess_summary.get("final_class_counts", {}) or {}

    final_group = _normalize_attack_group(final_verdict)
    total_items = _safe_int(
        postprocess_summary.get("total_items"),
        sum(_safe_int(v, 0) for v in final_counts.values()),
    )

    group_counts: Dict[str, int] = {}

    for raw_class, raw_count in final_counts.items():
        group_key = _normalize_attack_group(raw_class)
        count = _safe_int(raw_count, 0)

        if not _is_material_secondary_group(group_key, count, total_items, final_group):
            continue

        group_counts[group_key] = group_counts.get(group_key, 0) + count

    if not group_counts and final_group not in {"benign", "unknown"}:
        fallback_count = _safe_int(final_counts.get(final_verdict), 0)
        if fallback_count <= 0:
            fallback_count = total_items
        group_counts[final_group] = fallback_count

    entries: List[Dict[str, Any]] = []
    next_steps = _safe_get(response, "mitre_context", "predicted_next_steps", default=[]) or []

    for group_key, count in group_counts.items():
        group_df = _group_items_df(df_items, group_key)

        if group_key in {"ddos", "dos", "scanning", "reconnaissance"}:
            targets = _targets_from_postprocess(response, group_key)
            if not targets:
                targets = _targets_from_items_df(group_df, group_key)
        else:
            targets = _targets_from_items_df(group_df, group_key)
            if not targets:
                targets = _targets_from_postprocess(response, group_key)

        group_mitre = _mitre_for_group(response, group_key)
        group_next_steps = next_steps if group_key == final_group and isinstance(next_steps, list) else []

        entries.append(
            {
                "group_key": group_key,
                "group_label": _group_label(group_key),
                "risk": _risk_for_group_key(group_key),
                "mitre_id": group_mitre["id"],
                "mitre_name": group_mitre["name"],
                "mitre_label": group_mitre["label"],
                "flow_count": count or len(group_df),
                "targets": targets,
                "directions": targets,
                "key_metrics": _group_key_metrics(response, group_key, targets),
                "next_steps": group_next_steps,
                "soc_value": _soc_value_for_group(group_key),
                "recommendation": _soc_recommendation_for_group(group_key),
            }
        )

    return sorted(entries, key=lambda entry: (entry["group_key"] != final_group, _risk_rank(entry["risk"])))

def _first_auth_direction_from_df(df_items: pd.DataFrame) -> Dict[str, Any]:
    auth_df = _build_auth_directions_df(df_items)

    if auth_df.empty:
        return {}

    row = auth_df.iloc[0].to_dict()
    return {
        "source": row.get("Источник") or "—",
        "target": row.get("Цель") or "—",
        "direction": f"{row.get('Источник', '—')} → {row.get('Цель', '—')}",
        "flow": _safe_int(row.get("Flow"), 0),
        "extra": f"уникальных исходных портов: {_format_scalar(row.get('Уникальных исходных портов'))}",
    }


def _build_pcap_soc_record(result_item: Dict[str, Any]) -> Dict[str, Any]:
    response = result_item.get("response") or {}
    filename = str(result_item.get("filename") or _safe_get(response, "pcap_info", "filename", default="PCAP")).strip()

    pcap_info = response.get("pcap_info", {}) or {}
    ingestion_summary = response.get("ingestion_summary", {}) or {}
    postprocess_summary = response.get("postprocess_summary", {}) or {}

    final_verdict = str(postprocess_summary.get("final_file_verdict") or "—").strip()
    display_verdict = _display_verdict_label(final_verdict)
    group_key = _normalize_attack_group(final_verdict)
    risk_raw = (
        _safe_get(response, "narrative_payload", "risk_assessment", "risk_level", default=None)
        or _risk_for_group_key(group_key)
        or _risk_for_verdict(final_verdict)
    )
    risk = _display_risk_label(risk_raw)

    items = _pcap_items_from_response(response)
    df_items = _build_items_df(items)

    flow_count = _safe_int(
        pcap_info.get("flow_count_extracted"),
        _safe_int(
            ingestion_summary.get("model_ready_records"),
            _safe_int(postprocess_summary.get("total_items"), len(items)),
        ),
    )
    model_ready_count = _safe_int(pcap_info.get("model_ready_flow_count"), _safe_int(ingestion_summary.get("model_ready_records"), 0))
    total_items = _safe_int(postprocess_summary.get("total_items"), len(items))
    current_mitre = _pcap_current_mitre(response)
    attack_groups = _build_group_entries_for_record(response, df_items, final_verdict)

    primary_entry = attack_groups[0] if attack_groups else {}
    attack_flow_count = _safe_int(primary_entry.get("flow_count"), flow_count)

    primary_targets = primary_entry.get("targets") if primary_entry else _targets_from_items_df(df_items, group_key)
    primary_target = primary_targets[0] if primary_targets else "—"
    primary_mitre = {
        "id": attack_groups[0].get("mitre_id", "") if attack_groups else current_mitre["id"],
        "name": attack_groups[0].get("mitre_name", "") if attack_groups else current_mitre["name"],
        "label": attack_groups[0].get("mitre_label", "") if attack_groups else current_mitre["label"],
    }

    return {
        "filename": filename,
        "ok": bool(result_item.get("ok")),
        "status": response.get("status", "unknown"),
        "verdict_raw": final_verdict,
        "verdict_label": display_verdict,
        "group_key": group_key,
        "group_label": _group_label(group_key),
        "risk": str(risk or "Не определён"),
        "flow_count": flow_count,
        "attack_flow_count": attack_flow_count,
        "model_ready_count": model_ready_count,
        "total_items": total_items,
        "mitre_id": primary_mitre["id"],
        "mitre_name": primary_mitre["name"],
        "mitre_label": primary_mitre["label"],
        "next_steps": _dedupe_next_steps(_safe_get(response, "mitre_context", "predicted_next_steps", default=[]) or []),
        "targets": primary_targets,
        "directions": primary_targets,
        "primary_target": primary_target,
        "key_metrics": _group_key_metrics(response, group_key, primary_targets),
        "recommendation": _soc_recommendation_for_group(group_key),
        "attack_groups": attack_groups,
        "response": response,
        "is_benign": _is_benign_like_verdict(final_verdict),
    }


def _build_pcap_soc_groups(successful_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}

    for item in successful_results:
        record = _build_pcap_soc_record(item)

        for entry in record.get("attack_groups", []):
            group_key = entry["group_key"]
            if group_key == "benign":
                continue

            group = groups.setdefault(
                group_key,
                {
                    "group_key": group_key,
                    "group_label": entry["group_label"],
                    "risk": entry["risk"],
                    "mitre_id": entry.get("mitre_id") or "",
                    "mitre_name": entry.get("mitre_name") or "",
                    "file_count": 0,
                    "filenames": [],
                    "flow_total": 0,
                    "targets": set(),
                    "directions": set(),
                    "key_metrics": set(),
                    "next_steps": [],
                    "soc_value": entry["soc_value"],
                    "recommendation": entry["recommendation"],
                },
            )

            group["file_count"] += 1
            group["filenames"].append(record["filename"])
            group["flow_total"] += _safe_int(entry.get("flow_count"), 0)
            group["risk"] = min([group["risk"], entry["risk"]], key=_risk_rank)

            if not group.get("mitre_id") and entry.get("mitre_id"):
                group["mitre_id"] = entry["mitre_id"]
                group["mitre_name"] = entry.get("mitre_name") or ""

            for target in entry.get("targets", []):
                group["targets"].add(target)

            for direction in entry.get("directions", []):
                group["directions"].add(direction)

            for metric in entry.get("key_metrics", []):
                group["key_metrics"].add(metric)

            group["next_steps"].extend(entry.get("next_steps", []))

    result = []
    for group in groups.values():
        result.append(
            {
                "group_key": group["group_key"],
                "group_label": group["group_label"],
                "risk": group["risk"],
                "mitre_id": group.get("mitre_id") or "",
                "mitre_name": group.get("mitre_name") or "",
                "file_count": group["file_count"],
                "filenames": _dedupe_strings(group["filenames"]),
                "flow_total": group["flow_total"],
                "targets": sorted(group["targets"]),
                "directions": sorted(group["directions"]),
                "key_metrics": sorted(group["key_metrics"]),
                "next_steps": _dedupe_next_steps(group["next_steps"]),
                "soc_value": group["soc_value"],
                "recommendation": group["recommendation"],
            }
        )

    return sorted(result, key=lambda group: (_risk_rank(group["risk"]), group["group_label"]))


def _render_short_list(values: List[str], limit: int = 6) -> None:
    for value in values[:limit]:
        st.markdown(f"- `{value}`")
    if len(values) > limit:
        st.caption(f"Показано {limit} из {len(values)}; ещё {len(values) - limit}.")


def _render_pcap_group_card(group: Dict[str, Any]) -> None:
    with st.container(border=True):
        title = group["group_label"]
        mitre = f"{group.get('mitre_id')} — {group.get('mitre_name')}" if group.get("mitre_id") and group.get("mitre_name") else group.get("mitre_id") or "—"
        st.markdown(f"### {title}")
        st.markdown(
            f"`Риск: {group['risk']}` "
            f"`Файлов/chunks: {group['file_count']}` "
            f"`Атакующие flow: {group['flow_total'] or '—'}`"
        )
        if mitre != "—":
            st.markdown(f"**MITRE:** {mitre}")

        targets = group.get("targets") or group.get("directions") or []
        if targets:
            st.markdown("**Цели / направления:**")
            _render_short_list(targets, limit=6)

        filenames = group.get("filenames") or []
        if filenames:
            st.markdown("**Файлы/chunks:**")
            _render_short_list(filenames, limit=5)

        key_metrics = group.get("key_metrics") or []
        if key_metrics:
            st.markdown("**Ключевые признаки:**")
            _render_short_list(key_metrics, limit=4)

        st.markdown("**Значение для SOC:**")
        st.write(group["soc_value"])
        st.markdown("**Рекомендуемая проверка:**")
        st.write(group["recommendation"])


def _render_batch_mitre(groups: List[Dict[str, Any]]) -> None:
    if not groups:
        return

    st.markdown("## MITRE ATT&CK по загруженным PCAP")
    rows: List[Dict[str, Any]] = []

    for group in groups:
        next_steps = group.get("next_steps") or []
        if next_steps:
            next_summary = "; ".join(
                f"{step.get('short_id') or step.get('technique_id') or step.get('id')} — {step.get('name', '—')}"
                for step in next_steps[:3]
            )
            checks = "; ".join(_next_step_soc_check(step) for step in next_steps[:2])
        else:
            next_summary = "—"
            checks = "—"

        technique = group.get("mitre_id") or "—"
        rows.append(
            {
                "Группа": group["group_label"],
                "Текущая техника": technique,
                "Название": group.get("mitre_name") or "—",
                "Файлов/chunks": group.get("file_count"),
                "Возможное развитие": next_summary,
                "Что проверить заранее": checks,
            }
        )

    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def _render_pcap_soc_overview(successful_results: List[Dict[str, Any]], failed_results: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    failed_results = failed_results or []
    groups = _build_pcap_soc_groups(successful_results)
    records = [_build_pcap_soc_record(item) for item in successful_results]

    st.markdown("## SOC-сводка по загруженным PCAP")

    total_flow = sum(_safe_int(record.get("flow_count"), 0) for record in records)
    risk = min([group["risk"] for group in groups], key=_risk_rank) if groups else "Низкий"
    group_labels = ", ".join(group["group_label"] for group in groups) if groups else "атакующие группы не выявлены"

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Обработано PCAP/chunks", len(successful_results) + len(failed_results))
    c2.metric("Успешно обработано", len(successful_results))
    c3.metric("Ошибок обработки", len(failed_results))
    c4.metric("Итоговый риск", risk)

    c5, c6, c7 = st.columns(3)
    c5.metric("Группы атак", len(groups))
    c6.metric("Всего flow", total_flow)
    c7.metric("Мультиатака", "Да" if len(groups) > 1 else "Нет")

    st.caption(
        f"Обнаруженные группы атак: {group_labels}. "
        "Сводка построена только по успешно обработанным PCAP/PCAPNG."
    )

    if not groups:
        st.success("По загруженным PCAP не выявлены подтверждённые атакующие группы.")
        return groups

    st.markdown("## Обнаруженные группы атак")
    cols = st.columns(2)
    for idx, group in enumerate(groups):
        with cols[idx % 2]:
            _render_pcap_group_card(group)

    _render_batch_mitre(groups)

    return groups


def _normalize_manual_points(raw: Any) -> List[str]:
    if raw is None:
        return []

    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]

    if isinstance(raw, str):
        text = raw.strip()

        if not text:
            return []

        # Случай, когда пришла строка вида "['a', 'b']"
        if text.startswith("[") and text.endswith("]"):
            try:
                parsed = ast.literal_eval(text)
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except Exception:
                pass

        # Случай многострочного текста
        lines = [line.strip(" -•\t") for line in text.splitlines() if line.strip()]
        if len(lines) > 1:
            return lines

        return [text]

    return [str(raw).strip()]


def _sanitize_pcap_llm_text(value: Any) -> str:
    """
    Frontend safety layer for PCAP LLM text.

    LLM may phrase MITRE next-step hypotheses too strongly.
    This page must not imply successful compromise unless backend evidence confirms it.
    """
    if value is None:
        return ""

    text = str(value)

    replacements = {
        "по текущему CSV": "по текущему PCAP/chunk",
        "в текущем CSV": "в текущем PCAP/chunk",
        "текущего CSV": "текущего PCAP/chunk",
        "данных CSV": "данных PCAP/chunk",

        "Это прогноз, а не подтвержденный факт по текущему CSV.":
            "Это прогноз по графу MITRE, а не подтверждённое действие в текущем PCAP/chunk.",
        "Это прогноз, а не подтверждённый факт по текущему CSV.":
            "Это прогноз по графу MITRE, а не подтверждённое действие в текущем PCAP/chunk.",

        "Вероятен сценарий использования валидных учётных данных после компрометации (MITRE T1078).":
            "Проверить признаки успешного входа и возможного последующего использования валидных учётных данных (MITRE T1078). В текущем PCAP/chunk успешная компрометация не подтверждена.",
        "Ожидаемое развитие: Вероятен сценарий использования валидных учётных данных после компрометации (MITRE T1078).":
            "Ожидаемое развитие: проверить признаки успешного входа и возможного последующего использования валидных учётных данных (MITRE T1078). В текущем PCAP/chunk успешная компрометация не подтверждена.",

        "после компрометации":
            "при подтверждении успешного входа по auth logs",
        "типичная тактика взлома учётных записей":
            "типичный паттерн попытки несанкционированного доступа к учётной записи",
        "типичной тактикой взлома учётных записей":
            "типичным паттерном попытки несанкционированного доступа к учётной записи",

        "Все пакеты не содержат полезной нагрузки":
            "L7 не распознан; это не доказывает отсутствие полезной нагрузки",
        "без полезной нагрузки":
            "без распознанной L7-семантики",
        "unknown_l7_count=505), что исключает легитимный или скрытый трафик":
            "unknown_l7_count=505); это показывает нераспознанный L7, но не доказывает отсутствие легитимного трафика",
        "что исключает легитимный или скрытый трафик":
            "это показывает нераспознанный L7, но не доказывает отсутствие легитимного трафика",

        "Хотя аутентификация не удалась":
            "Успешность аутентификации по PCAP не подтверждается; это нужно проверять по SSH/OpenSSH auth logs",
        "аутентификация не удалась":
            "успешность аутентификации по PCAP не подтверждена",
        "Успешных входов не было":
            "Успешные входы по PCAP не подтверждены",
        "успешных входов не было":
            "успешные входы по PCAP не подтверждены",
        "без успешного входа":
            "без подтверждения успешного входа по PCAP",
        "после успешной аутентификации":
            "при подтверждении успешной аутентификации по auth logs",

        "злоумышленник проверяет":
            "источник активности проверяет",
        "дальнейшие шаги злоумышленника":
            "возможные дальнейшие действия источника активности",
        
        "успешной компрометации":
            "подтверждённого успешного входа",
        "компрометации учётной записи":
            "риска несанкционированного доступа к учётной записи",
        "компрометации учетной записи":
            "риска несанкционированного доступа к учётной записи",
        "Атака не масштабируется":
            "В выбранном PCAP/chunk активность не показывает масштабирования",
        "Хотя аутентификация неудачна":
            "Успешность аутентификации по PCAP не подтверждена",
    }

    for old, new in replacements.items():
        text = text.replace(old, new)

    return text


def _render_mitre_block(mitre_context: Dict[str, Any], narrative_payload: Dict[str, Any]) -> None:
    st.subheader("MITRE ATT&CK")

    attack_class = mitre_context.get("attack_class_for_mitre")
    current = mitre_context.get("current_technique") or {}
    next_steps = mitre_context.get("predicted_next_steps", []) or []
    risk_level = _safe_get(narrative_payload, "risk_assessment", "risk_level", default="—")

    c1, c2 = st.columns([1, 1])

    with c1:
        st.metric("Уровень риска", risk_level)
        if not attack_class or not current:
            st.info("MITRE не активирован для benign-like файла.")
        else:
            st.markdown(f"**Класс для MITRE:** {_display_verdict_label(str(attack_class))}")
            st.markdown(f"**Текущая техника:** `{current.get('short_id', '—')}`")
            st.markdown(f"**Название:** {current.get('name', '—')}")
            if current.get("description"):
                st.caption(current["description"])

    with c2:
        st.markdown("**Возможное развитие по MITRE**")
        if not next_steps:
            st.info("Следующие шаги не определены.")
        else:
            df = pd.DataFrame(
                [
                    {
                        "Техника": step.get("short_id") or step.get("technique_id"),
                        "Название": step.get("name"),
                        "Приоритет ручной проверки": step.get("probability"),
                        "Основание": _display_reason_label(step.get("reason")),
                    }
                    for step in next_steps
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)


def _render_llm_report(llm_data: Optional[Dict[str, Any]]) -> None:
    st.subheader("Текстовый аналитический отчёт")

    if not llm_data:
        st.info("Отчёт ещё не сформирован.")
        return

    if not llm_data.get("ok", False):
        st.error("LLM-отчет вернул ошибку.")
        st.json(llm_data)
        return

    st.markdown("**Краткий аналитический вывод**")
    st.write(_sanitize_pcap_llm_text(llm_data.get("executive_summary_ru") or "—"))

    plain = llm_data.get("plain_language_interpretation_ru")
    if plain:
        st.markdown("**Объяснение простым языком**")
        st.write(_sanitize_pcap_llm_text(plain))

    st.markdown("**Рекомендации**")
    st.write(_sanitize_pcap_llm_text(llm_data.get("recommendation_text_ru") or "—"))

    manual = llm_data.get("manual_validation_points_ru")
    manual_points = _normalize_manual_points(manual)

    if manual_points:
        with st.expander("Что проверить вручную"):
            for idx, point in enumerate(manual_points, start=1):
                st.markdown(f"{idx}. {_sanitize_pcap_llm_text(point)}")




def _selected_key_suffix() -> str:
    signature = str(st.session_state.get("pcap_selected_signature") or "pcap")
    return hashlib.sha1(signature.encode("utf-8")).hexdigest()[:10]


def _selected_record_from_response(selected_result: Dict[str, Any]) -> Dict[str, Any]:
    return _build_pcap_soc_record(selected_result)


def _what_happened_text(record: Dict[str, Any]) -> str:
    group_key = record.get("group_key")
    target = record.get("primary_target") or "цель не определена"
    flow = record.get("attack_flow_count") or record.get("flow_count") or "—"

    if group_key == "ddos":
        return (
            f"Зафиксирована DDoS-активность против {target}. В выбранном PCAP/chunk обнаружено "
            f"{flow} flow-потоков. Проверить распределённость источников и фактическую доступность сервиса."
        )
    if group_key == "dos":
        return (
            f"Зафиксирована DoS/service-pressure активность против {target}. В выбранном PCAP/chunk обнаружено "
            f"{flow} flow-потоков. Профиль указывает на нагрузку на целевой сервис."
        )
    if group_key == "password":
        return (
            f"Зафиксированы повторные SSH-подключения по направлению {target}. Объём наблюдения: {flow} flow. "
            "Поведение соответствует попыткам подбора пароля, но успешный вход не подтверждается этим PCAP сам по себе."
        )
    if group_key == "brute_force":
        return (
            f"Зафиксирована плотная серия SSH-попыток по направлению {target}. Объём наблюдения: {flow} flow. "
            "Проверять successful login только по SSH/auth logs."
        )
    if group_key == "scanning":
        return (
            f"Зафиксировано сканирование по направлению {target}. Flow-потоки: {flow}. "
            "Проверить разрешённость активности и список затронутых портов."
        )
    if group_key == "reconnaissance":
        return (
            f"Зафиксирована разведывательная активность по направлению {target}. Flow-потоки: {flow}. "
            "Проверить масштаб портов/сервисов и последующие обращения к найденным сервисам."
        )
    if group_key == "benign":
        return "По выбранному PCAP/chunk атакующие группы не подтверждены; трафик выглядит benign-like по текущему backend verdict."

    return (
        f"Backend verdict для выбранного PCAP/chunk: {record.get('verdict_label', 'не определено')}. "
        "Проверить структурированные evidence и raw rows ниже."
    )


def _render_selected_pcap_detail(selected_result: Dict[str, Any]) -> None:
    record = _selected_record_from_response(selected_result)
    response = selected_result.get("response") or {}
    pcap_info = response.get("pcap_info", {}) or {}
    status = response.get("status", record.get("status", "unknown"))

    st.markdown("## Детальный разбор выбранного PCAP/chunk")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Вердикт", record.get("verdict_label") or "—")
    c2.metric("Риск", record.get("risk") or "—")
    c3.metric("Атакующие flow", record.get("attack_flow_count") or "—")
    c4.metric("Всего flow", record.get("flow_count") or "—")

    st.caption(f"Статус обработки: {status}")

    with st.container(border=True):
        st.markdown(f"**Файл:** `{record.get('filename') or pcap_info.get('filename') or '—'}`")
        mitre = record.get("mitre_label") or "—"
        if mitre != "—":
            st.markdown(f"**MITRE:** {mitre}")
        else:
            st.markdown("**MITRE:** не определено")

        target = record.get("primary_target") or "—"
        st.markdown(f"**Источник / цель / направление:** `{target}`")
        st.markdown("**Что произошло:**")
        st.write(_what_happened_text(record))
        st.markdown("**Что проверить:**")
        st.write(record.get("recommendation") or "Проверить PCAP evidence и связанные события.")

        metrics = record.get("key_metrics") or []
        if metrics:
            st.markdown("**Ключевые признаки:**")
            for item in metrics[:5]:
                st.markdown(f"- {item}")


def _render_selected_mitre_block(selected_result: Dict[str, Any]) -> None:
    response = selected_result.get("response") or {}
    mitre_context = response.get("mitre_context", {}) or {}
    narrative_payload = response.get("narrative_payload", {}) or {}
    current = mitre_context.get("current_technique") or {}
    next_steps = _dedupe_next_steps(mitre_context.get("predicted_next_steps", []) or [])

    st.markdown("## MITRE ATT&CK выбранного PCAP/chunk")

    if not current:
        st.info("MITRE technique для выбранного PCAP/chunk не определена в structured response.")
        return

    c1, c2 = st.columns([1, 1])
    with c1:
        st.metric("Риск", _display_risk_label(_safe_get(narrative_payload, "risk_assessment", "risk_level", default="—")))
        st.markdown(f"**Текущая техника:** `{current.get('short_id') or current.get('technique_id') or '—'}`")
        st.markdown(f"**Название:** {current.get('name') or '—'}")
    with c2:
        if next_steps:
            st.markdown("**Возможное развитие**")
            for step in next_steps:
                technique = step.get("short_id") or step.get("technique_id") or step.get("id") or "—"
                name = step.get("name") or "—"
                st.markdown(
                    f"- `{technique}` — {name}; оценка по графу: {_format_score_percent(step)}"
                )
                st.caption(_next_step_soc_check(step))
        else:
            st.info("Возможное развитие по графу для выбранного PCAP/chunk не определено.")


def _render_selected_pcap_llm_section(
    selected_result: Dict[str, Any],
    api_base_url: str,
    timeout_sec: int,
) -> None:
    response = selected_result.get("response") or {}
    narrative_payload = response.get("narrative_payload", {}) or {}
    request_signature = selected_result.get("request_signature") or st.session_state.get("pcap_request_signature") or "pcap_ui_fallback"
    suffix = _selected_key_suffix()

    st.markdown("## LLM-отчёт по выбранному PCAP/chunk")

    if not narrative_payload:
        st.info("narrative_payload отсутствует в response; LLM-отчёт по выбранному PCAP/chunk недоступен.")
        return

    if st.button(
        "Сгенерировать LLM-отчёт по выбранному PCAP/chunk",
        key=f"pcap_llm_button_{suffix}",
        width="stretch",
    ):
        try:
            with st.spinner("Формируется LLM-отчёт по выбранному PCAP/chunk..."):
                llm_response = _call_llm_summary(
                    api_base_url=api_base_url,
                    narrative_payload=narrative_payload,
                    timeout_sec=timeout_sec,
                    request_signature=request_signature,
                )
                st.session_state["pcap_llm_response"] = llm_response
            st.success("LLM-отчёт сформирован.")
        except requests.HTTPError as e:
            detail = None
            try:
                detail = e.response.json()
            except Exception:
                detail = e.response.text if e.response is not None else str(e)
            st.error(f"HTTP error при генерации LLM-отчёта: {detail}")
        except Exception as e:
            st.error(f"Ошибка генерации LLM-отчёта: {e}")

    _render_llm_report(st.session_state.get("pcap_llm_response"))


def _render_preview_flow_expander(df_items: pd.DataFrame) -> None:
    if df_items.empty:
        return

    suffix = _selected_key_suffix()
    with st.expander("Preview flow / raw rows / техническая проверка", expanded=False):
        st.caption("Raw row-level данные оставлены как drill-down для ручной проверки.")

        f1, f2, f3, f4 = st.columns(4)
        with f1:
            class_options = ["Все"] + sorted([str(x) for x in df_items["final_class"].dropna().unique().tolist()])
            selected_class = st.selectbox("Финальный класс", class_options, index=0, key=f"pcap_preview_class_{suffix}")
        with f2:
            protocol_values = df_items["protocol"].dropna().unique().tolist()
            protocol_options = ["Все"] + sorted(
                {_format_scalar(x) for x in protocol_values if _format_scalar(x) != "—"},
                key=str,
            )
            selected_protocol = st.selectbox("Протокол", protocol_options, index=0, key=f"pcap_preview_protocol_{suffix}")
        with f3:
            l7_options = ["Все"] + sorted([str(x) for x in df_items["l7_label"].dropna().unique().tolist()])
            selected_l7 = st.selectbox("L7 label", l7_options, index=0, key=f"pcap_preview_l7_{suffix}")
        with f4:
            only_suppressed = st.checkbox("Только suppressed", value=False, key=f"pcap_preview_suppressed_{suffix}")

        f5, f6, f7 = st.columns(3)
        with f5:
            only_alerts = st.checkbox("Только не-Benign", value=False, key=f"pcap_preview_alerts_{suffix}")
        with f6:
            only_changed = st.checkbox("Только изменённые postprocess", value=False, key=f"pcap_preview_changed_{suffix}")
        with f7:
            search_ip = st.text_input("Поиск по IP", value="", key=f"pcap_preview_ip_{suffix}").strip()

        view_df = df_items.copy()
        if selected_class != "Все":
            view_df = view_df[view_df["final_class"].fillna("") == selected_class]
        if selected_protocol != "Все":
            view_df = view_df[view_df["protocol"].fillna("").astype(str) == selected_protocol]
        if selected_l7 != "Все":
            view_df = view_df[view_df["l7_label"].fillna("") == selected_l7]
        if only_suppressed:
            view_df = view_df[view_df["suppressed"] == True]
        if only_alerts:
            view_df = view_df[view_df["final_class"].fillna("Benign") != "Benign"]
        if only_changed:
            view_df = view_df[view_df["final_class"].fillna("") != view_df["original_class"].fillna("")]
        if search_ip:
            mask = (
                view_df["src_ip"].fillna("").str.contains(search_ip, case=False, regex=False)
                | view_df["dst_ip"].fillna("").str.contains(search_ip, case=False, regex=False)
            )
            view_df = view_df[mask]

        st.caption(f"Показано flow: {len(view_df)} из {len(df_items)}")
        st.dataframe(
            view_df,
            width="stretch",
            hide_index=True,
            column_config={
                "probability": st.column_config.NumberColumn("probability", format="%.4f"),
                "processing_time_ms": st.column_config.NumberColumn("processing_time_ms", format="%.2f"),
            },
        )

        csv_bytes = view_df.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            "Скачать preview CSV",
            data=csv_bytes,
            file_name="pcap_flow_preview.csv",
            mime="text/csv",
            key=f"pcap_preview_download_{suffix}",
        )

def _is_noise_ip(value: Any) -> bool:
    text = _format_scalar(value)

    if text in {"—", "", "None", "null"}:
        return True

    try:
        ip = ipaddress.ip_address(text)
    except Exception:
        return False

    return bool(
        ip.is_unspecified
        or ip.is_multicast
        or ip.is_loopback
        or ip.is_reserved
        or text == "255.255.255.255"
    )


def _clean_target_list(values: List[str]) -> List[str]:
    cleaned: List[str] = []
    seen = set()

    for value in values:
        text = str(value).strip()
        if not text or text == "—":
            continue

        # Не пропускаем всю строку только из-за TCP/UDP,
        # проверяем IP-части отдельно.
        parts = (
            text.replace("→", " ")
            .replace("/", " ")
            .replace(":", " ")
            .split()
        )

        noisy = False
        for part in parts:
            if part.count(".") == 3 and _is_noise_ip(part):
                noisy = True
                break

        if noisy:
            continue

        if text not in seen:
            cleaned.append(text)
            seen.add(text)

    return cleaned


def _extract_flood_targets(response: Dict[str, Any]) -> List[Dict[str, Any]]:
    post = response.get("postprocess_summary", {}) or {}
    rows = post.get("flood_targets_preview", []) or []

    result: List[Dict[str, Any]] = []

    for row in rows:
        if not isinstance(row, dict):
            continue

        dst_ip = row.get("dst_ip") or row.get("target_ip")
        if _is_noise_ip(dst_ip):
            continue

        flow_count = _safe_int(row.get("flow_count") or row.get("flows"), 0)
        target_share = _safe_float(row.get("target_share"), 0.0)

        if flow_count < 5 and target_share < 0.01:
            continue

        target = _endpoint_label(
            dst_ip,
            row.get("dst_port") or row.get("port"),
            row.get("protocol"),
        )

        result.append(
            {
                "target": target,
                "flow": row.get("flow_count") or row.get("flows") or row.get("total_flows"),
                "target_share": row.get("target_share"),
                "unique_src_ips": row.get("unique_src_ips"),
            }
        )

    return result

def _extract_scan_pairs(response: Dict[str, Any]) -> List[Dict[str, Any]]:
    post = response.get("postprocess_summary", {}) or {}
    rows = post.get("scan_pairs_preview", []) or []

    result: List[Dict[str, Any]] = []

    for row in rows:
        if not isinstance(row, dict):
            continue

        src_ip = row.get("src_ip")
        dst_ip = row.get("dst_ip")

        if _is_noise_ip(src_ip) or _is_noise_ip(dst_ip):
            continue

        ports = _safe_int(row.get("unique_dst_ports") or row.get("dst_ports") or row.get("ports"), 0)
        flow = _safe_int(row.get("flow_count") or row.get("flows"), 0)
        pair_share = _safe_float(row.get("pair_share"), 0.0)

        if ports < 10 and flow < 20 and pair_share < 0.05:
            continue

        protocol = _protocol_label(row.get("protocol"))

        direction = f"{_format_scalar(src_ip)} → {_format_scalar(dst_ip)}"
        if protocol != "—":
            direction = f"{direction} / {protocol}"

        result.append(
            {
                "direction": direction,
                "ports": ports,
                "flow": flow,
                "sample_ports": row.get("sample_dst_ports") or row.get("sample_ports"),
            }
        )

    return result

def _extract_auth_directions(response: Dict[str, Any]) -> List[Dict[str, Any]]:
    items = _pcap_items_from_response(response)
    df = _build_items_df(items if isinstance(items, list) else [])

    if df.empty:
        return []

    rows: List[Dict[str, Any]] = []

    for _, row in df.iterrows():
        final_class = _format_scalar(row.get("final_class"))
        final_group = _normalize_attack_group(final_class)
        l7_label = _format_scalar(row.get("l7_label")).lower()
        dst_port = _format_scalar(row.get("dst_port"))
        src_ip = row.get("src_ip")
        dst_ip = row.get("dst_ip")

        is_auth_flow = (
            final_group in {"password", "brute_force"}
            or dst_port == "22"
            or l7_label == "ssh"
        )

        if not is_auth_flow:
            continue

        if _is_noise_ip(src_ip) or _is_noise_ip(dst_ip):
            continue

        rows.append(
            {
                "type": _display_verdict_label(final_class),
                "source": _format_scalar(src_ip),
                "target": _endpoint_label(dst_ip, row.get("dst_port"), row.get("protocol")),
                "src_port": _format_scalar(row.get("src_port")),
                "flow": 1,
            }
        )

    if not rows:
        return []

    df_auth = pd.DataFrame(rows)

    grouped = (
        df_auth.groupby(["type", "source", "target"], dropna=False)
        .agg(
            flow=("flow", "sum"),
            unique_src_ports=("src_port", lambda values: len({v for v in values if v != "—"})),
        )
        .reset_index()
    )

    return grouped.to_dict("records")


def _render_suspicious_evidence_block(response: Dict[str, Any]) -> None:
    post = response.get("postprocess_summary", {}) or {}
    verdict = str(post.get("final_file_verdict") or "")
    group_key = _normalize_attack_group(verdict)

    st.subheader("Подтверждение по выбранному PCAP/chunk")

    if group_key in {"ddos", "dos"}:
        targets = _extract_flood_targets(response)

        if not targets:
            st.info("Подтверждённые цели нагрузки не извлечены из structured payload.")
            return

        for idx, item in enumerate(targets, start=1):
            with st.container(border=True):
                st.markdown(f"**{idx}. Цель: `{item.get('target', '—')}`**")

                c1, c2, c3 = st.columns(3)
                c1.metric("Flow", _format_scalar(item.get("flow")))
                c2.metric("Unique source IP", _format_scalar(item.get("unique_src_ips")))
                c3.metric("Target share", _format_pct(item.get("target_share")))

                st.caption(
                    "Проверить доступность сервиса, логи firewall/upstream, rate limiting "
                    "и признаки spoofed/random-source traffic."
                )

    elif group_key in {"scanning", "reconnaissance"}:
        pairs = _extract_scan_pairs(response)

        if not pairs:
            st.info("Подтверждённые scan/recon направления не извлечены из structured payload.")
            return

        for idx, item in enumerate(pairs, start=1):
            with st.container(border=True):
                st.markdown(f"**{idx}. Направление: `{item.get('direction', '—')}`**")

                c1, c2, c3 = st.columns(3)
                c1.metric("Порты", _format_scalar(item.get("ports")))
                c2.metric("Flow", _format_scalar(item.get("flow")))
                c3.metric("Sample ports", _format_scalar(item.get("sample_ports")))

                st.caption(
                    "Проверить разрешённость сканирования, список затронутых портов "
                    "и последующие обращения к найденным сервисам."
                )

    elif group_key in {"password", "brute_force"}:
        auth_rows = _extract_auth_directions(response)

        if not auth_rows:
            st.info("SSH-направление не извлечено из preview flow.")
            return

        for idx, item in enumerate(auth_rows, start=1):
            with st.container(border=True):
                st.markdown(
                    f"**{idx}. SSH-направление: `{item.get('source', '—')} → {item.get('target', '—')}`**"
                )

                c1, c2, c3 = st.columns(3)
                c1.metric("Тип", item.get("type", "—"))
                c2.metric("Flow / попытки", _format_scalar(item.get("flow")))
                c3.metric("Уникальные исходные порты", _format_scalar(item.get("unique_src_ports")))

                st.caption(
                    "Проверить SSH/OpenSSH auth logs, failed/successful login events, "
                    "целевые учётные записи и частоту попыток."
                )

    else:
        st.info("Для выбранного PCAP/chunk нет подтверждённых атакующих целей или направлений.")


st.title("Анализ PCAP")
st.caption("Загрузка PCAP/PCAPNG для SOC-анализа сетевого трафика через ATLAS-Gen pipeline.")

if "api_base" not in st.session_state:
    st.session_state["api_base"] = DEFAULT_API_BASE

api_base_url = str(st.session_state.get("api_base") or DEFAULT_API_BASE).rstrip("/")
timeout_sec = DEFAULT_TIMEOUT_SEC
include_items = DEFAULT_INCLUDE_ITEMS

uploaded_files_raw = st.file_uploader(
    "Загрузите один или несколько PCAP-файлов",
    type=["pcap", "pcapng"],
    accept_multiple_files=True,
    help="Можно выбрать несколько PCAP/PCAPNG файлов. Каждый файл будет отправлен в /predict_pcap отдельным запросом.",
)

uploaded_files = uploaded_files_raw or []

current_upload_signature = "|".join(
    _make_request_signature(uploaded_file.name, uploaded_file.getvalue())
    for uploaded_file in uploaded_files
)

if "pcap_current_upload_signature" not in st.session_state:
    st.session_state["pcap_current_upload_signature"] = ""

if st.session_state["pcap_current_upload_signature"] != current_upload_signature:
    st.session_state["pcap_current_upload_signature"] = current_upload_signature
    st.session_state["pcap_response"] = None
    st.session_state["pcap_llm_response"] = None
    st.session_state["pcap_request_signature"] = None
    st.session_state["pcap_batch_results"] = []
    st.session_state["pcap_selected_signature"] = None

analyze_clicked = st.button("Запустить анализ", type="primary", width="stretch")

if "pcap_response" not in st.session_state:
    st.session_state["pcap_response"] = None

if "pcap_llm_response" not in st.session_state:
    st.session_state["pcap_llm_response"] = None

if "pcap_request_signature" not in st.session_state:
    st.session_state["pcap_request_signature"] = None

if "pcap_batch_results" not in st.session_state:
    st.session_state["pcap_batch_results"] = []

if "pcap_selected_signature" not in st.session_state:
    st.session_state["pcap_selected_signature"] = None

if not uploaded_files:
    st.session_state["pcap_response"] = None
    st.session_state["pcap_llm_response"] = None
    st.session_state["pcap_request_signature"] = None
    st.session_state["pcap_batch_results"] = []
    st.session_state["pcap_selected_signature"] = None

if analyze_clicked:
    if not uploaded_files:
        st.warning("Сначала загрузите один или несколько .pcap/.pcapng файлов.")
    else:
        batch_results: List[Dict[str, Any]] = []
        progress = st.progress(0.0, text="Подготовка анализа PCAP...") if len(uploaded_files) > 1 else None

        for idx, uploaded_file in enumerate(uploaded_files, start=1):
            response = None

            try:
                if progress is not None:
                    progress.progress(
                        (idx - 1) / len(uploaded_files),
                        text=f"Анализ PCAP {idx}/{len(uploaded_files)}: {uploaded_file.name}",
                    )

                with st.spinner(f"Анализ PCAP {idx}/{len(uploaded_files)}: {uploaded_file.name}"):
                    file_bytes = uploaded_file.getvalue()
                    request_signature = _make_request_signature(uploaded_file.name, file_bytes)

                    files = {
                        "file": (
                            uploaded_file.name,
                            file_bytes,
                            "application/octet-stream",
                        )
                    }

                    response = requests.post(
                        f"{api_base_url.rstrip('/')}/predict_pcap",
                        params={
                            "include_items": str(include_items).lower(),
                            "include_report_context": "true",
                        },
                        files=files,
                        timeout=timeout_sec,
                    )
                    response.raise_for_status()

                    result_json = response.json()
                    result_json["_ui_uploaded_filename"] = uploaded_file.name
                    result_json["_ui_request_signature"] = request_signature

                    batch_results.append(
                        {
                            "ok": True,
                            "filename": uploaded_file.name,
                            "request_signature": request_signature,
                            "response": result_json,
                            "error": None,
                        }
                    )

            except requests.HTTPError as e:
                detail: Any = None
                try:
                    detail = e.response.json() if e.response is not None else str(e)
                except Exception:
                    detail = e.response.text if e.response is not None else str(e)

                batch_results.append(
                    {
                        "ok": False,
                        "filename": uploaded_file.name,
                        "request_signature": None,
                        "response": None,
                        "error": detail,
                    }
                )

            except Exception as e:
                batch_results.append(
                    {
                        "ok": False,
                        "filename": uploaded_file.name,
                        "request_signature": None,
                        "response": None,
                        "error": str(e),
                    }
                )

            finally:
                if progress is not None:
                    progress.progress(
                        idx / len(uploaded_files),
                        text=f"Готово {idx}/{len(uploaded_files)} PCAP",
                    )

        if progress is not None:
            progress.empty()

        st.session_state["pcap_batch_results"] = batch_results
        st.session_state["pcap_llm_response"] = None

        successful_results = [item for item in batch_results if item.get("ok")]
        failed_results = [item for item in batch_results if not item.get("ok")]

        if successful_results:
            first_result = successful_results[0]
            st.session_state["pcap_response"] = first_result["response"]
            st.session_state["pcap_request_signature"] = first_result["request_signature"]
            st.session_state["pcap_selected_signature"] = first_result["request_signature"]

            if len(successful_results) == 1:
                st.success(f"Анализ завершён: обработано файлов 1 из {len(uploaded_files)}.")
            else:
                st.success(f"Анализ завершён: обработано файлов {len(successful_results)} из {len(uploaded_files)}.")

        else:
            st.session_state["pcap_response"] = None
            st.session_state["pcap_request_signature"] = None
            st.session_state["pcap_selected_signature"] = None
            st.error("Не удалось обработать ни один PCAP-файл.")

        if failed_results:
            with st.expander(f"Ошибки обработки PCAP: {len(failed_results)}"):
                for failed in failed_results:
                    st.markdown(f"**{failed.get('filename', 'unknown')}**")
                    st.write(failed.get("error") or "Неизвестная ошибка")

if st.session_state.get("pcap_llm_report_version") != PCAP_LLM_REPORT_VERSION:
    st.session_state["pcap_llm_response"] = None
    st.session_state["pcap_llm_report_version"] = PCAP_LLM_REPORT_VERSION


batch_results = st.session_state.get("pcap_batch_results") or []
successful_results = [item for item in batch_results if item.get("ok")]
failed_results = [item for item in batch_results if not item.get("ok")]

if successful_results:
    _render_pcap_soc_overview(successful_results, failed_results)
    st.divider()

selected_result: Optional[Dict[str, Any]] = None

if len(successful_results) > 1:
    options: List[str] = []

    for idx, item in enumerate(successful_results, start=1):
        response_payload = item.get("response") or {}
        pcap_info_payload = response_payload.get("pcap_info", {}) or {}
        postprocess_payload = response_payload.get("postprocess_summary", {}) or {}

        verdict = _display_verdict_label(str(postprocess_payload.get("final_file_verdict", "—")))
        flow_count = pcap_info_payload.get("flow_count_extracted", "—")
        filename = item.get("filename", f"PCAP {idx}")

        options.append(f"{idx}. {filename} — {verdict} — flow всего: {flow_count}")

    selected_label = st.selectbox(
        "Выберите PCAP/chunk для детального разбора",
        options,
        index=0,
        key="pcap_selected_result_label",
        help=(
            "Общая SOC-сводка выше построена по всем файлам. "
            "Здесь можно открыть технические детали конкретного PCAP/chunk."
        ),
    )

    selected_idx = options.index(selected_label)
    selected_result = successful_results[selected_idx]

    selected_signature = selected_result.get("request_signature")
    if st.session_state.get("pcap_selected_signature") != selected_signature:
        st.session_state["pcap_llm_response"] = None

    st.session_state["pcap_response"] = selected_result.get("response")
    st.session_state["pcap_request_signature"] = selected_signature
    st.session_state["pcap_selected_signature"] = selected_signature

elif len(successful_results) == 1:
    selected_result = successful_results[0]
    st.session_state["pcap_response"] = selected_result.get("response")
    st.session_state["pcap_request_signature"] = selected_result.get("request_signature")
    st.session_state["pcap_selected_signature"] = selected_result.get("request_signature")

if selected_result:
    selected_response = selected_result.get("response") or {}
    selected_items = _pcap_items_from_response(selected_response)
    selected_df_items = _build_items_df(selected_items)


    _render_selected_pcap_detail(selected_result)
    _render_selected_mitre_block(selected_result)
    _render_suspicious_evidence_block(selected_response)
    _render_selected_pcap_llm_section(selected_result, api_base_url, timeout_sec)
    _render_preview_flow_expander(selected_df_items)

