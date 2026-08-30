from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def _safe_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _safe_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first_present(*values: Any) -> Any:
    for value in values:
        if value is not None and value != "":
            return value
    return None


def _as_text(value: Any, default: str = "-") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _protocol_label(value: Any) -> str:
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    return text or "unknown"


def _severity_ru(value: Any) -> str:
    text = str(value or "").strip().lower()
    mapping = {
        "critical": "Критический",
        "high": "Высокий",
        "medium": "Средний",
        "low": "Низкий",
        "высокий": "Высокий",
        "средний": "Средний",
        "низкий": "Низкий",
    }
    return mapping.get(text, str(value or "unknown"))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_ids(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(x) for x in value if x]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(x) for x in parsed if x]
        except Exception:
            return [text]
    return []


def _pick_window_context(window: Dict[str, Any]) -> Dict[str, Any]:
    top_flood = _safe_dict(window.get("top_flood_target"))
    top_scan = _safe_dict(window.get("top_scan_pair"))

    verdict = _first_present(
        window.get("final_file_verdict"),
        window.get("primary_attack_verdict"),
    )

    if top_flood:
        return {
            "dst_ip": top_flood.get("dst_ip"),
            "dst_port": top_flood.get("dst_port"),
            "protocol": _protocol_label(top_flood.get("protocol")),
            "flow_count": top_flood.get("flow_count"),
            "target_share": top_flood.get("target_share"),
            "unique_src_ips": top_flood.get("unique_src_ips"),
        }

    if top_scan:
        return {
            "src_ip": top_scan.get("src_ip"),
            "dst_ip": top_scan.get("dst_ip"),
            "protocol": _protocol_label(top_scan.get("protocol")),
            "flow_count": top_scan.get("flow_count"),
            "unique_dst_ports": top_scan.get("unique_dst_ports"),
            "sample_dst_ports": top_scan.get("sample_dst_ports"),
        }

    return {"verdict": verdict}


def _is_confirmed_bot_like_evidence(value: Any) -> bool:
    evidence = _safe_dict(value)
    return (
        str(evidence.get("pattern_type") or "").strip() == "confirmed_bot_like_beaconing"
        and str(evidence.get("detection_stage") or "").strip().lower() == "confirmed"
    )


def _extract_bot_like_latest_evidence(incident: Dict[str, Any]) -> Dict[str, Any]:
    item = _safe_dict(incident)

    evidence = _safe_dict(item.get("evidence"))
    latest = _safe_dict(evidence.get("latest_evidence"))
    if _is_confirmed_bot_like_evidence(latest):
        return dict(latest)

    payload = _safe_dict(item.get("payload"))
    payload_evidence = _safe_dict(payload.get("evidence"))
    payload_latest = _safe_dict(payload_evidence.get("latest_evidence"))
    if _is_confirmed_bot_like_evidence(payload_latest):
        return dict(payload_latest)

    if _is_confirmed_bot_like_evidence(evidence):
        return dict(evidence)

    return {}


def _is_bot_like_incident(incident: Dict[str, Any]) -> bool:
    return bool(_extract_bot_like_latest_evidence(incident))


def _compact_scalar_list(value: Any, *, limit: int = 20) -> List[Any]:
    if value in [None, ""]:
        return []

    parsed: Any = value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = re.split(r"[,\s;]+", text)

    if not isinstance(parsed, list):
        parsed = [parsed]

    result: List[Any] = []
    seen: set[str] = set()
    for item in parsed:
        if item in [None, ""] or isinstance(item, (dict, list)):
            continue
        key = str(item).strip()
        if not key or key in seen:
            continue
        seen.add(key)
        result.append(item)
        if len(result) >= limit:
            break
    return result


def _compact_int(value: Any) -> Optional[int]:
    if value in [None, ""]:
        return None
    try:
        number = int(float(value))
        return number if number >= 0 else None
    except Exception:
        return None


def _compact_number(value: Any) -> Any:
    if value in [None, ""]:
        return None
    try:
        number = float(value)
    except Exception:
        return value if isinstance(value, str) and value.strip() else None
    if number.is_integer():
        return int(number)
    return round(number, 3)


def _bot_like_pair_from_target_key(target_key: Any) -> tuple[Optional[str], Optional[str]]:
    text = str(target_key or "")
    pair_match = re.search(
        r"((?:\d{1,3}\.){3}\d{1,3})->((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?",
        text,
    )
    if pair_match:
        return pair_match.group(1), pair_match.group(2)
    return None, None


def _bot_like_ports(value: Any) -> List[Any]:
    items = _compact_scalar_list(value, limit=50)
    numeric_ports: set[int] = set()
    other_ports: List[str] = []

    for item in items:
        text = str(item).strip()
        if not text:
            continue

        matches = re.findall(r"\b\d{1,5}\b", text)
        parsed_any = False
        for match in matches:
            try:
                port = int(match)
            except Exception:
                continue
            if 0 < port <= 65535:
                numeric_ports.add(port)
                parsed_any = True

        if not parsed_any and text not in other_ports:
            other_ports.append(text)

    return sorted(numeric_ports) + other_ports[:10]


def _format_bot_like_ports(ports: Any, protocol: Any) -> str:
    values = _bot_like_ports(ports)
    if not values:
        return "-"

    proto = _protocol_label(protocol).upper()
    suffix = f"/{proto}" if proto in {"TCP", "UDP"} else ""
    return ", ".join(f"{port}{suffix}" for port in values)


def _bot_like_report_severity(incident: Dict[str, Any]) -> str:
    value = _first_present(incident.get("severity"), incident.get("risk_level"))
    low = str(value or "").strip().lower()
    if "critical" in low or "крит" in low:
        return "Критический"
    if "high" in low or "высок" in low:
        return "Высокий"
    return "Средний"


def _compact_bot_like_incident_evidence(
    evidence: Dict[str, Any],
    incident: Dict[str, Any],
    *,
    pcap_chunks: Optional[List[Dict[str, Any]]] = None,
    incident_id: Optional[str] = None,
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    if not _is_confirmed_bot_like_evidence(evidence):
        return {}

    incident = _safe_dict(incident)
    source_from_key, target_from_key = _bot_like_pair_from_target_key(
        _first_present(evidence.get("target_key"), incident.get("target_key"))
    )
    protocol = _protocol_label(_first_present(evidence.get("protocol"), incident.get("protocol"), "TCP"))
    dst_ports = _bot_like_ports(_first_present(
        evidence.get("dst_ports"),
        evidence.get("ports"),
        evidence.get("dst_port"),
        incident.get("dst_ports"),
        incident.get("dst_port"),
    ))
    evidence_window_ids = _compact_scalar_list(evidence.get("evidence_window_ids"), limit=30)
    evidence_chunk_paths = _compact_scalar_list(evidence.get("evidence_chunk_paths"), limit=30)
    linked_pcap_chunks = _safe_list(pcap_chunks)

    evidence_window_count = _first_present(
        _compact_int(evidence.get("evidence_window_count")),
        _compact_int(evidence.get("window_count")),
        len(evidence_window_ids) if evidence_window_ids else None,
    )
    evidence_chunk_count = _first_present(
        _compact_int(evidence.get("evidence_chunk_count")),
        len(evidence_chunk_paths) if evidence_chunk_paths else None,
        len(linked_pcap_chunks) if linked_pcap_chunks else None,
    )

    caveat = str(evidence.get("caveat") or "").strip()
    if not caveat:
        caveat = "network-flow evidence: не является доказательством компрометации хоста."

    return {
        "pattern_type": evidence.get("pattern_type"),
        "detection_stage": evidence.get("detection_stage"),
        "label": _first_present(evidence.get("label"), "Bot-like / C2-like beaconing"),
        "src_ip": _first_present(evidence.get("src_ip"), evidence.get("source_ip"), source_from_key),
        "dst_ip": _first_present(evidence.get("dst_ip"), evidence.get("target_ip"), target_from_key),
        "protocol": protocol,
        "dst_ports": dst_ports,
        "ports_text": _format_bot_like_ports(dst_ports, protocol),
        "candidate_windows": _compact_number(evidence.get("candidate_windows")),
        "total_candidate_flows": _compact_number(evidence.get("total_candidate_flows")),
        "median_interval_sec": _compact_number(evidence.get("median_interval_sec")),
        "interval_jitter_sec": _compact_number(evidence.get("interval_jitter_sec")),
        "span_seconds": _compact_number(evidence.get("span_seconds")),
        "total_bytes": _compact_number(evidence.get("total_bytes")),
        "total_pkts": _compact_number(evidence.get("total_pkts")),
        "evidence_window_ids": evidence_window_ids,
        "evidence_window_count": evidence_window_count,
        "evidence_chunk_paths": evidence_chunk_paths,
        "evidence_chunk_count": evidence_chunk_count,
        "linked_pcap_chunk_count": len(linked_pcap_chunks),
        "caveat": caveat,
        "incident_id": _first_present(incident.get("incident_id"), incident.get("id"), incident_id),
        "session_id": _first_present(incident.get("session_id"), session_id),
        "severity": _first_present(incident.get("severity"), incident.get("risk_level"), "medium"),
    }


def _bot_like_facts_lines(bot_like_evidence: Dict[str, Any]) -> List[str]:
    return [
        f"- Источник: {_as_text(bot_like_evidence.get('src_ip'), 'не указан')}.",
        f"- C2/цель: {_as_text(bot_like_evidence.get('dst_ip'), 'не указана')}.",
        f"- Порты: {_as_text(bot_like_evidence.get('ports_text'), '-')}.",
        f"- Окна-кандидаты: {_as_text(bot_like_evidence.get('candidate_windows'), 'не указано')}.",
        f"- Flow-потоки: {_as_text(bot_like_evidence.get('total_candidate_flows'), 'не указано')}.",
        f"- Медианный интервал: {_as_text(bot_like_evidence.get('median_interval_sec'), 'не указано')} sec.",
        f"- Разброс интервала: {_as_text(bot_like_evidence.get('interval_jitter_sec'), 'не указано')} sec.",
        f"- Период наблюдения: {_as_text(bot_like_evidence.get('span_seconds'), 'не указано')} sec.",
        f"- Байты/пакеты: {_as_text(bot_like_evidence.get('total_bytes'), 'не указано')} / {_as_text(bot_like_evidence.get('total_pkts'), 'не указано')}.",
        f"- Окна подтверждения: {_as_text(bot_like_evidence.get('evidence_window_count'), 'не указано')}.",
        f"- PCAP chunks подтверждения: {_as_text(bot_like_evidence.get('evidence_chunk_count'), 'не указано')}.",
    ]


def _bot_like_recommendation_lines() -> List[str]:
    return [
        "- Проверить процесс-источник на endpoint.",
        "- Проверить endpoint logs, firewall/proxy logs и журналы сетевых средств контроля.",
        "- Проверить легитимность назначения / C2-цели.",
        "- Сопоставить повторяющиеся соединения по времени, портам и направлению.",
        "- Сохранить PCAP/evidence ZIP.",
        "- Не изолировать хост автоматически; изоляция только при подтверждении host evidence.",
    ]


def _bot_like_validation_lines() -> List[str]:
    return [
        "- Наличие повторяющихся соединений к тем же портам в соседних/последующих окнах.",
        "- Процесс на источнике, который инициирует соединения.",
        "- Репутацию/роль назначения.",
        "- Журналы firewall/proxy/endpoint.",
        "- Содержимое PCAP как evidence, без вывода о payload compromise.",
    ]


def _build_bot_like_llm_text(
    *,
    bot_like_evidence: Dict[str, Any],
    incident: Dict[str, Any],
    incident_id: str,
    session_id: str,
) -> str:
    risk = _bot_like_report_severity(incident)
    src_ip = _as_text(bot_like_evidence.get("src_ip"), "не указан")
    dst_ip = _as_text(bot_like_evidence.get("dst_ip"), "не указана")
    protocol = _as_text(bot_like_evidence.get("protocol"), "TCP")
    ports_text = _as_text(bot_like_evidence.get("ports_text"), "-")

    lines = [
        "Краткая интерпретация:",
        "- Обнаружен Bot-like / C2-like beaconing.",
        f"- Один источник {src_ip} повторно обращался к одному узлу назначения {dst_ip} по {protocol} через устойчивый набор портов: {ports_text}.",
        "- Подтверждение сформировано cross-window анализом; это network-flow evidence, не является доказательством компрометации хоста.",
        f"- Incident ID: {incident_id}. Session ID: {session_id}.",
    ]
    lines.extend(_bot_like_facts_lines(bot_like_evidence))
    lines.append("- Для Bot-like в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена; Neo4j next steps не выводятся.")
    lines.extend([
        "",
        "Риск:",
        f"- {risk} для confirmed Bot-like beaconing; это сетевой признак, host-level выводы требуют отдельного host evidence.",
        "",
        "Рекомендации по реагированию:",
    ])
    lines.extend(_bot_like_recommendation_lines())
    lines.extend([
        "",
        "Что проверить:",
    ])
    lines.extend(_bot_like_validation_lines())
    return "\n".join(lines)


def _build_bot_like_deterministic_sections(
    *,
    incident_id: str,
    session_id: str,
    incident: Dict[str, Any],
    bot_like_evidence: Dict[str, Any],
) -> Dict[str, str]:
    risk = _bot_like_report_severity(incident)
    summary_lines = [
        "Обнаружен Bot-like / C2-like beaconing по confirmed latest_evidence.",
        "Подтверждение сформировано cross-window анализом.",
        "Это network-flow evidence, не является доказательством компрометации хоста.",
        f"Риск: {risk}.",
        "Для Bot-like в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена.",
    ]
    technical_lines = [
        f"Session ID: `{session_id}`.",
        f"Incident ID: `{incident_id}`.",
        "Bot-like / C2-like beaconing evidence:",
    ]
    technical_lines.extend(_bot_like_facts_lines(bot_like_evidence))

    recommendations = _bot_like_recommendation_lines()
    validation = _bot_like_validation_lines()

    return {
        "executive_summary_ru": "\n".join(summary_lines),
        "technical_summary_ru": "\n".join(technical_lines),
        "mitre_summary_ru": "Для confirmed Bot-like beaconing техника MITRE ATT&CK не назначена; predicted next steps и related techniques не выводятся.",
        "recommended_actions_ru": "\n".join(recommendations),
        "recommendations_ru": "\n".join(recommendations),
        "manual_validation_plan_ru": "\n".join(validation),
        "limitations_ru": "Network-flow evidence не является доказательством компрометации хоста.",
        "confirmed_findings_ru": "\n".join(summary_lines + _bot_like_facts_lines(bot_like_evidence)),
    }


_TECHNIQUE_BY_ATTACK_CLASS: Dict[str, Dict[str, Any]] = {
    "DDoS": {
        "id": "T1498",
        "short_id": "T1498",
        "technique_id": "T1498",
        "name": "Network Denial of Service",
    },
    "DoS": {
        "id": "T1499",
        "short_id": "T1499",
        "technique_id": "T1499",
        "name": "Endpoint Denial of Service",
    },
    "scanning": {
        "id": "T1046",
        "short_id": "T1046",
        "technique_id": "T1046",
        "name": "Network Service Discovery",
    },
    "Reconnaissance": {
        "id": "T1595",
        "short_id": "T1595",
        "technique_id": "T1595",
        "name": "Active Scanning",
    },
    "password": {
        "id": "T1110.001",
        "short_id": "T1110.001",
        "technique_id": "T1110.001",
        "name": "Password Guessing",
        "parent_technique_id": "T1110",
    },
    "Brute Force": {
        "id": "T1110",
        "short_id": "T1110",
        "technique_id": "T1110",
        "name": "Brute Force",
    },
}


def _normalize_attack_class(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    low = text.lower().replace("_", " ").replace("-", " ")
    if not low:
        return None
    if "benign" in low or low in {"normal", "нормальный"}:
        return "Benign"
    if "bot" in low:
        return "Bot"
    if "ddos" in low:
        return "DDoS"
    if "network denial of service" in low:
        return "DDoS"
    if "endpoint denial of service" in low:
        return "DoS"
    if "brute" in low:
        return "Brute Force"
    if "password" in low or "подбор пар" in low:
        return "password"
    if "recon" in low or "развед" in low:
        return "Reconnaissance"
    if "scan" in low or "скан" in low:
        return "scanning"
    if low == "dos" or " dos" in f" {low}":
        return "DoS"
    return None


def _extract_attack_class_from_item(item: Dict[str, Any]) -> Optional[str]:
    if not isinstance(item, dict):
        return None

    if _is_bot_like_incident(item):
        return "Bot"

    for key in [
        "attack_class",
        "attack_type",
        "dominant_attack_class",
        "dominant_verdict",
        "final_file_verdict",
        "primary_attack_verdict",
        "verdict",
        "predicted_class",
    ]:
        attack_class = _normalize_attack_class(item.get(key))
        if attack_class:
            return attack_class

    payload = item.get("payload")
    if isinstance(payload, dict):
        return _extract_attack_class_from_item(payload)

    return None


def _technique_from_attack_class(attack_class: Optional[str]) -> Dict[str, Any]:
    if attack_class in {"Bot", "Benign"}:
        return {}
    return dict(_TECHNIQUE_BY_ATTACK_CLASS.get(str(attack_class or ""), {}))


def _technique_id_of(technique: Dict[str, Any]) -> Optional[str]:
    if not isinstance(technique, dict):
        return None
    value = _first_present(
        technique.get("short_id"),
        technique.get("technique_id"),
        technique.get("id"),
    )
    return str(value).strip() if value not in (None, "") else None


def _normalize_current_technique_for_attack_class(
    technique: Dict[str, Any],
    attack_class: Optional[str],
) -> Dict[str, Any]:
    if attack_class in {"Bot", "Benign"}:
        return {}

    normalized = dict(technique or {})
    current_id = _technique_id_of(normalized)

    if attack_class == "password":
        # Product logic: password/current = T1110.001 Password Guessing,
        # but graph next steps may be taken from parent T1110.
        if current_id in {None, "", "T1110", "T1110.001"}:
            return {
                "id": "T1110.001",
                "short_id": "T1110.001",
                "technique_id": "T1110.001",
                "name": "Password Guessing",
                "parent_technique_id": "T1110",
            }

    if attack_class == "Brute Force":
        if current_id in {None, "", "T1110.001", "T1110.003", "T1110"}:
            return {
                "id": "T1110",
                "short_id": "T1110",
                "technique_id": "T1110",
                "name": "Brute Force",
            }

    return normalized


def _next_steps_source_technique_id(
    current_technique: Dict[str, Any],
    attack_class: Optional[str],
) -> Optional[str]:
    if attack_class == "password":
        return "T1110"

    current_id = _technique_id_of(current_technique)
    if current_id == "T1110.001":
        return "T1110"

    return current_id


def _is_valid_graph_next_step(
    *,
    current_technique: Dict[str, Any],
    attack_class: Optional[str],
    step: Dict[str, Any],
) -> bool:
    step_id = _technique_id_of(step)
    if not step_id:
        return False

    relationship_type = str(
        _first_present(
            step.get("relationship_type"),
            step.get("relationship"),
            step.get("edge_type"),
            step.get("relation_type"),
            "",
        )
    ).upper()

    if relationship_type == "RELATED_TECHNIQUE":
        return False

    source_id = _next_steps_source_technique_id(current_technique, attack_class)

    if source_id and step_id == source_id:
        return False

    # New graph rule: T1498 <-> T1499 is RELATED_TECHNIQUE context,
    # not NEXT_TECHNIQUE prediction. Hide stale snapshots if they leak in.
    if source_id == "T1498" and step_id == "T1499":
        return False
    if source_id == "T1499" and step_id == "T1498":
        return False

    return True

def _technique_from_fields(container: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(container, dict):
        return {}

    direct_tech = container.get("current_technique")
    if isinstance(direct_tech, dict) and direct_tech:
        short_id = _first_present(direct_tech.get("short_id"), direct_tech.get("technique_id"), direct_tech.get("id"))
        name = _first_present(direct_tech.get("name"), direct_tech.get("technique_name"))
        return {
            **direct_tech,
            "id": _first_present(direct_tech.get("id"), short_id),
            "short_id": short_id,
            "technique_id": _first_present(direct_tech.get("technique_id"), short_id),
            "name": name,
        }

    for nested_key in ["mitre", "mitre_context", "current_mitre", "technique"]:
        nested = container.get(nested_key)
        if isinstance(nested, dict):
            extracted = _technique_from_fields(nested)
            if extracted:
                return extracted
        elif isinstance(nested, str) and nested.strip():
            tid = nested.strip()
            if tid.upper().startswith("T"):
                return {"id": tid, "short_id": tid, "technique_id": tid, "name": None}

    tid = _first_present(
        container.get("current_technique_id"),
        container.get("technique_id"),
        container.get("mitre_id"),
        container.get("mitre_technique_id"),
        container.get("mitre_technique"),
    )
    name = _first_present(
        container.get("current_technique_name"),
        container.get("technique_name"),
        container.get("mitre_technique_name"),
        container.get("mitre_name"),
        container.get("name") if str(tid or "").upper().startswith("T") else None,
    )

    if tid or name:
        return {
            "id": tid,
            "short_id": tid,
            "technique_id": tid,
            "name": name,
        }

    return {}


def _get_current_technique(
    incident: Dict[str, Any],
    windows: List[Dict[str, Any]],
    alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    primary_attack_class = _extract_attack_class_from_item(incident)
    if primary_attack_class in {"Bot", "Benign"}:
        return {}

    sources: List[Dict[str, Any]] = [incident]
    sources.extend([item for item in windows if isinstance(item, dict)])
    sources.extend([item for item in (alerts or []) if isinstance(item, dict)])

    for item in sources:
        technique = _technique_from_fields(item)
        if technique:
            return _normalize_current_technique_for_attack_class(
                technique,
                primary_attack_class or _extract_attack_class_from_item(item),
            )

    for item in sources:
        item_attack_class = _extract_attack_class_from_item(item)
        technique = _technique_from_attack_class(item_attack_class)
        if technique:
            return _normalize_current_technique_for_attack_class(
                technique,
                primary_attack_class or item_attack_class,
            )

    return {}


def _score_value(value: Any) -> float:
    try:
        if value is None or value == "":
            return 0.0
        return float(value)
    except Exception:
        return 0.0


def _normalize_next_step(step: Dict[str, Any]) -> Dict[str, Any]:
    short_id = _first_present(
        step.get("short_id"),
        step.get("technique_id"),
        step.get("id"),
        step.get("technique"),
        step.get("step_id"),
    )
    technique_id = _first_present(step.get("technique_id"), short_id)
    score = _first_present(step.get("score"), step.get("probability"))
    score_float = _score_value(score)

    return {
        "technique_id": technique_id,
        "short_id": short_id,
        "id": _first_present(step.get("id"), short_id),
        "name": _first_present(step.get("name"), step.get("technique_name"), step.get("step_name")),
        "score": score_float,
        "probability": score_float,
        "source": step.get("source"),
        "confidence": step.get("confidence"),
        "rationale_ru": step.get("rationale_ru"),
        "reason": step.get("reason") or "graph_transition",
        "relationship_type": _first_present(
            step.get("relationship_type"),
            step.get("relationship"),
            step.get("edge_type"),
            step.get("relation_type"),
        ),
        "source_technique_id": step.get("source_technique_id"),
        "tactics": _safe_list(step.get("tactics")),
    }


def _iter_next_steps_from(value: Any, *, depth: int = 0) -> List[Dict[str, Any]]:
    if depth > 3:
        return []

    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]

    if isinstance(value, dict):
        found: List[Dict[str, Any]] = []

        for key in ["predicted_next_steps", "next_steps"]:
            nested = value.get(key)
            if isinstance(nested, list):
                found.extend([item for item in nested if isinstance(item, dict)])

        for nested_key in ["mitre", "mitre_context", "source_payload", "payload"]:
            nested = value.get(nested_key)
            if isinstance(nested, (dict, list)):
                found.extend(_iter_next_steps_from(nested, depth=depth + 1))

        return found

    return []

def _get_predicted_next_steps(
    *,
    current_technique: Dict[str, Any],
    incident: Dict[str, Any],
    windows: List[Dict[str, Any]],
    alerts: Optional[List[Dict[str, Any]]] = None,
    pcap_chunks: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    attack_class = _extract_attack_class_from_item(incident)
    dedup: Dict[str, Dict[str, Any]] = {}

    sources: List[Any] = [incident]
    sources.extend([item for item in (alerts or []) if isinstance(item, dict)])
    sources.extend([item for item in windows if isinstance(item, dict)])
    sources.extend([item for item in (pcap_chunks or []) if isinstance(item, dict)])

    for source in sources:
        for step in _iter_next_steps_from(source):
            normalized = _normalize_next_step(step)

            if not _is_valid_graph_next_step(
                current_technique=current_technique,
                attack_class=attack_class,
                step=normalized,
            ):
                continue

            if not normalized.get("source_technique_id"):
                normalized["source_technique_id"] = _next_steps_source_technique_id(
                    current_technique,
                    attack_class,
                )

            key = str(
                _first_present(
                    normalized.get("technique_id"),
                    normalized.get("short_id"),
                    normalized.get("id"),
                    "",
                )
            ).strip()

            if not key:
                continue

            existing = dedup.get(key)
            if existing is None or _score_value(normalized.get("score")) > _score_value(existing.get("score")):
                dedup[key] = normalized

    steps = sorted(dedup.values(), key=lambda item: _score_value(item.get("score")), reverse=True)
    return steps[:5]

def _normalize_related_technique(item: Dict[str, Any]) -> Dict[str, Any]:
    related_id = _first_present(
        item.get("technique_id"),
        item.get("short_id"),
        item.get("id"),
        item.get("technique"),
        item.get("related_id"),
    )

    if not related_id:
        return {}

    related_id = str(related_id).strip()
    name = _first_present(
        item.get("name"),
        item.get("technique_name"),
        item.get("related_name"),
    )

    return {
        "technique_id": related_id,
        "short_id": _first_present(item.get("short_id"), related_id),
        "id": _first_present(item.get("id"), related_id),
        "name": name,
        "technique_name": name,
        "relation": item.get("relation"),
        "confidence": item.get("confidence"),
        "rationale_ru": item.get("rationale_ru"),
        "reason": item.get("reason") or "related_context",
        "relationship_type": "RELATED_TECHNIQUE",
        "source_technique_id": item.get("source_technique_id"),
        "tactics": _safe_list(item.get("tactics")),
    }


def _iter_related_techniques_from(value: Any, *, depth: int = 0) -> List[Dict[str, Any]]:
    if depth > 3:
        return []

    if isinstance(value, list):
        result: List[Dict[str, Any]] = []
        for item in value:
            if not isinstance(item, dict):
                continue

            relationship_type = str(
                _first_present(
                    item.get("relationship_type"),
                    item.get("relationship"),
                    item.get("edge_type"),
                    item.get("relation_type"),
                    "",
                )
            ).upper()

            if relationship_type == "RELATED_TECHNIQUE":
                result.append(item)

        return result

    if isinstance(value, dict):
        found: List[Dict[str, Any]] = []

        for key in ["related_techniques", "related_mitre", "related_context"]:
            nested = value.get(key)
            if isinstance(nested, list):
                found.extend([item for item in nested if isinstance(item, dict)])

        relationship_type = str(
            _first_present(
                value.get("relationship_type"),
                value.get("relationship"),
                value.get("edge_type"),
                value.get("relation_type"),
                "",
            )
        ).upper()

        if relationship_type == "RELATED_TECHNIQUE":
            found.append(value)

        for nested_key in ["mitre", "mitre_context", "source_payload", "payload"]:
            nested = value.get(nested_key)
            if isinstance(nested, (dict, list)):
                found.extend(_iter_related_techniques_from(nested, depth=depth + 1))

        return found

    return []


def _get_related_techniques(
    *,
    incident: Dict[str, Any],
    windows: List[Dict[str, Any]],
    alerts: Optional[List[Dict[str, Any]]] = None,
    pcap_chunks: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    dedup: Dict[str, Dict[str, Any]] = {}

    sources: List[Any] = [incident]
    sources.extend([item for item in (alerts or []) if isinstance(item, dict)])
    sources.extend([item for item in windows if isinstance(item, dict)])
    sources.extend([item for item in (pcap_chunks or []) if isinstance(item, dict)])

    for source in sources:
        for item in _iter_related_techniques_from(source):
            normalized = _normalize_related_technique(item)
            key = str(
                _first_present(
                    normalized.get("technique_id"),
                    normalized.get("short_id"),
                    normalized.get("id"),
                    "",
                )
            ).strip()

            if not key:
                continue

            if key not in dedup:
                dedup[key] = normalized

    return list(dedup.values())[:5]

def _get_mapping_confidence(incident: Dict[str, Any], windows: List[Dict[str, Any]]) -> str:
    candidates: List[Any] = [
        incident.get("mapping_confidence"),
        _safe_dict(incident.get("mitre_context")).get("mapping_confidence"),
    ]

    for window in windows:
        candidates.append(window.get("mapping_confidence"))
        candidates.append(_safe_dict(window.get("mitre_context")).get("mapping_confidence"))

    for value in candidates:
        if value not in [None, "", [], {}]:
            return str(value)

    return "high" if _get_current_technique(incident, windows) else "unknown"



def _build_top_services(windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    services: List[Dict[str, Any]] = []

    for window in windows:
        top_flood = _safe_dict(window.get("top_flood_target"))
        if not top_flood:
            continue

        services.append({
            "target": f"{top_flood.get('dst_ip')}:{top_flood.get('dst_port')}/proto {top_flood.get('protocol')}",
            "dst_ip": top_flood.get("dst_ip"),
            "dst_port": top_flood.get("dst_port"),
            "protocol": _protocol_label(top_flood.get("protocol")),
            "flow_count": top_flood.get("flow_count") or 0,
            "target_share": top_flood.get("target_share"),
            "unique_src_ips": top_flood.get("unique_src_ips"),
            "verdict": window.get("final_file_verdict"),
            "pattern": window.get("attack_pattern_type"),
        })

    services.sort(key=lambda x: int(float(x.get("flow_count") or 0)), reverse=True)
    return services[:10]


def _build_scan_targets(windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    scans: List[Dict[str, Any]] = []

    for window in windows:
        top_scan = _safe_dict(window.get("top_scan_pair"))
        if not top_scan:
            continue

        # Do not filter only by "scan": Reconnaissance windows may use
        # verdict/pattern strings like "Reconnaissance" or "aggressive_reconnaissance".
        verdict = _first_present(
            window.get("final_file_verdict"),
            window.get("primary_attack_verdict"),
            window.get("dominant_verdict"),
            window.get("verdict"),
        )
        pattern = window.get("attack_pattern_type")

        scans.append({
            "src_ip": top_scan.get("src_ip"),
            "dst_ip": top_scan.get("dst_ip"),
            "protocol": _protocol_label(top_scan.get("protocol")),
            "flow_count": top_scan.get("flow_count"),
            "unique_dst_ports": top_scan.get("unique_dst_ports"),
            "sample_dst_ports": top_scan.get("sample_dst_ports"),
            "verdict": verdict,
            "pattern": pattern,
        })

    scans.sort(
        key=lambda item: (
            _score_value(item.get("unique_dst_ports")),
            _score_value(item.get("flow_count")),
        ),
        reverse=True,
    )
    return scans[:10]


def _incident_title(incident: Dict[str, Any]) -> str:
    return _as_text(
        _first_present(
            incident.get("title"),
            incident.get("summary"),
            incident.get("dominant_verdict"),
            incident.get("final_file_verdict"),
        ),
        "Incident",
    )


def _build_deterministic_sections(
    *,
    incident_id: str,
    session_id: str,
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    chunks: List[Dict[str, Any]],
    current_technique: Dict[str, Any],
    next_steps: List[Dict[str, Any]],
    related_techniques: Optional[List[Dict[str, Any]]] = None,
    bot_like_evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    bot_like_evidence = _safe_dict(bot_like_evidence) or _compact_bot_like_incident_evidence(
        _extract_bot_like_latest_evidence(incident),
        incident,
        pcap_chunks=chunks,
        incident_id=incident_id,
        session_id=session_id,
    )
    if bot_like_evidence:
        return _build_bot_like_deterministic_sections(
            incident_id=incident_id,
            session_id=session_id,
            incident=incident,
            bot_like_evidence=bot_like_evidence,
        )

    verdict = _first_present(
        incident.get("dominant_verdict"),
        incident.get("final_file_verdict"),
        incident.get("verdict"),
        "unknown",
    )
    severity = _severity_ru(_first_present(incident.get("severity"), incident.get("risk_level")))
    target_key = _as_text(incident.get("target_key"), "unknown")
    status = _as_text(incident.get("status"), "unknown")

    attack_chunks = [
        chunk for chunk in chunks
        if chunk.get("is_attack") is True and not chunk.get("deleted_at")
    ]

    top_services = _build_top_services(windows)
    scan_targets = _build_scan_targets(windows)

    technique_id = _as_text(
        _first_present(
            current_technique.get("short_id"),
            current_technique.get("technique_id"),
            current_technique.get("id"),
        ),
        "unknown",
    )
    technique_name = _as_text(current_technique.get("name"), "unknown")

    executive_lines = [
        f"По incident `{incident_id}` зафиксирована активность типа `{verdict}`.",
        f"Статус инцидента: `{status}`. Критичность: `{severity}`.",
        f"Ключ цели: `{target_key}`.",
        f"Связанные alerts: `{len(alerts)}`; связанные windows: `{len(windows)}`; сохранённые attack PCAP chunks: `{len(attack_chunks)}`.",
        f"MITRE ATT&CK mapping: `{technique_id}` — `{technique_name}`.",
    ]

    technical_lines = [
        f"Session ID: `{session_id}`.",
        f"Incident ID: `{incident_id}`.",
        f"Target key: `{target_key}`.",
        f"Alerts linked: `{len(alerts)}`.",
        f"Windows linked: `{len(windows)}`.",
        f"PCAP evidence chunks linked: `{len(chunks)}`.",
    ]

    if top_services:
        technical_lines.append("")
        technical_lines.append("Top service/flood evidence:")
        for idx, service in enumerate(top_services[:5], start=1):
            technical_lines.append(
                f"{idx}. `{service.get('target')}` — verdict `{service.get('verdict')}`, "
                f"flows `{service.get('flow_count')}`, unique_src_ips `{service.get('unique_src_ips')}`, "
                f"target_share `{service.get('target_share')}`."
            )

    if scan_targets:
        technical_lines.append("")
        technical_lines.append("Scan evidence:")
        for idx, scan in enumerate(scan_targets[:5], start=1):
            technical_lines.append(
                f"{idx}. `{scan.get('src_ip')}` → `{scan.get('dst_ip')}` / `{scan.get('protocol')}`; "
                f"ports `{scan.get('unique_dst_ports')}`, flows `{scan.get('flow_count')}`."
            )

    mitre_lines = [
        f"Current technique: `{technique_id}` — `{technique_name}`.",
        "LLM не переопределяет MITRE mapping: источником истины остаются ML/postprocess и граф ATT&CK.",
    ]

    if next_steps:
        mitre_lines.append("Predicted next steps from graph:")
        for idx, step in enumerate(next_steps[:5], start=1):
            if isinstance(step, dict):
                tid = _first_present(step.get("short_id"), step.get("technique_id"), step.get("id"), "-")
                name = _first_present(step.get("name"), "-")
                reason = _first_present(step.get("reason"), "-")
                prob = _first_present(step.get("probability"), step.get("score"), "-")
                mitre_lines.append(f"{idx}. `{tid}` — `{name}`; reason: `{reason}`; score/probability: `{prob}`.")

    related_techniques = related_techniques or []
    if related_techniques:
        mitre_lines.append("Related MITRE context:")
        for idx, related in enumerate(related_techniques[:5], start=1):
            if isinstance(related, dict):
                tid = _first_present(related.get("short_id"), related.get("technique_id"), related.get("id"), "-")
                name = _first_present(related.get("name"), related.get("technique_name"), "-")
                relation = _first_present(related.get("relation"), related.get("reason"), "related_context")
                mitre_lines.append(f"{idx}. `{tid}` — `{name}`; relation: `{relation}`.")

    verdict_lower = str(verdict).lower()

    if "ddos" in verdict_lower:
        recommendation_lines = [
            "1. Проверить PPS/flow rate и доступность целевого сервиса.",
            "2. Не блокировать один IP как единственный источник, если evidence показывает много unique source IP: возможен spoofed/random-source трафик.",
            "3. Проверить firewall/upstream filtering/rate limiting.",
            "4. Сохранить PCAP evidence для подтверждения характера flood-трафика.",
        ]
    elif "dos" in verdict_lower:
        recommendation_lines = [
            "1. Проверить количество соединений к целевому сервису и лимиты подключений.",
            "2. Проверить логи приложения/сервиса на целевом порту.",
            "3. Если источник один и подтверждён как нелегитимный — ограничить его на firewall/WAF или уровне сервиса.",
            "4. Сохранить PCAP evidence для проверки single-source service pressure.",
        ]
    elif "scan" in verdict_lower or "recon" in verdict_lower:
        recommendation_lines = [
            "1. Проверить, является ли сканирование разрешённой административной активностью.",
            "2. Сопоставить источник сканирования с лабораторной/корпоративной схемой сети.",
            "3. Проверить список затронутых портов и открытых сервисов.",
            "4. Если активность несанкционированная — ограничить источник и усилить мониторинг последующих попыток эксплуатации.",
        ]
    elif "password" in verdict_lower or "brute" in verdict_lower or ":22" in str(target_key):
        recommendation_lines = [
            "1. Проверить SSH/OpenSSH/auth logs на целевом хосте.",
            "2. Проверить успешность входа только по auth logs, без вывода результата по flow/PCAP.",
            "3. Проверить целевую учётную запись и легитимность источника подключения.",
            "4. При неподтверждённой легитимности рассмотреть rate limiting для SSH/22, key-only auth или другие утверждённые SSH access controls.",
        ]
    else:
        recommendation_lines = [
            "1. Проверить alerts, windows и PCAP evidence.",
            "2. Сопоставить target_key с реальной сетевой схемой.",
            "3. Проверить соседние окна по времени.",
            "4. Не принимать блокирующие меры без подтверждения PCAP/evidence.",
        ]

    limitations_lines: List[str] = []

    return {
        "executive_summary_ru": "\n".join(executive_lines),
        "technical_summary_ru": "\n".join(technical_lines),
        "mitre_summary_ru": "\n".join(mitre_lines),
        "recommended_actions_ru": "\n".join(recommendation_lines),
        "recommendations_ru": "\n".join(recommendation_lines),
        "manual_validation_plan_ru": "\n".join([
            "1. Проверить PCAP evidence в технических деталях Incident Review.",
            "2. Сверить target_key, dst_ip/dst_port/protocol с лабораторной схемой.",
            "3. Проверить alerts и windows, связанные с incident_id.",
            "4. При необходимости открыть PCAP в Wireshark для ручной проверки.",
        ]),
        "limitations_ru": "\n".join(limitations_lines),
        "confirmed_findings_ru": "\n".join(executive_lines + technical_lines[:6]),
    }


def _build_llm_attack_context(
    *,
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    pcap_chunks: List[Dict[str, Any]],
    top_services: List[Dict[str, Any]],
    scan_targets: List[Dict[str, Any]],
    mitre: Dict[str, Any],
    bot_like_evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    bot_like_evidence = _safe_dict(bot_like_evidence) or _compact_bot_like_incident_evidence(
        _extract_bot_like_latest_evidence(incident),
        incident,
        pcap_chunks=pcap_chunks,
    )
    if bot_like_evidence:
        return {
            "attack_class": "Bot",
            "attack_type": "Bot-like / C2-like beaconing",
            "risk": _bot_like_report_severity(incident),
            "verdict": _first_present(
                incident.get("dominant_verdict"),
                incident.get("final_file_verdict"),
                incident.get("verdict"),
                "Bot-like / C2-like beaconing",
            ),
            "severity": _first_present(incident.get("severity"), incident.get("risk_level"), "medium"),
            "status": incident.get("status"),
            "target_key": incident.get("target_key"),
            "target_ip": bot_like_evidence.get("dst_ip"),
            "target_port": bot_like_evidence.get("dst_ports")[0] if bot_like_evidence.get("dst_ports") else None,
            "protocol": bot_like_evidence.get("protocol"),
            "source": bot_like_evidence.get("src_ip"),
            "flow_count": bot_like_evidence.get("total_candidate_flows"),
            "alerts_count": len(_safe_list(alerts)),
            "windows_count": len(_safe_list(windows)),
            "pcap_evidence_count": _first_present(
                bot_like_evidence.get("evidence_chunk_count"),
                bot_like_evidence.get("linked_pcap_chunk_count"),
                len(_safe_list(pcap_chunks)),
            ),
            "current_mitre": {
                "technique_id": None,
                "name": None,
            },
            "current_technique": {},
            "predicted_next_steps": [],
            "related_techniques": [],
            "mitre_assignment": "Для Bot-like в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена.",
            "bot_like_beaconing_evidence": bot_like_evidence,
        }

    attack_class = _extract_attack_class_from_item(incident)
    current_technique = _safe_dict(mitre.get("current_technique"))

    top_service = top_services[0] if top_services else {}
    top_scan = scan_targets[0] if scan_targets else {}

    source_from_key = None
    target_from_key = None
    target_key = str(incident.get("target_key") or "")

    pair_match = re.search(
        r"((?:\d{1,3}\.){3}\d{1,3})->((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?",
        target_key,
    )
    if pair_match:
        source_from_key = pair_match.group(1)
        target_from_key = pair_match.group(2)
    else:
        target_match = re.search(r":((?:\d{1,3}\.){3}\d{1,3}):\d+:", target_key)
        if target_match:
            target_from_key = target_match.group(1)

    if attack_class in {"scanning", "Reconnaissance"}:
        # For scan/recon the main evidence is top_scan_pair, not top_flood_target.
        # Do not leak random single-port top_service into the LLM context.
        target_ip = _first_present(
            incident.get("dst_ip"),
            incident.get("target_ip"),
            target_from_key,
            top_scan.get("dst_ip") if isinstance(top_scan, dict) else None,
        )
        target_port = None
        protocol = _protocol_label(_first_present(
            incident.get("protocol"),
            top_scan.get("protocol") if isinstance(top_scan, dict) else None,
        ))
        source_ip = _first_present(
            incident.get("src_ip"),
            incident.get("source_ip"),
            incident.get("source"),
            source_from_key,
            top_scan.get("src_ip") if isinstance(top_scan, dict) else None,
        )
        flow_count = _first_present(
            incident.get("flow_count"),
            incident.get("flow_count_total"),
            incident.get("model_ready_flow_count"),
            top_scan.get("flow_count") if isinstance(top_scan, dict) else None,
        )
        unique_sources = None
        target_share = None

    elif attack_class in {"password", "Brute Force"}:
        target_ip = _first_present(
            incident.get("dst_ip"),
            incident.get("target_ip"),
            target_from_key,
            top_service.get("dst_ip") if isinstance(top_service, dict) else None,
            top_scan.get("dst_ip") if isinstance(top_scan, dict) else None,
        )
        target_port = _first_present(
            incident.get("dst_port"),
            incident.get("target_port"),
            top_service.get("dst_port") if isinstance(top_service, dict) else None,
            22,
        )
        protocol = _protocol_label(_first_present(
            incident.get("protocol"),
            top_service.get("protocol") if isinstance(top_service, dict) else None,
            top_scan.get("protocol") if isinstance(top_scan, dict) else None,
            "TCP",
        ))
        source_ip = _first_present(
            incident.get("src_ip"),
            incident.get("source_ip"),
            incident.get("source"),
            source_from_key,
            top_scan.get("src_ip") if isinstance(top_scan, dict) else None,
        )
        flow_count = _first_present(
            incident.get("flow_count"),
            incident.get("flow_count_total"),
            incident.get("model_ready_flow_count"),
            top_service.get("flow_count") if isinstance(top_service, dict) else None,
            top_scan.get("flow_count") if isinstance(top_scan, dict) else None,
        )
        unique_sources = _first_present(
            incident.get("unique_src_ips"),
            incident.get("unique_sources"),
            top_service.get("unique_src_ips") if isinstance(top_service, dict) else None,
        )
        target_share = _first_present(
            incident.get("target_share"),
            top_service.get("target_share") if isinstance(top_service, dict) else None,
        )

    else:
        # DDoS/DoS/service-pressure classes use flood/service evidence.
        target_ip = _first_present(
            incident.get("dst_ip"),
            incident.get("target_ip"),
            target_from_key,
            top_service.get("dst_ip") if isinstance(top_service, dict) else None,
        )
        target_port = _first_present(
            incident.get("dst_port"),
            incident.get("target_port"),
            top_service.get("dst_port") if isinstance(top_service, dict) else None,
        )
        protocol = _protocol_label(_first_present(
            incident.get("protocol"),
            top_service.get("protocol") if isinstance(top_service, dict) else None,
        ))
        source_ip = _first_present(
            incident.get("src_ip"),
            incident.get("source_ip"),
            incident.get("source"),
            source_from_key,
            top_scan.get("src_ip") if isinstance(top_scan, dict) else None,
        )
        flow_count = _first_present(
            incident.get("flow_count"),
            incident.get("flow_count_total"),
            incident.get("model_ready_flow_count"),
            top_service.get("flow_count") if isinstance(top_service, dict) else None,
        )
        unique_sources = _first_present(
            incident.get("unique_src_ips"),
            incident.get("unique_sources"),
            top_service.get("unique_src_ips") if isinstance(top_service, dict) else None,
        )
        target_share = _first_present(
            incident.get("target_share"),
            top_service.get("target_share") if isinstance(top_service, dict) else None,
        )

    source_display = source_ip
    if attack_class == "DDoS" and _score_value(unique_sources) > 10:
        source_display = "множественные источники"

    context: Dict[str, Any] = {
        "attack_class": attack_class,
        "verdict": _first_present(
            incident.get("dominant_verdict"),
            incident.get("final_file_verdict"),
            incident.get("verdict"),
        ),
        "severity": _first_present(incident.get("severity"), incident.get("risk_level")),
        "status": incident.get("status"),
        "target_key": incident.get("target_key"),
        "target_ip": target_ip,
        "target_port": target_port,
        "protocol": protocol,
        "source": source_display,
        "flow_count": flow_count,
        "alerts_count": len(_safe_list(alerts)),
        "windows_count": len(_safe_list(windows)),
        "pcap_evidence_count": len(_safe_list(pcap_chunks)),
        "current_mitre": {
            "technique_id": _first_present(
                current_technique.get("short_id"),
                current_technique.get("technique_id"),
                current_technique.get("id"),
            ),
            "name": current_technique.get("name"),
        },
    }

    if attack_class in {"DDoS", "DoS"}:
        context["flood_or_dos_evidence"] = {
            "target": (
                f"{target_ip}:{target_port}/{protocol}"
                if target_ip and target_port
                else incident.get("target_key")
            ),
            "flow_count": flow_count,
            "unique_source_ips": unique_sources,
            "target_share": target_share,
            "source_pattern": _first_present(
                incident.get("source_pattern"),
                incident.get("src_pattern"),
                top_service.get("pattern") if isinstance(top_service, dict) else None,
            ),
        }

    elif attack_class in {"password", "Brute Force"}:
        context["ssh_auth_evidence"] = {
            "source": source_ip,
            "target": (
                f"{target_ip}:{target_port}/{protocol}"
                if target_ip and target_port
                else incident.get("target_key")
            ),
            "attempts_or_flows": _first_present(
                incident.get("attempts"),
                incident.get("attempt_count"),
                incident.get("auth_attempts"),
                flow_count,
            ),
            "unique_source_ports": _first_present(
                incident.get("unique_source_ports"),
                incident.get("unique_src_ports"),
            ),
        }

    elif attack_class in {"scanning", "Reconnaissance"}:
        context["scan_or_recon_evidence"] = {
            "source": source_ip,
            "target": target_ip,
            "protocol": protocol,
            "unique_target_ports": _first_present(
                incident.get("scanned_ports_count"),
                incident.get("unique_dst_ports"),
                incident.get("port_count"),
                top_scan.get("unique_dst_ports") if isinstance(top_scan, dict) else None,
            ),
            "flow_count": flow_count,
            "sample_ports": _first_present(
                incident.get("sample_dst_ports"),
                incident.get("example_ports"),
                incident.get("ports"),
                top_scan.get("sample_dst_ports") if isinstance(top_scan, dict) else None,
            ),
            "pattern": _first_present(
                incident.get("attack_pattern_type"),
                top_scan.get("pattern") if isinstance(top_scan, dict) else None,
            ),
        }

    return context


def _llm_attack_specific_rule(attack_class: Optional[str]) -> str:
    if attack_class == "Bot":
        return (
            "Для confirmed Bot-like используй только bot_like_beaconing_evidence. "
            "Называй тип: Bot-like / C2-like beaconing. "
            "Обязательно напиши: один источник повторно обращался к одному узлу назначения по TCP через устойчивый набор портов; "
            "подтверждение сформировано cross-window анализом; это network-flow evidence, не доказательство компрометации хоста. "
            "Факты бери только из fields src_ip, dst_ip, ports_text, candidate_windows, total_candidate_flows, "
            "median_interval_sec, interval_jitter_sec, span_seconds, total_bytes, total_pkts, evidence_window_count, evidence_chunk_count. "
            "Риск: средний, если severity в payload не выше. "
            "Не пиши port scanning, Reconnaissance, malware infection, успешную компрометацию, host compromised, attacker gained access, lateral movement. "
            "Для Bot-like в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена; не добавляй любые MITRE technique IDs и не выводи Neo4j next steps."
        )

    if attack_class == "DDoS":
        return (
            "Для DDoS используй flood_or_dos_evidence: цель, flow_count, unique_source_ips, target_share. "
            "Называй это DDoS-паттерном или Network Denial of Service, не называй просто DoS-инцидентом. "
            "Если unique_source_ips много, не предлагай блокировку одного IP или source-level rate limiting как основную меру. "
            "Пиши про upstream filtering, rate limiting по сервису/протоколу, firewall telemetry и PCAP validation. "
            "Не упоминай auth logs, успешность входа, учётные записи, MFA или fail2ban для DDoS. "
            "Не указывай временные периоды вроде «ближайшие 15 минут», если их нет в payload."
        )

    if attack_class == "DoS":
        return (
            "Для DoS используй flood_or_dos_evidence: один источник или service pressure, цель, порт, flow_count. "
            "Не называй DoS распределённой атакой, если unique_source_ips не показывает множество источников. "
            "Не упоминай auth logs, успешность входа, учётные записи, MFA или fail2ban для DoS. "
            "Не используй slowloris/медленное истощение/медленный поток; пиши нейтрально: service pressure или нагрузка на целевой TCP-сервис. "
            "Не утверждай полный отказ сервиса без availability/status evidence."
        )

    if attack_class == "password":
        return (
            "Для password трактуй current technique как T1110.001 Password Guessing. "
            "Называй это «подбор пароля SSH» или «password guessing», не называй это brute force. "
            "Фокус: SSH/OpenSSH auth logs, целевая учётная запись, источник, rate limiting/key-only auth. "
            "Не утверждай успешность входа по flow/PCAP; пиши только, что успешность входа требует проверки по auth logs. "
            "Для rate limiting указывай SSH/22 на целевом хосте или сетевом периметре, не sample_ports. "
            "Не пиши MFA, если MFA нет в payload."
        )

    if attack_class == "Brute Force":
        return (
            "Для Brute Force трактуй current technique как T1110 Brute Force. "
            "Фокус: плотная серия SSH/auth попыток, целевая учётная запись, источник, rate limiting/key-only auth. "
            "Не утверждай успешные или неуспешные входы по flow/PCAP; пиши только, что успешность входа требует проверки по auth logs. "
            "Не пиши «2 успешных/неуспешных события». "
            "Не пиши компрометация/скомпрометирован/взлом. "
            "Для rate limiting указывай целевой хост или сетевой периметр, не источник. "
            "Не пиши MFA/fail2ban, если этих механизмов нет в payload."
        )

    if attack_class == "scanning":
        return (
            "Для scanning используй scan_or_recon_evidence: source, target, unique_target_ports, sample_ports, flow_count. "
            "Не используй top_attacked_services_by_flows как главный evidence для scanning. "
            "Упоминай только количество целевых портов и sample_ports; не делай выводы о портах, которых нет в sample_ports. "
            "Не превращай sample_ports в имена сервисов типа SSH/FTP/HTTP/RDP. "
            "Не пиши auth logs, учётные данные, успешность входа, публичные/внешние сервисы, если это прямо не указано в payload."
        )

    if attack_class == "Reconnaissance":
        return (
            "Для Reconnaissance используй scan_or_recon_evidence: source, target, unique_target_ports, sample_ports, flow_count. "
            "Не подменяй разведку случайным single-port service evidence. "
            "Упоминай только количество целевых портов и sample_ports; не делай выводы о портах, которых нет в sample_ports. "
            "Не превращай sample_ports в имена сервисов типа SSH/FTP/HTTP/RDP. "
            "Не пиши компрометация, auth logs, учётные данные, публичные/внешние сервисы, если это прямо не указано в payload."
        )

    return "Используй только attack_context и не добавляй факты вне payload."

def _build_llm_prompt(
    *,
    incident_id: str,
    session_id: str,
    source_payload: Dict[str, Any],
    deterministic_sections: Dict[str, str],
) -> str:
    incident = _safe_dict(source_payload.get("incident"))
    alerts = _safe_list(source_payload.get("alerts"))
    windows = _safe_list(source_payload.get("windows"))
    pcap_chunks = _safe_list(source_payload.get("pcap_chunks"))
    mitre = _safe_dict(source_payload.get("mitre"))

    next_steps = _safe_list(mitre.get("predicted_next_steps"))
    related_techniques = _safe_list(mitre.get("related_techniques"))
    top_services = _safe_list(source_payload.get("top_attacked_services_by_flows"))
    scan_targets = _safe_list(source_payload.get("scan_targets"))
    bot_like_evidence = _safe_dict(source_payload.get("bot_like_beaconing_evidence")) or _compact_bot_like_incident_evidence(
        _extract_bot_like_latest_evidence(incident),
        incident,
        pcap_chunks=pcap_chunks,
        incident_id=incident_id,
        session_id=session_id,
    )

    attack_context = _build_llm_attack_context(
        incident=incident,
        alerts=alerts,
        windows=windows,
        pcap_chunks=pcap_chunks,
        top_services=top_services,
        scan_targets=scan_targets,
        mitre=mitre,
        bot_like_evidence=bot_like_evidence,
    )
    attack_class = attack_context.get("attack_class")

    compact: Dict[str, Any] = {
        "incident_id": incident_id,
        "session_id": session_id,
        "attack_context": attack_context,
        "mitre": {
            "current_technique": mitre.get("current_technique"),
            "predicted_next_steps": next_steps,
            "related_techniques": related_techniques,
            "mapping_confidence": mitre.get("mapping_confidence"),
        },
    }

    # Keep only class-relevant evidence in the LLM prompt.
    # This prevents scan/recon reports from using flood/service evidence by mistake.
    if bot_like_evidence:
        compact["bot_like_beaconing_evidence"] = bot_like_evidence
        compact["mitre"] = {
            "current_technique": {},
            "predicted_next_steps": [],
            "related_techniques": [],
            "mapping_confidence": "not_applicable",
            "note": "Для Bot-like в текущей версии ATLAS-Gen техника MITRE ATT&CK не назначена.",
        }
    elif attack_class in {"DDoS", "DoS"}:
        compact["top_attacked_services_by_flows"] = top_services[:3]
    elif attack_class in {"scanning", "Reconnaissance"}:
        compact["scan_targets"] = scan_targets[:5]

    if next_steps:
        next_steps_rule = (
            "mitre.predicted_next_steps содержит structured NEXT_TECHNIQUE graph data. "
            "Раздел «Превентивные проверки по возможному развитию» разрешён. "
            "Используй только техники из predicted_next_steps. "
            "Формат каждого пункта: Txxxx — name, вероятность X%: конкретная проверка заранее."
        )
        preventive_section_template = (
            "\n\nПревентивные проверки по возможному развитию:\n"
            "- Txxxx — name, вероятность X%: что проверить заранее.\n"
        )
    else:
        next_steps_rule = (
            "mitre.predicted_next_steps пустой. "
            "Не выводи раздел «Превентивные проверки по возможному развитию». "
            "Не пиши фразы вроде «next steps не рассчитаны» или «graph next steps пустой»."
        )
        preventive_section_template = ""

    if related_techniques:
        related_rule = (
            "mitre.related_techniques содержит смежный MITRE-контекст. "
            "Это НЕ predicted next step. "
            "Не называй related_techniques возможным развитием. "
            "Можешь использовать related context только как мягкую проверку в «Что проверить», если это помогает SOC-аналитику."
        )
    else:
        related_rule = (
            "mitre.related_techniques пустой. "
            "Не придумывай смежный MITRE-контекст."
        )

    output_template = (
        "Краткая интерпретация:\n"
        "- ...\n"
        "- ...\n\n"
        "Риск:\n"
        "- ...\n\n"
        "Рекомендации по реагированию:\n"
        "- ...\n"
        "- ...\n"
        "- ...\n\n"
        "Что проверить:\n"
        "- ...\n"
        "- ...\n"
        "- ..."
        f"{preventive_section_template}"
    )

    compromise_rule = (
        "- Для Bot-like разрешена только отрицательная оговорка «не является доказательством компрометации хоста»; "
        "не утверждай malware infection, host compromised, attacker gained access или успешную компрометацию."
        if bot_like_evidence
        else "- В финальном ответе вообще не используй слова/смыслы: CPU, RAM, slowloris, компрометация, скомпрометирован, взлом, APT, lateral movement, target_ip, source_ip."
    )

    return (
        "Ты SOC-аналитик ATLAS-Gen. Сформируй короткие action notes на русском для одного incident_id.\n\n"
        "Работай строго по compact incident payload ниже. Не используй внешние знания как источник фактов.\n\n"
        "Жёсткие правила:\n"
        "- Пиши только по этому incident_id; не обобщай всю live-сессию.\n"
        "- Не переопределяй verdict, severity, MITRE, source, target, counts и evidence.\n"
        "- Не добавляй IP, ports, accounts, users, hostnames или services, которых нет в payload.\n"
        "- Не придумывай CPU/RAM %, PPS thresholds, rate limit values, successful logins, compromised accounts или результаты блокировок.\n"
        f"{compromise_rule}\n"
        "- Не пиши «успешные/неуспешные события», «без успешных входов», «успешный вход зафиксирован», если это прямо не указано в auth logs payload.\n"
        "- Вместо утверждений об успешности входа пиши только: «успешность входа требует проверки по auth logs».\n"
        "- Не пиши «за последние N минут/часов/дней», «ближайшие N минут», если такой период прямо не указан в payload.\n"
        "- Не используй слова «публичные», «внешние», «доступны извне», «public-facing», «external» для лабораторной сети; пиши нейтрально: «доступные сервисы» или «из сегмента источника».\n"
        "- Не пиши «успешная компрометация», «скомпрометирована учётная запись», «взлом», «APT», «lateral movement подтверждён», если это прямо не указано в payload.\n"
        "- Не используй категоричные слова «подтверждённый», «полная блокировка», «остановка сервиса», «сервис недоступен», если payload не содержит availability/status evidence.\n"
        "- Для scan/recon не упоминай порты, которых нет в sample_ports, и не пиши, что отсутствующие порты «не сканируются».\n"
        "- Для scan/recon не превращай номера портов в имена сервисов типа SSH/FTP/HTTP/RDP; пиши «порты из sample_ports» и «доступные сервисы».\n"
        "- Для scan/recon не пиши auth logs, учётные данные или успешность входа, если это прямо не указано в payload.\n"
        "- Не добавляй новые MITRE techniques сверх mitre.current_technique и mitre.predicted_next_steps.\n"
        "- Не используй RELATED_TECHNIQUE как predicted next step.\n"
        "- Не пиши, что predicted next step уже произошёл.\n"
        "- Не пиши, что атака точно продолжится.\n"
        "- Не подменяй source и target.\n"
        "- Не давай категоричные действия: «заблокировать навсегда», «удалить пользователя», «отключить сервер».\n"
        "- Не выводи раздел «Ограничения».\n"
        "- Не выводи raw/debug/technical sections.\n"
        "- Разделы должны быть короткими, списком, без длинных абзацев.\n"
        "- Допустимые действия: проверить, сопоставить, сохранить PCAP evidence, рассмотреть rate limiting, при подтверждении временно ограничить, проверить telemetry/logs.\n"
        f"- {_llm_attack_specific_rule(attack_class)}\n"
        f"- {next_steps_rule}\n"
        f"- {related_rule}\n\n"
        "Ответ строго в этой структуре, без дополнительных разделов:\n\n"
        f"{output_template}\n\n"
        "Compact incident payload:\n"
        f"{json.dumps(compact, ensure_ascii=False, indent=2)[:6000]}"
    )


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except Exception:
        return default


def _call_ollama(prompt: str, *, timeout: int = 300) -> Dict[str, Any]:
    model = (
        os.getenv("ATLAS_LLM_MODEL")
        or os.getenv("OLLAMA_MODEL")
        or "t-tech/T-lite-it-2.1:q5_0"
    )
    base_url = (
        os.getenv("OLLAMA_BASE_URL")
        or os.getenv("ATLAS_OLLAMA_BASE_URL")
        or "http://127.0.0.1:11434"
    ).rstrip("/")

    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "keep_alive": "30m",
        "options": {
            "temperature": float(os.getenv("ATLAS_INCIDENT_LLM_TEMPERATURE", "0.0")),
            "top_p": float(os.getenv("ATLAS_INCIDENT_LLM_TOP_P", "0.2")),
            "num_predict": int(os.getenv("ATLAS_INCIDENT_LLM_NUM_PREDICT", "850")),
            "num_ctx": int(os.getenv("ATLAS_INCIDENT_LLM_NUM_CTX", "8192")),
        },
    }

    req = urllib.request.Request(
        f"{base_url}/api/generate",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        text = str(data.get("response") or "").strip()
        return {
            "ok": bool(text),
            "model": model,
            "text": text,
            "raw": data,
            "error": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "model": model,
            "text": "",
            "raw": None,
            "error": str(exc),
        }


def _sanitize_replace_many(text: str, replacements: List[tuple[str, str]]) -> str:
    for old, new in replacements:
        text = text.replace(old, new)
    return text


def _collect_sample_ports_from_payload(source_payload: Dict[str, Any]) -> set[int]:
    ports: set[int] = set()

    def add_value(value: Any) -> None:
        if value in [None, ""]:
            return

        if isinstance(value, list):
            for item in value:
                add_value(item)
            return

        if isinstance(value, dict):
            for key in ["sample_ports", "sample_dst_ports", "example_ports", "ports", "dst_ports"]:
                add_value(value.get(key))
            return

        if isinstance(value, str):
            text = value.strip()
            if not text:
                return

            try:
                parsed = json.loads(text)
                if isinstance(parsed, (list, dict)):
                    add_value(parsed)
                    return
            except Exception:
                pass

            for token in re.findall(r"\b\d{1,5}\b", text):
                add_value(token)
            return

        try:
            port = int(float(value))
            if 0 < port <= 65535:
                ports.add(port)
        except Exception:
            return

    incident = _safe_dict(source_payload.get("incident"))
    attack_context = _safe_dict(source_payload.get("attack_context"))
    scan_evidence = _safe_dict(attack_context.get("scan_or_recon_evidence"))

    add_value(incident)
    add_value(scan_evidence)

    for scan in _safe_list(source_payload.get("scan_targets")):
        add_value(scan)

    return ports


def _collect_known_ips_from_payload(source_payload: Dict[str, Any]) -> set[str]:
    ips: set[str] = set()
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def walk(value: Any) -> None:
        if value in [None, ""]:
            return

        if isinstance(value, dict):
            for item in value.values():
                walk(item)
            return

        if isinstance(value, list):
            for item in value:
                walk(item)
            return

        if isinstance(value, str):
            for match in ip_pattern.findall(value):
                ips.add(match)

    walk(source_payload)
    return ips


def _primary_ips_from_payload(source_payload: Dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
    incident = _safe_dict(source_payload.get("incident"))
    attack_context = _safe_dict(source_payload.get("attack_context"))
    attack_class = _extract_attack_class_from_item(incident) or attack_context.get("attack_class")

    bot_like_evidence = _safe_dict(source_payload.get("bot_like_beaconing_evidence")) or _safe_dict(
        attack_context.get("bot_like_beaconing_evidence")
    )
    scan_evidence = _safe_dict(attack_context.get("scan_or_recon_evidence"))
    ssh_evidence = _safe_dict(attack_context.get("ssh_auth_evidence"))
    flood_evidence = _safe_dict(attack_context.get("flood_or_dos_evidence"))

    scan_targets = _safe_list(source_payload.get("scan_targets"))
    top_services = _safe_list(source_payload.get("top_attacked_services_by_flows"))

    first_scan = _safe_dict(scan_targets[0]) if scan_targets else {}
    first_service = _safe_dict(top_services[0]) if top_services else {}

    source_from_key = None
    target_from_key = None
    target_key = str(incident.get("target_key") or "")

    # Handles keys like:
    # auth:ssh:192.168.100.20->192.168.100.10:22:6
    # scan:192.168.100.20->192.168.100.10:100
    pair_match = re.search(
        r"((?:\d{1,3}\.){3}\d{1,3})->((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?",
        target_key,
    )
    if pair_match:
        source_from_key = pair_match.group(1)
        target_from_key = pair_match.group(2)
    else:
        # Handles flood keys like:
        # flood:192.168.100.10:80:6
        target_match = re.search(r":((?:\d{1,3}\.){3}\d{1,3}):\d+:", target_key)
        if target_match:
            target_from_key = target_match.group(1)

    source_ip = _first_present(
        bot_like_evidence.get("src_ip"),
        incident.get("src_ip"),
        incident.get("source_ip"),
        incident.get("source"),
        source_from_key,
        scan_evidence.get("source"),
        ssh_evidence.get("source"),
        first_scan.get("src_ip"),
    )

    target_ip = _first_present(
        bot_like_evidence.get("dst_ip"),
        attack_context.get("target_ip"),
        incident.get("dst_ip"),
        incident.get("target_ip"),
        target_from_key,
        scan_evidence.get("target"),
        first_scan.get("dst_ip"),
        first_service.get("dst_ip"),
    )

    # For DDoS with many/random/spoofed sources, do not invent a single source IP
    # from scan evidence or unrelated session context.
    if attack_class == "DDoS" and str(attack_context.get("source") or "").lower().startswith("множе"):
        source_ip = None

    ip_pattern = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

    source_ip = str(source_ip) if source_ip and ip_pattern.match(str(source_ip)) else None
    target_ip = str(target_ip) if target_ip and ip_pattern.match(str(target_ip)) else None

    return source_ip, target_ip


def _replace_unknown_ips_with_payload_ips(text: str, source_payload: Dict[str, Any]) -> str:
    known_ips = _collect_known_ips_from_payload(source_payload)
    if not known_ips:
        return text

    source_ip, target_ip = _primary_ips_from_payload(source_payload)
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    fixed_lines: List[str] = []

    for line in text.splitlines():
        unknown_ips = [
            ip for ip in ip_pattern.findall(line)
            if ip not in known_ips
        ]

        if not unknown_ips:
            fixed_lines.append(line)
            continue

        low = line.lower()

        if any(token in low for token in ["источник", "source", "src"]) and source_ip:
            replacement = source_ip
        elif any(token in low for token in ["цель", "target", "dst", "сервис", "хост"]) and target_ip:
            replacement = target_ip
        elif target_ip:
            replacement = target_ip
        else:
            # If we cannot safely map the hallucinated IP, remove the unsafe line.
            continue

        fixed = line
        for ip in unknown_ips:
            fixed = fixed.replace(ip, replacement)

        fixed_lines.append(fixed)

    return "\n".join(fixed_lines)

def _fix_source_target_ip_confusion(text: str, source_payload: Dict[str, Any]) -> str:
    source_ip, target_ip = _primary_ips_from_payload(source_payload)
    if not source_ip or not target_ip or source_ip == target_ip:
        return text

    fixed_lines: List[str] = []

    for line in text.splitlines():
        low = line.lower()
        fixed = line

        # If a line explicitly describes target/destination but uses source IP as target,
        # replace only that target occurrence.
        if any(token in low for token in ["цель", "целев", "target", "dst", "хост", "систем"]):
            if f"{source_ip}:22" in fixed:
                fixed = fixed.replace(f"{source_ip}:22", f"{target_ip}:22")
            elif source_ip in fixed and "источник" not in low and "source" not in low:
                fixed = fixed.replace(source_ip, target_ip)

        fixed_lines.append(fixed)

    return "\n".join(fixed_lines)


def _replace_symbolic_context_tokens(text: str, source_payload: Dict[str, Any]) -> str:
    source_ip, target_ip = _primary_ips_from_payload(source_payload)

    if target_ip:
        text = text.replace("target_ip", target_ip)
        text = text.replace("Target IP", target_ip)
        text = text.replace("target IP", target_ip)

    if source_ip:
        text = text.replace("source_ip", source_ip)
        text = text.replace("Source IP", source_ip)
        text = text.replace("source IP", source_ip)

    return text


def _scan_recon_unique_port_count(source_payload: Dict[str, Any]) -> Optional[int]:
    attack_context = _safe_dict(source_payload.get("attack_context"))
    scan_evidence = _safe_dict(attack_context.get("scan_or_recon_evidence"))

    value = _first_present(
        scan_evidence.get("unique_target_ports"),
        scan_evidence.get("unique_dst_ports"),
        scan_evidence.get("port_count"),
    )

    if value in [None, ""]:
        for scan in _safe_list(source_payload.get("scan_targets")):
            if not isinstance(scan, dict):
                continue
            value = _first_present(
                scan.get("unique_dst_ports"),
                scan.get("unique_target_ports"),
                scan.get("port_count"),
            )
            if value not in [None, ""]:
                break

    try:
        count = int(float(value))
        return count if count > 0 else None
    except Exception:
        return None


def _fix_scan_recon_port_count_text(text: str, source_payload: Dict[str, Any]) -> str:
    count = _scan_recon_unique_port_count(source_payload)
    if not count:
        return text

    text = re.sub(
        r"TCP-сканирование\s+20\s+портов",
        f"TCP-сканирование {count} целевых портов",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"сканирование\s+20\s+портов",
        f"сканирование {count} целевых портов",
        text,
        flags=re.IGNORECASE,
    )

    return text


def _next_step_check_text(step: Dict[str, Any]) -> str:
    tid = str(_first_present(step.get("technique_id"), step.get("short_id"), step.get("id"), "") or "")
    name = str(_first_present(step.get("name"), step.get("technique_name"), "") or "")
    probability = _first_present(step.get("probability"), step.get("score"))

    try:
        prob_value = float(probability)
        prob_text = f"{prob_value:.0f}%" if prob_value > 1 else f"{prob_value * 100:.0f}%"
    except Exception:
        prob_text = "не указана"

    if tid == "T1078":
        check = "проверить успешные входы, новые сессии и легитимность учётной записи; не утверждать факт успешного входа без auth logs"
    elif tid == "T1046":
        check = "проверить детализацию доступных сетевых сервисов и сопоставить её с разрешённой инвентаризацией"
    elif tid == "T1190":
        check = "проверить уязвимости реально открытых сервисов и наличие попыток эксплуатации"
    elif tid == "T1133":
        check = "проверить правила доступа к удалённым сервисам и события аутентификации без утверждения внешнего доступа"
    elif tid == "T1110":
        check = "проверить признаки последующих попыток подбора учётных данных в auth logs"
    else:
        check = "проверить связанные события и telemetry без утверждения, что техника уже произошла"

    return f"- {tid} — {name}, вероятность {prob_text}: {check}."


def _ensure_all_next_steps_in_text(text: str, source_payload: Dict[str, Any]) -> str:
    mitre = _safe_dict(source_payload.get("mitre"))
    steps = [
        step for step in _safe_list(mitre.get("predicted_next_steps"))
        if isinstance(step, dict)
    ]

    section_pattern = r"\n*Превентивные проверки по возможному развитию:\s*\n.*\Z"

    # If there are no structured NEXT_TECHNIQUE steps, remove an accidental
    # preventive section generated by LLM.
    if not steps:
        return re.sub(section_pattern, "", text.rstrip(), flags=re.DOTALL).strip()

    lines: List[str] = []
    seen: set[str] = set()

    for step in steps:
        tid = str(
            _first_present(
                step.get("technique_id"),
                step.get("short_id"),
                step.get("id"),
                "",
            )
            or ""
        ).strip()

        if not tid or tid in seen:
            continue

        seen.add(tid)
        lines.append(_next_step_check_text(step))

    if not lines:
        return re.sub(section_pattern, "", text.rstrip(), flags=re.DOTALL).strip()

    deterministic_section = (
        "Превентивные проверки по возможному развитию:\n"
        + "\n".join(lines)
    )

    # Replace the whole LLM-generated preventive section, not only missing lines.
    if re.search(section_pattern, text, flags=re.DOTALL):
        return re.sub(
            section_pattern,
            "\n\n" + deterministic_section,
            text.rstrip(),
            flags=re.DOTALL,
        ).strip()

    return text.rstrip() + "\n\n" + deterministic_section

def _fallback_safe_llm_text(*, source_payload: Dict[str, Any]) -> str:
    incident = _safe_dict(source_payload.get("incident"))
    bot_like_evidence = _safe_dict(source_payload.get("bot_like_beaconing_evidence"))
    if bot_like_evidence:
        return _build_bot_like_llm_text(
            bot_like_evidence=bot_like_evidence,
            incident=incident,
            incident_id=_as_text(source_payload.get("incident_id"), _as_text(bot_like_evidence.get("incident_id"), "unknown")),
            session_id=_as_text(source_payload.get("session_id"), _as_text(bot_like_evidence.get("session_id"), "unknown")),
        )

    mitre = _safe_dict(source_payload.get("mitre"))
    current = _safe_dict(mitre.get("current_technique"))

    attack_class = _extract_attack_class_from_item(incident) or "unknown"
    target_key = _as_text(incident.get("target_key"), "unknown")
    technique_id = _as_text(
        _first_present(
            current.get("technique_id"),
            current.get("short_id"),
            current.get("id"),
        ),
        "unknown",
    )
    technique_name = _as_text(current.get("name"), "unknown")

    source_ip, target_ip = _primary_ips_from_payload(source_payload)

    context_line = f"Цель: {target_key}."
    if source_ip and target_ip:
        context_line = f"Источник: {source_ip}. Цель: {target_ip}."

    return "\n".join([
        "Краткая интерпретация:",
        f"- Зафиксирована активность класса {attack_class} по данным incident payload.",
        f"- {context_line} MITRE: {technique_id} — {technique_name}.",
        "",
        "Риск:",
        "- Требуется проверка evidence, logs и PCAP без утверждения факта успешного входа или фактической недоступности сервиса.",
        "",
        "Рекомендации по реагированию:",
        "- Проверить alerts, windows и PCAP evidence, связанные с incident_id.",
        "- Сопоставить источник, цель, порт и протокол с лабораторной схемой.",
        "- При подтверждении нелегитимности рассмотреть временное ограничение активности на целевом хосте или сетевом периметре.",
        "",
        "Что проверить:",
        "- Проверить telemetry/logs целевого хоста и сетевого периметра.",
        "- Проверить соседние окна по времени и связанные alerts.",
    ])


def _scan_recon_line_uses_unverified_port(line: str, allowed_ports: set[int]) -> bool:
    low = line.lower()

    # LLM must not discuss absent ports/services as if verified by payload.
    if "не скан" in low or "не был скан" in low or "отсутствует порт" in low:
        return True

    service_port_rules = [
        ("rdp", 3389),
        ("3389", 3389),
        ("https", 443),
        ("443", 443),
        ("winrm", 5985),
        ("5985", 5985),
    ]

    for token, port in service_port_rules:
        if token in low and port not in allowed_ports:
            return True

    return False


def _drop_disallowed_llm_sections(text: str) -> str:
    lines = text.splitlines()
    kept: List[str] = []
    skip = False

    disallowed_headers = {
        "ограничения",
        "limitations",
        "raw",
        "debug",
        "technical details",
        "технические детали",
    }

    allowed_headers = {
        "краткая интерпретация",
        "риск",
        "рекомендации по реагированию",
        "что проверить",
        "превентивные проверки по возможному развитию",
    }

    for line in lines:
        stripped = line.strip()
        marker = stripped.strip("#").strip().strip(":").lower()

        if marker in disallowed_headers:
            skip = True
            continue

        if skip and marker in allowed_headers:
            skip = False

        if not skip:
            kept.append(line)

    return "\n".join(kept)


def _sanitize_bot_like_llm_text(text: str, *, source_payload: Dict[str, Any]) -> str:
    bot_like_evidence = _safe_dict(source_payload.get("bot_like_beaconing_evidence"))
    if not bot_like_evidence:
        return text

    incident = _safe_dict(source_payload.get("incident"))
    incident_id = _as_text(source_payload.get("incident_id"), _as_text(bot_like_evidence.get("incident_id"), "unknown"))
    session_id = _as_text(source_payload.get("session_id"), _as_text(bot_like_evidence.get("session_id"), "unknown"))
    fallback = _build_bot_like_llm_text(
        bot_like_evidence=bot_like_evidence,
        incident=incident,
        incident_id=incident_id,
        session_id=session_id,
    )

    clean = str(text or "").strip()
    if not clean:
        return fallback

    low = clean.lower()
    unsafe_patterns = [
        r"\bport scanning\b",
        r"\bhost compromised\b",
        r"\bsuccessful compromise\b",
        r"\battacker gained access\b",
        r"\blateral movement confirmed\b",
        r"\bmalware infection\b",
        r"\bmalware family\b",
        r"\breconnaissance\b",
        r"\bscan\b",
        r"\bсканирован\w*\b",
        r"\bразведк\w*\b",
        r"\bскомпромет\w*\b",
        r"\bвзлом\w*\b",
        r"\bинфекц\w*\b",
        r"\bзараж\w*\b",
        r"\bполучил\w*\s+доступ\b",
        r"\bполучен\s+доступ\b",
        r"\bуспешн\w+\s+компрометац\w*\b",
        r"\bкомпрометац\w+\s+подтвержд\w*\b",
        r"\bкомпрометац\w+\s+зафиксирован\w*\b",
        r"\bT\d{4}(?:\.\d{3})?\b",
    ]
    if any(re.search(pattern, clean, flags=re.IGNORECASE) for pattern in unsafe_patterns):
        return fallback

    flow_count = _compact_int(bot_like_evidence.get("total_candidate_flows"))
    if flow_count and flow_count != 1 and re.search(r"\b(one|один)\s+(flow|флоу|поток)\b", low):
        return fallback

    required_tokens = ["bot-like", "c2-like", "network-flow evidence"]
    if not all(token in low for token in required_tokens):
        return fallback

    for key in ["src_ip", "dst_ip"]:
        value = bot_like_evidence.get(key)
        if value and str(value) not in clean:
            return fallback

    return clean


def _sanitize_llm_text(text: Any, *, source_payload: Dict[str, Any]) -> str:
    if text is None:
        return ""

    clean = str(text).strip()
    if not clean:
        return ""

    incident = _safe_dict(source_payload.get("incident"))
    attack_context = _safe_dict(source_payload.get("attack_context"))
    attack_class = _extract_attack_class_from_item(incident) or attack_context.get("attack_class")

    clean = _drop_disallowed_llm_sections(clean)

    clean = _replace_unknown_ips_with_payload_ips(clean, source_payload)
    
    clean = _fix_source_target_ip_confusion(clean, source_payload)
    
    clean = _replace_symbolic_context_tokens(clean, source_payload)

    common_replacements = [
        ("Подтверждённый DDoS", "Зафиксированный DDoS-паттерн"),
        ("подтверждённый DDoS", "зафиксированный DDoS-паттерн"),
        ("Подтвержденный DDoS", "Зафиксированный DDoS-паттерн"),
        ("подтвержденный DDoS", "зафиксированный DDoS-паттерн"),
        ("Подтверждённый DoS", "Зафиксированный DoS-паттерн"),
        ("подтверждённый DoS", "зафиксированный DoS-паттерн"),
        ("Подтвержденный DoS", "Зафиксированный DoS-паттерн"),
        ("подтвержденный DoS", "зафиксированный DoS-паттерн"),
        ("Подтверждён UDP-флуд", "Зафиксирован UDP flood-паттерн"),
        ("подтверждён UDP-флуд", "зафиксирован UDP flood-паттерн"),
        ("Подтвержден UDP-флуд", "Зафиксирован UDP flood-паттерн"),
        ("подтвержден UDP-флуд", "зафиксирован UDP flood-паттерн"),
        ("подтверждённый", "зафиксированный"),
        ("Подтверждённый", "Зафиксированный"),
        ("подтвержденный", "зафиксированный"),
        ("Подтвержденный", "Зафиксированный"),
        ("успешная компрометация", "риск несанкционированного доступа при подтверждении в логах"),
        ("Успешная компрометация", "Риск несанкционированного доступа при подтверждении в логах"),
        ("скомпрометирована учётная запись", "есть риск несанкционированного входа при успешной аутентификации"),
        ("скомпрометирована учетная запись", "есть риск несанкционированного входа при успешной аутентификации"),
        ("компрометация учётной записи", "риск несанкционированного входа при успешной аутентификации"),
        ("компрометация учетной записи", "риск несанкционированного входа при успешной аутентификации"),
        ("компрометации учётной записи", "несанкционированного входа при успешной аутентификации"),
        ("компрометации учетной записи", "несанкционированного входа при успешной аутентификации"),
        ("полная блокировка доступа", "риск деградации доступности"),
        ("Полная блокировка доступа", "Риск деградации доступности"),
        ("полная доступность под угрозой", "есть риск деградации доступности"),
        ("Полная доступность под угрозой", "Есть риск деградации доступности"),
        ("остановка сервиса", "деградация работы сервиса"),
        ("Остановка сервиса", "Деградация работы сервиса"),
        ("остановка работы сервиса", "деградация работы сервиса"),
        ("Остановка работы сервиса", "Деградация работы сервиса"),
        ("сервис недоступен", "возможна деградация доступности сервиса"),
        ("Сервис недоступен", "Возможна деградация доступности сервиса"),

        ("Подтверждён сетевой DDoS-паттерн", "Зафиксирован сетевой DDoS-паттерн"),
        ("подтверждён сетевой DDoS-паттерн", "зафиксирован сетевой DDoS-паттерн"),
        ("Подтвержден сетевой DDoS-паттерн", "Зафиксирован сетевой DDoS-паттерн"),
        ("подтвержден сетевой DDoS-паттерн", "зафиксирован сетевой DDoS-паттерн"),

        ("атака полностью загружает целевой сервис", "наблюдается высокий риск деградации целевого сервиса"),
        ("Атака полностью загружает целевой сервис", "Наблюдается высокий риск деградации целевого сервиса"),
        ("полностью загружает целевой сервис", "создаёт риск деградации целевого сервиса"),
        ("Полностью загружает целевой сервис", "Создаёт риск деградации целевого сервиса"),

        ("доступность под угрозой", "есть риск деградации доступности"),
        ("Доступность под угрозой", "Есть риск деградации доступности"),
        ("под угрозой полной недоступности", "есть риск деградации доступности"),
        ("Под угрозой полной недоступности", "Есть риск деградации доступности"),
        ("полной недоступности", "деградации доступности"),

        ("компрометированная учётная запись", "действительная учётная запись без подтверждения легитимности"),
        ("компрометированная учетная запись", "действительная учётная запись без подтверждения легитимности"),
        ("компрометированную учётную запись", "действительную учётную запись без подтверждения легитимности"),
        ("компрометированную учетную запись", "действительную учётную запись без подтверждения легитимности"),
        
        ("цель полностью перегружена", "наблюдается высокая концентрация трафика на цели"),
        ("Цель полностью перегружена", "Наблюдается высокая концентрация трафика на цели"),
        ("атака полностью насыщает канал до цели", "наблюдается риск насыщения канала до цели"),
        ("Атака полностью насыщает канал до цели", "Наблюдается риск насыщения канала до цели"),
        ("доступность сервиса под угрозой", "есть риск деградации доступности сервиса"),
        ("Доступность сервиса под угрозой", "Есть риск деградации доступности сервиса"),
        ("угроза отказу в обслуживании", "риск отказа в обслуживании"),
        ("Угроза отказу в обслуживании", "Риск отказа в обслуживании"),

        ("без успешных входов", "успешность входа требует проверки по auth logs"),
        ("Без успешных входов", "Успешность входа требует проверки по auth logs"),
        ("Не зафиксировано компрометации учётных записей или доступа к системе.", "Факт успешного доступа не подтверждается flow/PCAP snapshot и требует проверки по журналам."),
        ("Не зафиксировано компрометации учетных записей или доступа к системе.", "Факт успешного доступа не подтверждается flow/PCAP snapshot и требует проверки по журналам."),

        ("за последние 5 минут", "за период окон инцидента"),
        ("За последние 5 минут", "За период окон инцидента"),
        ("на интерфейсе источника", "на целевом хосте или сетевом периметре"),
        ("на источнике атаки", "на целевом хосте или сетевом периметре"),

        ("через успешный brute force", "при успешной аутентификации"),
        ("возможна риск", "возможен риск"),
        ("Возможна риск", "Возможен риск"),
        ("или lateral movement", "или другие действия после входа"),
        ("lateral movement", "другие действия после входа"),
        ("риск деградации доступности возможна", "возможен риск деградации доступности"),
        ("Риск деградации доступности возможна", "Возможен риск деградации доступности"),
        ("сервис есть риск деградации доступности", "есть риск деградации доступности сервиса"),
        ("Сервис есть риск деградации доступности", "Есть риск деградации доступности сервиса"),

        ("критическая нагрузка на сервис", "высокая концентрация трафика на сервис"),
        ("Критическая нагрузка на сервис", "Высокая концентрация трафика на сервис"),
        ("высокая доля трафика от источников", "высокая доля трафика к целевому сервису"),
        ("Высокая доля трафика от источников", "Высокая доля трафика к целевому сервису"),

        ("для порта 22 на источнике", "для SSH на целевом хосте или сетевом периметре"),
        ("Для порта 22 на источнике", "Для SSH на целевом хосте или сетевом периметре"),

        ("Обнаружен входящий сканирование", "Обнаружено входящее сканирование"),
        ("обнаружен входящий сканирование", "обнаружено входящее сканирование"),
        ("Проверены 20 стандартных портов", "В sample_ports показаны 20 примерных портов"),
        ("проверены 20 стандартных портов", "в sample_ports показаны 20 примерных портов"),

        ("публичных сервисов", "доступных сервисов"),
        ("Публичных сервисов", "Доступных сервисов"),
        ("уязвимых публичных сервисов", "уязвимых доступных сервисов"),
        ("доступны извне", "доступны из сегмента источника"),
        ("Доступны извне", "Доступны из сегмента источника"),

        ("перегрузка CPU/интерфейса", "перегрузка целевого сервиса или сетевого интерфейса"),
        ("Перегрузка CPU/интерфейса", "Перегрузка целевого сервиса или сетевого интерфейса"),
        ("перегрузка CPU", "перегрузка целевого сервиса"),
        ("Перегрузка CPU", "Перегрузка целевого сервиса"),

        ("после успешной аутентификации после успешной аутентификации", "при успешной аутентификации"),
        ("После успешной аутентификации после успешной аутентификации", "При успешной аутентификации"),
        ("получения доступа", "несанкционированного входа при успешной аутентификации"),

        ("fail2ban на источнике", "fail2ban на целевом хосте или сетевом периметре"),
        ("Fail2ban на источнике", "Fail2ban на целевом хосте или сетевом периметре"),
        ("на источнике (192.168.100.20)", "на целевом хосте или сетевом периметре"),

        ("за последние 24 часа", "за период инцидента"),
        ("За последние 24 часа", "За период инцидента"),

        ("внешнего reconnaissance", "разведки из сегмента источника"),
        ("Внешнего reconnaissance", "Разведки из сегмента источника"),
        ("публичных приложений", "доступных сервисов"),
        ("Публичных приложений", "Доступных сервисов"),
        ("внешних сервисов", "доступных сервисов"),
        ("Внешних сервисов", "Доступных сервисов"),

        ("при успешной аутентификации при успешной аутентификации", "при успешной аутентификации"),
        ("При успешной аутентификации при успешной аутентификации", "При успешной аутентификации"),
        ("несанкционированного входа при успешной аутентификации при успешной аутентификации", "несанкционированного входа при успешной аутентификации"),

        ("через нагрузка на целевой TCP-сервис", "через нагрузку на целевой TCP-сервис"),
        ("Через нагрузка на целевой TCP-сервис", "Через нагрузку на целевой TCP-сервис"),
        ("DoS/service pressure через нагрузка", "DoS/service pressure через нагрузку"),
        ("DoS/service pressure Через нагрузка", "DoS/service pressure через нагрузку"),

        ("защиты от перегрузки соединениями single-source service pressure по сетевым признакам", "защиту от перегрузки соединениями по сетевым признакам"),
        ("Защиты от перегрузки соединениями single-source service pressure по сетевым признакам", "Защиту от перегрузки соединениями по сетевым признакам"),

        ("есть риск деградации доступности возможна", "возможен риск деградации доступности"),
        ("Есть риск деградации доступности возможна", "Возможен риск деградации доступности"),

        ("угроза доступности", "риск деградации доступности"),
        ("Угроза доступности", "Риск деградации доступности"),

        ("медленным истощением соединения", "нагрузкой на целевой TCP-сервис"),
        ("Медленным истощением соединения", "Нагрузкой на целевой TCP-сервис"),

        ("rate limiting к источнику", "rate limiting на целевом хосте или сетевом периметре"),
        ("Rate limiting к источнику", "Rate limiting на целевом хосте или сетевом периметре"),
        ("применение rate limiting к источнику", "применение rate limiting на целевом хосте или сетевом периметре"),
        ("Применение rate limiting к источнику", "Применение rate limiting на целевом хосте или сетевом периметре"),

        ("Настройки fail2ban/rate limiting для источника", "Настройки fail2ban/rate limiting на целевом хосте или сетевом периметре"),
        ("настройки fail2ban/rate limiting для источника", "настройки fail2ban/rate limiting на целевом хосте или сетевом периметре"),

        ("внешних удалённых сервисов", "доступных удалённых сервисов"),
        ("Внешних удалённых сервисов", "Доступных удалённых сервисов"),
        ("внешних удаленных сервисов", "доступных удалённых сервисов"),
        ("Внешних удаленных сервисов", "Доступных удалённых сервисов"),

        ("публичных приложений", "доступных сервисов"),
        ("Публичных приложений", "Доступных сервисов"),
        
        ("возможна компрометация доступов", "есть риск несанкционированного входа при успешной аутентификации"),
        ("Возможна компрометация доступов", "Есть риск несанкционированного входа при успешной аутентификации"),
        ("активное сканирование учётных данных по SSH", "активные попытки подбора учётных данных по SSH"),
        ("Активное сканирование учётных данных по SSH", "Активные попытки подбора учётных данных по SSH"),

        ("(2 успешных/неуспешных события)", "; успешность входа требует проверки по auth logs"),
        ("2 успешных/неуспешных события", "успешность входа требует проверки по auth logs"),
        ("успешных/неуспешных события", "события, успешность которых требует проверки по auth logs"),

        ("Связь с известными slowloris-поддельными паттернами в истории инцидентов.", "Проверить, повторяется ли single-source service pressure в соседних окнах анализа."),
        ("связь с известными slowloris-поддельными паттернами в истории инцидентов.", "проверить, повторяется ли single-source service pressure в соседних окнах анализа."),
        ("slowloris-поддельными паттернами", "single-source service pressure по сетевым признакам"),

        ("сетевом периметре 192.168.100.20 по порту 22", "сетевом периметре для SSH"),
        ("сетевом периметре 192.168.100.20", "сетевом периметре"),
        ("с целевой системы", "на целевом хосте или из сегмента источника"),
        

        ("сетевой DoS-инцидент", "сетевой DDoS-инцидент"),
        ("Сетевой DoS-инцидент", "Сетевой DDoS-инцидент"),
        ("через сетевой DoS", "через DDoS-паттерн"),
        ("Через сетевой DoS", "Через DDoS-паттерн"),

        ("ближайшие 15 минут", "период соседних окон анализа"),
        ("Ближайшие 15 минут", "Период соседних окон анализа"),
        ("в ближайшие 15 минут", "в соседних окнах анализа"),
        ("В ближайшие 15 минут", "В соседних окнах анализа"),

        ("публичных веб-сервисов", "доступных сервисов"),
        ("Публичных веб-сервисов", "Доступных сервисов"),
        ("публичные веб-сервисы", "доступные сервисы"),
        ("Публичные веб-сервисы", "Доступные сервисы"),
        ("public-facing", "доступный"),
        ("Public-facing", "Доступный"),

        ("SSH, FTP, HTTP", "порты из sample_ports"),
        ("SSH и FTP", "сервисы на портах из sample_ports"),
        ("SSH и HTTP", "сервисы на портах из sample_ports"),
        ("по SSH и FTP", "по сервисам на портах из sample_ports"),
        ("включая известные сервисы", "по портам из sample_ports"),
        ("Включая известные сервисы", "По портам из sample_ports"),
        ("известные сервисы", "порты из sample_ports"),
        ("Известные сервисы", "Порты из sample_ports"),

        ("для внешнего доступа", "из сегмента источника"),
        ("Для внешнего доступа", "Из сегмента источника"),
        ("внешнего доступа", "доступа из сегмента источника"),
        ("Внешнего доступа", "Доступа из сегмента источника"),

        ("учетных данных", "учётных данных"),
        ("учетные данные", "учётные данные"),

        ("CPU/RAM", "ресурсы целевого сервиса"),
        ("cpu/ram", "ресурсы целевого сервиса"),
        ("CPU", "целевой сервис"),
        ("cpu", "целевой сервис"),
        ("RAM", "ресурсы сервиса"),
        ("ram", "ресурсы сервиса"),
        ("slowloris", "single-source service pressure"),
        ("Slowloris", "single-source service pressure"),

        ("риск деградации доступности к нему возможна", "возможен риск деградации доступности сервиса"),
        ("Риск деградации доступности к нему возможна", "Возможен риск деградации доступности сервиса"),

        ("медленным истощением соединений", "нагрузкой соединениями на целевой TCP-сервис"),
        ("Медленным истощением соединений", "Нагрузкой соединениями на целевой TCP-сервис"),
        ("single-source service pressure-like", "single-source service pressure"),

        ("без использования ключей", "способ аутентификации требует проверки по auth logs"),
        ("Без использования ключей", "Способ аутентификации требует проверки по auth logs"),
        ("отсутствие rate limiting", "необходимость проверки rate limiting"),
        ("Отсутствие rate limiting", "Необходимость проверки rate limiting"),
        ("использование паролей вместо ключей", "характер SSH/auth попыток требует проверки по auth logs"),
        ("Использование паролей вместо ключей", "Характер SSH/auth попыток требует проверки по auth logs"),

        ("MFA (если применимо)", "дополнительные SSH access controls при наличии в политике"),
        ("MFA/fail2ban", "SSH access controls"),
        ("MFA", "SSH access controls"),

        ("по портам из sample_ports (из sample_ports)", "по портам из sample_ports"),
        ("публичных портов", "доступных портов"),
        ("Публичных портов", "Доступных портов"),
        ("открытых публичных портов", "открытых доступных портов"),
        ("Открытых публичных портов", "Открытых доступных портов"),
        ("доступность доступных сервисов", "доступность сервисов"),
        ("Доступность доступных сервисов", "Доступность сервисов"),

        ("перегрузка целевого сервиса/ресурсы сервиса не указана", "дополнительные метрики нагрузки не представлены в payload"),
        ("Перегрузка целевого сервиса/ресурсы сервиса не указана", "Дополнительные метрики нагрузки не представлены в payload"),
    ]
    clean = _sanitize_replace_many(clean, common_replacements)

    bot_like_evidence = _safe_dict(source_payload.get("bot_like_beaconing_evidence"))

    def _soften_confirmed_word(match: re.Match) -> str:
        word = match.group(0)
        is_upper = word[0].isupper()
        low = word.lower()

        if low.endswith(("ная", "ена")):
            repl = "зафиксирована"
        elif low.endswith(("ное", "ено")):
            repl = "зафиксировано"
        elif low.endswith(("ные", "ены")):
            repl = "зафиксированы"
        elif low.endswith("ный"):
            repl = "зафиксированный"
        else:
            repl = "зафиксирован"

        return repl[:1].upper() + repl[1:] if is_upper else repl

    clean = re.sub(
        r"\b[Пп]одтвержд[её]н(ный|ная|ное|ные|а|о|ы)?\b",
        _soften_confirmed_word,
        clean,
    )
    clean = re.sub(
        r"\b[Пп]одтвержден(ный|ная|ное|ные|а|о|ы)?\b",
        _soften_confirmed_word,
        clean,
    )

    if bot_like_evidence:
        clean = _sanitize_bot_like_llm_text(clean, source_payload=source_payload)
        clean = _ensure_all_next_steps_in_text(clean, source_payload)
        return re.sub(r"\n{3,}", "\n\n", clean).strip()

    if attack_class == "DDoS":
        clean = _sanitize_replace_many(clean, [
            ("DoS-атакующий поток", "DDoS-паттерн трафика"),
            ("DoS атакующий поток", "DDoS-паттерн трафика"),
            ("DoS-поток", "DDoS-паттерн трафика"),
            ("rate limiting на уровне источника", "rate limiting по сервису/протоколу"),
            ("блокировку одного IP", "проверку upstream/firewall filtering без фокуса на один IP"),
            ("auth logs", "service/perimeter telemetry"),
            ("успешность входа", "доступность сервиса"),
            ("учётные записи", "сетевые источники"),
            ("учетные записи", "сетевые источники"),
            ("MFA", "firewall/perimeter controls"),
            ("fail2ban", "firewall/perimeter controls"),
            ("SSH access controls", "firewall/perimeter controls"),
        ])

    if attack_class == "DoS":
        clean = _sanitize_replace_many(clean, [
            ("slowloris-подобный паттерн", "single-source service pressure"),
            ("Slowloris-подобный паттерн", "single-source service pressure"),
            ("slowloris-like", "single-source service pressure"),
            ("медленный TCP-флоу", "нагрузка на целевой TCP-сервис"),
            ("медленный TCP-flow", "нагрузка на целевой TCP-сервис"),
            ("остановка обработки запросов", "деградация обработки запросов"),
            ("Остановка обработки запросов", "Деградация обработки запросов"),
            ("через медленные TCP-сессии", "через нагрузку на целевой TCP-сервис"),
            ("Через медленные TCP-сессии", "Через нагрузку на целевой TCP-сервис"),
            ("медленные TCP-сессии", "нагрузка на целевой TCP-сервис"),
            ("Медленные TCP-сессии", "Нагрузка на целевой TCP-сервис"),
            ("защиты от медленных соединений", "защиты от перегрузки соединениями"),
            ("Защиты от медленных соединений", "Защиты от перегрузки соединениями"),
            ("slowloris-подобными атаками", "single-source service pressure по сетевым признакам"),
            ("Slowloris-подобными атаками", "single-source service pressure по сетевым признакам"),
            ("через медленный TCP-поток", "через нагрузку на целевой TCP-сервис"),
            ("Через медленный TCP-поток", "Через нагрузку на целевой TCP-сервис"),
            ("медленный TCP-поток", "нагрузка на целевой TCP-сервис"),
            ("Медленный TCP-поток", "Нагрузка на целевой TCP-сервис"),
            ("DoS-атакующий поток", "DoS/service pressure"),
            ("DoS атакующий поток", "DoS/service pressure"),
            ("медленному истощению соединения", "нагрузке на целевой TCP-сервис"),
            ("Медленному истощению соединения", "Нагрузке на целевой TCP-сервис"),
            ("медленное истощение соединения", "нагрузка на целевой TCP-сервис"),
            ("Медленное истощение соединения", "Нагрузка на целевой TCP-сервис"),
            ("возможны отказ в обслуживании", "возможен риск деградации доступности"),
            ("Возможны отказ в обслуживании", "Возможен риск деградации доступности"),
            ("auth logs", "service/perimeter telemetry"),
            ("успешность входа", "доступность сервиса"),
            ("учётные записи", "сетевые источники"),
            ("учетные записи", "сетевые источники"),
            ("MFA", "service/perimeter controls"),
            ("fail2ban", "service/perimeter controls"),
            ("медленным истощением соединений", "нагрузкой соединениями на целевой TCP-сервис"),
            ("Медленным истощением соединений", "Нагрузкой соединениями на целевой TCP-сервис"),
            ("single-source service pressure-like", "single-source service pressure"),
            ("SSH access controls", "service/perimeter controls"),
        ])

    if attack_class in {"password", "Brute Force"}:
        clean = _sanitize_replace_many(clean, [
            ("компрометация учётной записи", "риск несанкционированного входа при успешной аутентификации"),
            ("компрометация учетной записи", "риск несанкционированного входа при успешной аутентификации"),
            ("компрометации учётной записи", "несанкционированного входа при успешной аутентификации"),
            ("компрометации учетной записи", "несанкционированного входа при успешной аутентификации"),
        ])

    if attack_class == "password":
        clean = _sanitize_replace_many(clean, [
            ("перебор паролей (brute force)", "подбор пароля SSH"),
            ("перебор паролей brute force", "подбор пароля SSH"),
            ("brute force по SSH", "password guessing по SSH"),
            ("Brute force по SSH", "Password guessing по SSH"),
            ("Brute Force по SSH", "Password guessing по SSH"),
        ])

    if attack_class in {"scanning", "Reconnaissance"}:
        allowed_ports = _collect_sample_ports_from_payload(source_payload)
        filtered_lines: List[str] = []

        for line in clean.splitlines():
            if _scan_recon_line_uses_unverified_port(line, allowed_ports):
                continue
            filtered_lines.append(line)

        clean = "\n".join(filtered_lines).strip()

        clean = _sanitize_replace_many(clean, [
            (
                "Наличие открытых служб аутентификации (SSH, Telnet, SMTP и др.).",
                "Наличие открытых сервисов на портах из sample_ports.",
            ),
            (
                "открытых служб аутентификации (SSH, Telnet, SMTP и др.)",
                "открытых сервисов на портах из sample_ports",
            ),
            (
                "уязвимости веб-сервисов на портах",
                "уязвимости сервисов на портах",
            ),
            (
                "веб-сервисов на портах",
                "сервисов на портах",
            ),
            (
                "Проверить логи аутентификации на целевом хосте.",
                "Проверить сервисные логи на целевом хосте по портам из sample_ports.",
            ),
            (
                "Аутентификационные логи на 192.168.100.10 за период сканирования.",
                "Сервисные логи на 192.168.100.10 за период сканирования.",
            ),
            (
                "Наличие в auth logs попыток входа по портам из sample_ports — успешность входа требует проверки по auth logs.",
                "Наличие последующих событий на сервисах из sample_ports.",
            ),
            (
                "возможна попытка эксплуатации или перебора учётных данных",
                "возможны последующие попытки взаимодействия с доступными сервисами",
            ),
            (
                "возможна попытка эксплуатации или перебора учетных данных",
                "возможны последующие попытки взаимодействия с доступными сервисами",
            ),
            (
                "перебора учётных данных",
                "последующего взаимодействия с доступными сервисами",
            ),
            (
                "перебора учетных данных",
                "последующего взаимодействия с доступными сервисами",
            ),
            (
                "Состояние rate limiting для портов 22, 23, 53, 80 — при наличии политик.",
                "Состояние правил контроля доступа/лимитирования для сервисов на sample_ports — при наличии политик.",
            ),
            (
                "Соответствие открытых портов на 192.168.100.10 с известными доступными сервисами.",
                "Соответствие открытых портов на 192.168.100.10 с разрешённой инвентаризацией сервисов.",
            ),
            (
                "проверить наличие ответов на сканируемые порты и сопоставить с известными сервисами",
                "проверить наличие ответов на сканируемые порты и сопоставить с разрешённой инвентаризацией сервисов",
            ),
            (
                "SSH access controls",
                "правила контроля доступа для сервисов на sample_ports",
            ),
        ])
        
        clean = _fix_scan_recon_port_count_text(clean, source_payload)

    if not clean.strip():
        clean = _fallback_safe_llm_text(source_payload=source_payload)

    clean = _ensure_all_next_steps_in_text(clean, source_payload)

    # Keep final text compact and remove accidental repeated empty lines.
    clean = re.sub(r"\n{3,}", "\n\n", clean).strip()
    return clean


def build_incident_llm_report(
    *,
    incident_id: str,
    session_id: str,
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    windows: List[Dict[str, Any]],
    pcap_chunks: List[Dict[str, Any]],
    timeout: int = 300,
    use_llm: bool = True,
) -> Dict[str, Any]:
    bot_like_evidence = _compact_bot_like_incident_evidence(
        _extract_bot_like_latest_evidence(incident),
        incident,
        pcap_chunks=pcap_chunks,
        incident_id=incident_id,
        session_id=session_id,
    )

    if bot_like_evidence:
        current_technique = {}
        predicted_next_steps = []
        related_techniques = []
        mapping_confidence = "not_applicable"
    else:
        current_technique = _get_current_technique(incident, windows, alerts)
        predicted_next_steps = _get_predicted_next_steps(
            current_technique=current_technique,
            incident=incident,
            alerts=alerts,
            windows=windows,
            pcap_chunks=pcap_chunks,
        )

        related_techniques = _get_related_techniques(
            incident=incident,
            alerts=alerts,
            windows=windows,
            pcap_chunks=pcap_chunks,
        )
        mapping_confidence = _get_mapping_confidence(incident, windows)

    top_services = _build_top_services(windows)
    scan_targets = _build_scan_targets(windows)

    mitre = {
        "current_technique": current_technique,
        "predicted_next_steps": predicted_next_steps,
        "related_techniques": related_techniques,
        "mapping_confidence": mapping_confidence,
    }

    attack_context = _build_llm_attack_context(
        incident=incident,
        alerts=alerts,
        windows=windows,
        pcap_chunks=pcap_chunks,
        top_services=top_services,
        scan_targets=scan_targets,
        mitre=mitre,
        bot_like_evidence=bot_like_evidence,
    )

    source_payload = {
        "report_scope": "incident_snapshot",
        "can_run_while_session_running": True,
        "generated_at": _now_iso(),
        "session_id": session_id,
        "incident_id": incident_id,
        "incident": incident,
        "alerts": alerts,
        "windows": windows,
        "pcap_chunks": pcap_chunks,
        "top_attacked_services_by_flows": top_services,
        "scan_targets": scan_targets,
        "mitre": mitre,
        "attack_context": attack_context,
    }
    if bot_like_evidence:
        source_payload["bot_like_beaconing_evidence"] = bot_like_evidence

    deterministic_sections = _build_deterministic_sections(
        incident_id=incident_id,
        session_id=session_id,
        incident=incident,
        alerts=alerts,
        windows=windows,
        chunks=pcap_chunks,
        current_technique=current_technique,
        next_steps=predicted_next_steps,
        related_techniques=related_techniques,
        bot_like_evidence=bot_like_evidence,
    )

    llm_result = {
        "ok": False,
        "model": os.getenv("ATLAS_LLM_MODEL") or os.getenv("OLLAMA_MODEL") or "t-tech/T-lite-it-2.1:q5_0",
        "text": "",
        "error": None,
    }

    if use_llm:
        prompt = _build_llm_prompt(
            incident_id=incident_id,
            session_id=session_id,
            source_payload=source_payload,
            deterministic_sections=deterministic_sections,
        )
        llm_result = _call_ollama(prompt, timeout=timeout)

    llm_used = bool(llm_result.get("ok") and llm_result.get("text"))
    llm_text_ru = (
        _sanitize_llm_text(llm_result.get("text"), source_payload=source_payload)
        if llm_used
        else ""
    )
    if bot_like_evidence and not llm_text_ru:
        llm_text_ru = _fallback_safe_llm_text(source_payload=source_payload)

    report = {
        "ok": True,
        "report_type": "incident_snapshot",
        "can_run_while_session_running": True,
        "session_id": session_id,
        "incident_id": incident_id,
        "llm_used": llm_used,
        "model": llm_result.get("model"),
        "llm_error": None if llm_used else llm_result.get("error"),
        "llm_notes_ru": llm_text_ru,
        "source_payload": source_payload,
        **deterministic_sections,
    }

    if llm_used:
        report["llm_additional_notes_ru"] = llm_text_ru

    return report
