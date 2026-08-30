from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Dict, List, Optional

import numpy as np
from fastapi import HTTPException, UploadFile

from ..ingestion.flow_extractor_v1 import extract_ipv4_flows_v1
from ..ingestion.pcap_to_batch_json import build_batch_rows
from ..ingestion.postprocess_pcap_response import apply_guardrails
from ..models import MLPrediction
from .narrative_constants import (
    CLASS_BRIEF_RU,
    MITRE_BRIEF_RU,
    PCAP_MITRE_ATTACK_CLASSES,
)

logger = logging.getLogger(__name__)


@dataclass
class PcapPipelineDeps:
    ml_model: Any
    label_encoder: Any
    feature_names: List[str]
    rag_service: Any | None = None


def _normalize_observed_context(observed_context: Optional[Any]) -> Dict[str, Any]:
    if not observed_context:
        return {}

    if hasattr(observed_context, "model_dump"):
        observed_context = observed_context.model_dump(exclude_none=True)
    elif hasattr(observed_context, "dict"):
        observed_context = observed_context.dict(exclude_none=True)
    elif not isinstance(observed_context, dict):
        try:
            observed_context = dict(observed_context)
        except Exception:
            return {}

    normalized: Dict[str, Any] = {}

    src_ip = observed_context.get("src_ip") or observed_context.get("IPV4_SRC_ADDR")
    dst_ip = observed_context.get("dst_ip") or observed_context.get("IPV4_DST_ADDR")

    if src_ip not in (None, ""):
        normalized["src_ip"] = str(src_ip)
    if dst_ip not in (None, ""):
        normalized["dst_ip"] = str(dst_ip)

    for key in ["timestamp", "flow_id"]:
        value = observed_context.get(key)
        if value not in (None, ""):
            normalized[key] = str(value)

    for key in ["src_port", "dst_port", "protocol"]:
        value = observed_context.get(key)
        if value is not None:
            try:
                normalized[key] = int(value)
            except Exception:
                normalized[key] = value

    for key in ["l7_label_inferred", "l7_proto_mapped", "mapping_strategy", "l7_confidence", "row_status"]:
        value = observed_context.get(key)
        if value not in (None, ""):
            normalized[key] = value

    return normalized


def _summarize_batch_results(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_rows = len(items)
    success_rows = sum(1 for item in items if item.get("http_status") == 200)
    error_rows = total_rows - success_rows

    class_counter: Counter[str] = Counter()
    attack_class_counter: Counter[str] = Counter()
    src_ip_counter: Counter[str] = Counter()
    dst_ip_counter: Counter[str] = Counter()
    dst_port_counter: Counter[str] = Counter()
    mitre_counter: Counter[str] = Counter()
    mitre_name_map: Dict[str, str] = {}
    next_step_counter: Counter[str] = Counter()
    next_step_name_map: Dict[str, str] = {}

    benign_rows = 0
    attack_rows = 0

    for item in items:
        predicted_class = item.get("predicted_class") or "UNKNOWN"
        class_counter[predicted_class] += 1

        raw_response = item.get("raw_response") or {}
        observed_context = raw_response.get("observed_context", {}) or {}

        if observed_context.get("src_ip"):
            src_ip_counter[str(observed_context["src_ip"])] += 1
        if observed_context.get("dst_ip"):
            dst_ip_counter[str(observed_context["dst_ip"])] += 1
        if observed_context.get("dst_port") is not None:
            dst_port_counter[str(observed_context["dst_port"])] += 1

        if predicted_class == "Benign":
            benign_rows += 1
        elif predicted_class not in {"ERROR", "HTTP_ERROR", "UNKNOWN"}:
            attack_rows += 1
            attack_class_counter[predicted_class] += 1

        technique_info = raw_response.get("technique_info")
        if isinstance(technique_info, dict):
            technique_id = technique_info.get("short_id") or technique_info.get("id")
            technique_name = str(technique_info.get("name") or "Unknown")
            if technique_id:
                mitre_counter[str(technique_id)] += 1
                mitre_name_map[str(technique_id)] = technique_name

        for step in raw_response.get("predicted_next_steps", []) or []:
            if not isinstance(step, dict):
                continue
            step_id = step.get("short_id") or step.get("technique_id")
            step_name = str(step.get("name") or "Unknown")
            if step_id:
                next_step_counter[str(step_id)] += 1
                next_step_name_map[str(step_id)] = step_name

    attack_ratio = (attack_rows / total_rows) if total_rows else 0.0

    risk_level = "Низкий"
    if attack_ratio >= 0.75:
        risk_level = "Высокий"
    elif attack_ratio >= 0.30:
        risk_level = "Средний"

    dominant_attack_class = None
    dominant_attack_count = 0
    if attack_class_counter:
        dominant_attack_class, dominant_attack_count = attack_class_counter.most_common(1)[0]

    executive_summary = (
        f"В загруженном CSV обработано {total_rows} строк, из них {attack_rows} "
        f"({attack_ratio * 100:.1f}%) классифицированы как атакующие."
    )
    if attack_class_counter:
        executive_summary += (
            " Среди наиболее частых классов: "
            + ", ".join([f"{k} — {v}" for k, v in attack_class_counter.items()])
            + "."
        )

    operational_context = (
        f"Наиболее часто встречающиеся Destination IP: "
        f"{', '.join(list(dst_ip_counter.keys())[:3]) if dst_ip_counter else 'нет данных'}. "
        f"Наиболее часто встречающиеся Destination port: "
        f"{', '.join(list(dst_port_counter.keys())[:3]) if dst_port_counter else 'нет данных'}."
    )

    mitre_summary = (
        f"Наиболее частые MITRE-сопоставления: "
        f"{', '.join([f'{k} ({mitre_name_map.get(k, 'Unknown')}) — {v}' for k, v in mitre_counter.items()]) if mitre_counter else 'не выявлены'}. "
        f"Наиболее частые прогнозируемые следующие шаги: "
        f"{', '.join([f'{k} ({next_step_name_map.get(k, 'Unknown')}) — {v}' for k, v in next_step_counter.items()]) if next_step_counter else 'не выявлены'}."
    )

    recommended_actions = [
        "Проверить наиболее часто затрагиваемые целевые узлы и сервисы.",
        "Провести ручную валидацию строк, относящихся к атакующим классам.",
        "Сопоставить MITRE-сопоставления и predicted next steps с журналами доступа и SIEM-событиями.",
    ]

    mitre_distribution = {
        technique_id: {
            "name": mitre_name_map.get(technique_id, "Unknown"),
            "count": count,
        }
        for technique_id, count in mitre_counter.items()
    }

    next_steps_distribution = {
        step_id: {
            "name": next_step_name_map.get(step_id, "Unknown"),
            "count": count,
        }
        for step_id, count in next_step_counter.items()
    }

    return {
        "total_rows": total_rows,
        "success_rows": success_rows,
        "error_rows": error_rows,
        "benign_rows": benign_rows,
        "attack_rows": attack_rows,
        "attack_ratio": attack_ratio,
        "detected_attack_classes": list(attack_class_counter.keys()),
        "attack_class_distribution": dict(attack_class_counter),
        "class_distribution": dict(class_counter),
        "top_src_ips": dict(src_ip_counter.most_common(10)),
        "top_dst_ips": dict(dst_ip_counter.most_common(10)),
        "top_dst_ports": dict(dst_port_counter.most_common(10)),
        "mitre_distribution": mitre_distribution,
        "next_steps_distribution": next_steps_distribution,
        "batch_conclusion": {
            "risk_level": risk_level,
            "dominant_attack_class": dominant_attack_class,
            "dominant_attack_count": dominant_attack_count,
            "executive_summary": executive_summary,
            "operational_context": operational_context,
            "mitre_summary": mitre_summary,
            "recommended_actions": recommended_actions,
        },
    }


def _summary_tables(summary: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    return {
        "class_df": [
            {"predicted_class": k, "count": v}
            for k, v in summary.get("class_distribution", {}).items()
        ],
        "attack_class_df": [
            {"attack_class": k, "count": v}
            for k, v in summary.get("attack_class_distribution", {}).items()
        ],
        "src_ip_df": [
            {"src_ip": k, "count": v}
            for k, v in summary.get("top_src_ips", {}).items()
        ],
        "dst_ip_df": [
            {"dst_ip": k, "count": v}
            for k, v in summary.get("top_dst_ips", {}).items()
        ],
        "dst_port_df": [
            {"dst_port": k, "count": v}
            for k, v in summary.get("top_dst_ports", {}).items()
        ],
        "mitre_df": [
            {
                "technique_id": technique_id,
                "technique_name": info.get("name", "Unknown"),
                "count": info.get("count", 0),
                "label": f"{technique_id} — {info.get('name', 'Unknown')}",
            }
            for technique_id, info in summary.get("mitre_distribution", {}).items()
        ],
        "next_steps_df": [
            {
                "step_id": step_id,
                "step_name": info.get("name", "Unknown"),
                "count": info.get("count", 0),
                "label": f"{step_id} — {info.get('name', 'Unknown')}",
            }
            for step_id, info in summary.get("next_steps_distribution", {}).items()
        ],
    }


def _build_batch_narrative_payload(summary: Dict[str, Any], items: List[Dict[str, Any]]) -> Dict[str, Any]:
    class_items = [
        {
            "class_name": class_name,
            "count": count,
            "brief_ru": CLASS_BRIEF_RU.get(class_name, "Класс сетевой угрозы, выявленный моделью."),
        }
        for class_name, count in summary.get("attack_class_distribution", {}).items()
    ]

    mitre_items = [
        {
            "technique_id": technique_id,
            "technique_name": info.get("name", "Unknown"),
            "count": info.get("count", 0),
            "brief_ru": MITRE_BRIEF_RU.get(
                technique_id,
                "Выявленное MITRE-сопоставление, требующее дополнительной интерпретации.",
            ),
        }
        for technique_id, info in summary.get("mitre_distribution", {}).items()
    ]

    next_step_items = [
        {
            "step_id": step_id,
            "step_name": info.get("name", "Unknown"),
            "count": info.get("count", 0),
            "brief_ru": MITRE_BRIEF_RU.get(
                step_id,
                "Прогнозируемый следующий шаг, который может развивать текущую угрозу.",
            ),
        }
        for step_id, info in summary.get("next_steps_distribution", {}).items()
    ]

    representative_attack_rows = []
    for item in items:
        if item.get("predicted_class") in {"Benign", "ERROR", "HTTP_ERROR", "UNKNOWN"}:
            continue

        raw_response = item.get("raw_response") or {}
        observed_context = raw_response.get("observed_context", {}) or {}
        technique_info = raw_response.get("technique_info") or {}

        representative_attack_rows.append(
            {
                "row_index": item.get("row_index"),
                "predicted_class": item.get("predicted_class"),
                "probability": item.get("probability"),
                "src_ip": observed_context.get("src_ip"),
                "dst_ip": observed_context.get("dst_ip"),
                "src_port": observed_context.get("src_port"),
                "dst_port": observed_context.get("dst_port"),
                "protocol": observed_context.get("protocol"),
                "timestamp": observed_context.get("timestamp"),
                "flow_id": observed_context.get("flow_id"),
                "technique_id": technique_info.get("short_id") or technique_info.get("id"),
                "technique_name": technique_info.get("name"),
                "next_steps": [
                    {
                        "step_id": step.get("short_id") or step.get("technique_id"),
                        "step_name": step.get("name"),
                        "probability": step.get("probability"),
                    }
                    for step in (raw_response.get("predicted_next_steps") or [])[:3]
                    if isinstance(step, dict)
                ],
            }
        )

    representative_attack_rows = sorted(
        representative_attack_rows,
        key=lambda x: (x.get("probability") is not None, x.get("probability") or 0.0),
        reverse=True,
    )[:10]

    return {
        "batch_meta": {
            "total_rows": summary.get("total_rows", 0),
            "success_rows": summary.get("success_rows", 0),
            "error_rows": summary.get("error_rows", 0),
            "benign_rows": summary.get("benign_rows", 0),
            "attack_rows": summary.get("attack_rows", 0),
            "attack_ratio": summary.get("attack_ratio", 0.0),
        },
        "risk_assessment": {
            "risk_level": summary.get("batch_conclusion", {}).get("risk_level", "не определен"),
            "dominant_attack_class": summary.get("batch_conclusion", {}).get("dominant_attack_class"),
            "dominant_attack_count": summary.get("batch_conclusion", {}).get("dominant_attack_count", 0),
        },
        "detected_attack_classes": class_items,
        "network_context_summary": {
            "top_src_ips": summary.get("top_src_ips", {}),
            "top_dst_ips": summary.get("top_dst_ips", {}),
            "top_dst_ports": summary.get("top_dst_ports", {}),
        },
        "mitre_coverage": mitre_items,
        "predicted_next_steps": next_step_items,
        "representative_attack_rows": representative_attack_rows,
    }


def _predict_rows_fast(
    rows: List[Dict[str, Any]],
    feature_names_list: List[str],
    deps: PcapPipelineDeps,
) -> Dict[str, Any]:
    if deps.ml_model is None or deps.label_encoder is None or deps.feature_names is None:
        raise HTTPException(status_code=500, detail="ML-модель не загружена")

    if not rows:
        empty_summary = _summarize_batch_results([])
        return {
            "items": [],
            "summary": empty_summary,
            "tables": _summary_tables(empty_summary),
            "narrative_payload": _build_batch_narrative_payload(empty_summary, []),
            "_cache": {"hit": False, "source": "fresh_fast_pcap"},
            "_request_signature": None,
        }

    X = np.array([row.get("features", []) for row in rows], dtype=float)
    X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)

    if X.shape[1] != len(feature_names_list):
        raise HTTPException(
            status_code=400,
            detail=f"Число признаков не совпадает: batch={X.shape[1]}, model={len(feature_names_list)}",
        )

    pred_ids = deps.ml_model.predict(X)
    probas = deps.ml_model.predict_proba(X)
    class_names = list(deps.label_encoder.classes_)

    batch_items: List[Dict[str, Any]] = []

    for idx, row in enumerate(rows):
        row_context = row.get("context", {}) or {}

        pred_idx = int(pred_ids[idx])
        pred_class = class_names[pred_idx]
        pred_prob = float(probas[idx][pred_idx])

        class_probs = {
            class_names[i]: float(probas[idx][i])
            for i in range(len(class_names))
        }

        normalized_context = _normalize_observed_context(row_context)

        ml_result = MLPrediction(
            is_attack=(pred_class != "Benign"),
            probability=pred_prob,
            attack_class=pred_class if pred_class != "Benign" else None,
            class_probabilities=class_probs,
        )

        if not ml_result.is_attack:
            recommendation_text = (
                "Ситуация: трафик классифицирован как Benign.\n"
                "Ожидаемое развитие: признаков атакующего сценария не обнаружено.\n"
                "Рекомендации:\n"
                "1. Продолжить штатный мониторинг сетевого трафика.\n"
                "2. Проверять повторяемость аномальных событий при их появлении.\n"
                "3. Поддерживать актуальность правил мониторинга и журналирования."
            )
        else:
            recommendation_text = (
                "Ситуация: атака классифицирована ML-моделью.\n"
                "Ожидаемое развитие: расширенная интерпретация MITRE ATT&CK для данного режима не выполнялась.\n"
                "Рекомендации:\n"
                "1. Использовать итоговую агрегацию по PCAP для интерпретации сценария.\n"
                "2. Запускать MITRE/RAG-объяснение только для финального результата файла.\n"
                "3. При необходимости отдельно проверить доступность Neo4j и Ollama."
            )

        raw_response = {
            "ml_prediction": ml_result.dict(),
            "technique_info": None,
            "predicted_next_steps": [],
            "recommendation_text": recommendation_text,
            "processing_time_ms": None,
            "observed_context": normalized_context,
        }

        batch_items.append(
            {
                "row_index": idx,
                "http_status": 200,
                "predicted_class": "Benign" if not ml_result.is_attack else ml_result.attack_class,
                "probability": pred_prob,
                "technique_id": None,
                "technique_name": None,
                "src_ip": normalized_context.get("src_ip"),
                "dst_ip": normalized_context.get("dst_ip"),
                "flow_id": normalized_context.get("flow_id"),
                "error": None,
                "raw_response": raw_response,
            }
        )

    summary = _summarize_batch_results(batch_items)
    tables = _summary_tables(summary)
    narrative_payload = _build_batch_narrative_payload(summary, batch_items)

    return {
        "items": batch_items,
        "summary": summary,
        "tables": tables,
        "narrative_payload": narrative_payload,
        "_cache": {"hit": False, "source": "fresh_fast_pcap"},
        "_request_signature": None,
    }


def _build_pcap_postprocess_items(
    batch_response: Dict[str, Any],
    batch_payload: Dict[str, Any],
    feature_names_list: List[str],
) -> List[Dict[str, Any]]:
    batch_items: List[Dict[str, Any]] = batch_response.get("items", [])
    rows: List[Dict[str, Any]] = batch_payload.get("rows", [])

    postprocess_items: List[Dict[str, Any]] = []

    for item in batch_items:
        row_index = item.get("row_index")

        if not isinstance(row_index, int) or not (0 <= row_index < len(rows)):
            continue

        row = rows[row_index]
        row_context = row.get("context", {}) or {}
        row_features = row.get("features", []) or []

        payload_context = {
            feature_name: float(value)
            for feature_name, value in zip(feature_names_list, row_features)
        }

        raw_response = item.get("raw_response") or {}
        observed_context = dict(raw_response.get("observed_context", {}) or {})

        src_ip = (
            observed_context.get("src_ip")
            or row_context.get("src_ip")
            or row_context.get("IPV4_SRC_ADDR")
        )
        dst_ip = (
            observed_context.get("dst_ip")
            or row_context.get("dst_ip")
            or row_context.get("IPV4_DST_ADDR")
        )

        if "src_ip" not in observed_context and src_ip:
            observed_context["src_ip"] = src_ip
        if "dst_ip" not in observed_context and dst_ip:
            observed_context["dst_ip"] = dst_ip

        for key in ["src_port", "dst_port", "protocol", "l7_label_inferred", "l7_proto_mapped"]:
            if key not in observed_context and row_context.get(key) is not None:
                observed_context[key] = row_context.get(key)

        postprocess_items.append(
            {
                "row_index": row_index,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "predicted_class": item.get("predicted_class") or "Benign",
                "predicted_probability": item.get("probability"),
                "payload_context": payload_context,
                "raw_response": {
                    "observed_context": observed_context
                },
                "raw_batch_item": item,
            }
        )

    return postprocess_items


def _empty_pcap_postprocess_summary() -> Dict[str, Any]:
    return {
        "total_items": 0,
        "original_class_counts": {},
        "final_class_counts": {},
        "suppressed_count": 0,
        "flood_uplift_applied": False,
        "flood_like_verdict": None,
        "flood_like_reason": None,
        "flood_targets_preview": [],
        "scan_uplift_applied": False,
        "scan_like_verdict": None,
        "scan_like_reason": None,
        "scan_pairs_preview": [],
    }


def _derive_pcap_attack_class_for_mitre(postprocess_summary: Dict[str, Any]) -> Optional[str]:
    final_file_verdict = str(postprocess_summary.get("final_file_verdict") or "")

    if final_file_verdict in PCAP_MITRE_ATTACK_CLASSES:
        return final_file_verdict

    flood_like_verdict = postprocess_summary.get("flood_like_verdict")
    if flood_like_verdict in PCAP_MITRE_ATTACK_CLASSES:
        return str(flood_like_verdict)

    scan_like_verdict = postprocess_summary.get("scan_like_verdict")
    if scan_like_verdict in PCAP_MITRE_ATTACK_CLASSES:
        return str(scan_like_verdict)

    auth_attack_verdict = postprocess_summary.get("auth_attack_verdict")
    if auth_attack_verdict in PCAP_MITRE_ATTACK_CLASSES:
        return str(auth_attack_verdict)

    detected_types = postprocess_summary.get("detected_attack_types") or []
    if isinstance(detected_types, list):
        for item in detected_types:
            if item in PCAP_MITRE_ATTACK_CLASSES:
                return str(item)

    return None


def _build_pcap_observed_context_for_rag(postprocess_summary: Dict[str, Any]) -> Dict[str, Any]:
    flood_targets = postprocess_summary.get("flood_targets_preview", []) or []
    if flood_targets:
        top = flood_targets[0]
        ctx: Dict[str, Any] = {
            "dst_ip": top.get("dst_ip"),
            "dst_port": top.get("dst_port"),
            "protocol": top.get("protocol"),
        }
        return {k: v for k, v in ctx.items() if v not in (None, "")}

    scan_pairs = postprocess_summary.get("scan_pairs_preview", []) or []
    if scan_pairs:
        top = scan_pairs[0]
        ctx = {
            "src_ip": top.get("src_ip"),
            "dst_ip": top.get("dst_ip"),
            "protocol": top.get("protocol"),
        }
        sample_ports = top.get("sample_dst_ports") or []
        if sample_ports:
            ctx["dst_port"] = sample_ports[0]
        return {k: v for k, v in ctx.items() if v not in (None, "")}

    return {}


def _pcap_mapping_confidence(attack_class: Optional[str]) -> Optional[str]:
    if attack_class in {"DDoS", "scanning", "Reconnaissance", "password", "Brute Force"}:
        return "high"
    if attack_class == "DoS":
        return "medium"
    return None


def _pcap_static_current_technique(attack_class: Optional[str]) -> Optional[Dict[str, Any]]:
    mapping: Dict[str, Dict[str, str]] = {
        "DDoS": {
            "id": "T1498",
            "short_id": "T1498",
            "technique_id": "T1498",
            "name": "Network Denial of Service",
            "description": "Network-based denial-of-service activity.",
        },
        "DoS": {
            "id": "T1499",
            "short_id": "T1499",
            "technique_id": "T1499",
            "name": "Endpoint Denial of Service",
            "description": "Endpoint or service denial-of-service activity.",
        },
        "scanning": {
            "id": "T1046",
            "short_id": "T1046",
            "technique_id": "T1046",
            "name": "Network Service Discovery",
            "description": "Discovery of network services and open ports.",
        },
        "Reconnaissance": {
            "id": "T1595",
            "short_id": "T1595",
            "technique_id": "T1595",
            "name": "Active Scanning",
            "description": "Active scanning of infrastructure to gather information before further actions.",
        },
        "password": {
            "id": "T1110.001",
            "short_id": "T1110.001",
            "technique_id": "T1110.001",
            "name": "Password Guessing",
            "description": "Password guessing or low-intensity credential guessing activity.",
            "parent_technique_id": "T1110",
        },
        "Brute Force": {
            "id": "T1110",
            "short_id": "T1110",
            "technique_id": "T1110",
            "name": "Brute Force",
            "description": "Credential brute-force activity.",
        },
    }

    item = mapping.get(str(attack_class or ""))
    return dict(item) if item else None

async def _build_pcap_mitre_context(
    postprocess_summary: Dict[str, Any],
    rag_service: Any | None,
) -> Dict[str, Any]:
    attack_class_for_mitre = _derive_pcap_attack_class_for_mitre(postprocess_summary)
    mapping_confidence = _pcap_mapping_confidence(attack_class_for_mitre)
    observed_context = _build_pcap_observed_context_for_rag(postprocess_summary)

    result = {
        "attack_class_for_mitre": attack_class_for_mitre,
        "mapping_confidence": mapping_confidence,
        "observed_context": observed_context,
        "current_technique": None,
        "predicted_next_steps": [],
        "related_techniques": [],
    }

    if not attack_class_for_mitre:
        return result

    static_current = _pcap_static_current_technique(attack_class_for_mitre)
    if static_current and not result.get("current_technique"):
        result["current_technique"] = static_current

    if rag_service is None or getattr(rag_service, "predictor", None) is None:
        return result

    attack_class_to_short_id = {
        "DDoS": "T1498",
        "DoS": "T1499",
        "scanning": "T1046",
        "Reconnaissance": "T1595",
        "password": "T1110.001",
        "Brute Force": "T1110",
    }

    next_steps_source_by_attack_class = {
        "password": "T1110",
    }

    current_short_id = attack_class_to_short_id.get(attack_class_for_mitre)
    if not current_short_id:
        return result

    next_steps_source_short_id = (
        next_steps_source_by_attack_class.get(attack_class_for_mitre)
        or current_short_id
    )
    result["next_steps_source_technique_id"] = next_steps_source_short_id

    try:
        with rag_service.predictor.driver.session() as session:
            current_row = session.run(
                """
                MATCH (t:Technique {short_id: $short_id})
                RETURN t.short_id AS short_id,
                       t.technique_id AS technique_id,
                       t.name AS name,
                       t.description AS description
                LIMIT 1
                """,
                {"short_id": current_short_id},
            ).single()

            if current_row:
                short_id = str(current_row["short_id"])
                technique_id = str(current_row["technique_id"] or current_row["short_id"])

                result["current_technique"] = {
                    "id": short_id,
                    "short_id": short_id,
                    "technique_id": technique_id,
                    "name": str(current_row["name"] or short_id),
                    "description": current_row["description"],
                }

            next_rows = session.run(
                """
                MATCH (:Technique {short_id: $short_id})-[r:NEXT_TECHNIQUE]->(n:Technique)
                OPTIONAL MATCH (n)-[:IN_TACTIC]->(ta:Tactic)
                RETURN n.short_id AS short_id,
                       n.technique_id AS technique_id,
                       n.name AS name,
                       r.probability AS probability,
                       r.source AS source,
                       r.confidence AS confidence,
                       r.rationale_ru AS rationale_ru,
                       collect(DISTINCT ta.name) AS tactics
                ORDER BY r.probability DESC
                LIMIT 5
                """,
                {"short_id": next_steps_source_short_id},
            )

            steps: List[Dict[str, Any]] = []
            for row in next_rows:
                step_short_id = row["short_id"]
                if not step_short_id or str(step_short_id) == current_short_id:
                    continue

                step_short_id = str(step_short_id)
                step_technique_id = str(row["technique_id"] or step_short_id)

                steps.append(
                    {
                        "technique_id": step_technique_id,
                        "short_id": step_short_id,
                        "id": step_short_id,
                        "name": str(row["name"] or step_short_id),
                        "score": float(row["probability"] or 0.0),
                        "probability": float(row["probability"] or 0.0),
                        "source": row["source"],
                        "confidence": row["confidence"],
                        "rationale_ru": row["rationale_ru"],
                        "tactics": [t for t in row["tactics"] if t],
                        "reason": "graph_transition",
                        "source_technique_id": next_steps_source_short_id,
                    }
                )

            result["predicted_next_steps"] = steps

            related_rows = session.run(
                """
                MATCH (:Technique {short_id: $short_id})-[r:RELATED_TECHNIQUE]->(n:Technique)
                OPTIONAL MATCH (n)-[:IN_TACTIC]->(ta:Tactic)
                RETURN n.short_id AS short_id,
                       n.technique_id AS technique_id,
                       n.name AS name,
                       r.relation AS relation,
                       r.confidence AS confidence,
                       r.rationale_ru AS rationale_ru,
                       collect(DISTINCT ta.name) AS tactics
                ORDER BY n.short_id ASC
                LIMIT 5
                """,
                {"short_id": current_short_id},
            )

            related: List[Dict[str, Any]] = []
            for row in related_rows:
                related_short_id = row["short_id"]
                if not related_short_id:
                    continue

                related_short_id = str(related_short_id)
                related_technique_id = str(row["technique_id"] or related_short_id)

                related.append(
                    {
                        "technique_id": related_technique_id,
                        "short_id": related_short_id,
                        "id": related_short_id,
                        "name": str(row["name"] or related_short_id),
                        "relation": row["relation"],
                        "confidence": row["confidence"],
                        "rationale_ru": row["rationale_ru"],
                        "tactics": [t for t in row["tactics"] if t],
                        "relationship_type": "RELATED_TECHNIQUE",
                        "reason": "related_context",
                        "source_technique_id": current_short_id,
                    }
                )

            result["related_techniques"] = related
            return result

    except Exception:
        logger.exception("Ошибка при построении PCAP MITRE context из Neo4j")
        return result


def _derive_pcap_risk_level(postprocess_summary: Dict[str, Any]) -> str:
    verdict = str(postprocess_summary.get("final_file_verdict") or "")
    detected_types = set(str(x) for x in (postprocess_summary.get("detected_attack_types") or []) if x)
    multi_attack = bool(postprocess_summary.get("multi_attack_detected") or False)

    # Strong explicit pattern signals always dominate the generic verdict text.
    if multi_attack:
        return "Высокий"

    if "DDoS" in detected_types or "DoS" in detected_types:
        return "Высокий"

    if "Brute Force" in detected_types:
        return "Высокий"

    if "password" in detected_types:
        return "Средний"

    if "scanning" in detected_types or "Reconnaissance" in detected_types:
        return "Средний"

    if verdict in {"DDoS", "DoS", "Brute Force"}:
        return "Высокий"

    if verdict == "password":
        return "Средний"

    if verdict == "Mixed attack-like traffic":
        # Mixed attack-like means at least one strong rule fired. Without this
        # branch the old code fell through to low risk.
        return "Высокий"

    if verdict in {
        "Benign",
        "Benign-dominant",
        "Benign-dominant with minor suspicious noise",
    }:
        return "Низкий"

    if verdict in {"scanning", "Reconnaissance", "password", "Brute Force"}:
        return "Средний"

    if verdict == "Mixed suspicious traffic":
        suspicious_count = int(postprocess_summary.get("final_suspicious_count") or 0)
        total_items = int(postprocess_summary.get("total_items") or 0)
        suspicious_ratio = suspicious_count / total_items if total_items else 0.0

        if _is_weak_mixed_pcap_signal(postprocess_summary):
            return "Низкий"

        if suspicious_ratio >= 0.35:
            return "Средний"

        return "Низкий"

    return "Низкий"


def _is_weak_mixed_pcap_signal(postprocess_summary: Dict[str, Any]) -> bool:
    if postprocess_summary.get("flood_like_verdict"):
        return False

    if postprocess_summary.get("scan_like_verdict"):
        return False

    flood_targets = postprocess_summary.get("flood_targets_preview") or []
    scan_pairs = postprocess_summary.get("scan_pairs_preview") or []

    top_target = flood_targets[0] if flood_targets and isinstance(flood_targets[0], dict) else {}
    top_pair = scan_pairs[0] if scan_pairs and isinstance(scan_pairs[0], dict) else {}

    target_share = float(top_target.get("target_share") or 0.0)
    target_flow_count = int(top_target.get("flow_count") or 0)
    unique_src_ips = int(top_target.get("unique_src_ips") or 0)
    slowloris_ratio = float(top_target.get("slowloris_ratio") or 0.0)
    microflow_ratio = float(top_target.get("microflow_ratio") or 0.0)

    pair_share = float(top_pair.get("pair_share") or 0.0)
    unique_dst_ports = int(top_pair.get("unique_dst_ports") or 0)
    probe_like_ratio = float(top_pair.get("probe_like_ratio") or 0.0)

    # Слабый mixed-сигнал: нет цельного flood/scan, концентрация низкая,
    # мало flow на главный target, один источник, нет port sweep.
    low_concentration = (
        target_share <= 0.30
        and pair_share <= 0.30
        and target_flow_count <= 6
        and unique_src_ips <= 1
        and unique_dst_ports <= 2
    )

    # Даже если есть slowloris/probe-like признаки, они слабы,
    # если flow_count маленький и нет whole-file verdict.
    weak_probe_like = (
        probe_like_ratio <= 0.60
        and slowloris_ratio <= 0.60
        and microflow_ratio <= 0.60
    )

    return low_concentration and weak_probe_like


def _build_pcap_representative_rows(pcap_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    items = pcap_result.get("items_preview") or pcap_result.get("items") or []
    rows: List[Dict[str, Any]] = []

    for item in items:
        final_class = item.get("final_predicted_class") or item.get("predicted_class")
        if final_class == "Benign":
            continue

        raw_response = item.get("raw_response") or {}
        observed_context = raw_response.get("observed_context", {}) or {}

        rows.append(
            {
                "row_index": item.get("row_index"),
                "predicted_class": final_class,
                "probability": item.get("predicted_probability", item.get("probability")),
                "src_ip": observed_context.get("src_ip") or item.get("src_ip"),
                "dst_ip": observed_context.get("dst_ip") or item.get("dst_ip"),
                "src_port": observed_context.get("src_port"),
                "dst_port": observed_context.get("dst_port"),
                "protocol": observed_context.get("protocol"),
                "l7_label_inferred": observed_context.get("l7_label_inferred"),
            }
        )

    return rows[:5]


def _build_pcap_narrative_payload(
    pcap_result: Dict[str, Any],
    mitre_context: Dict[str, Any],
) -> Dict[str, Any]:
    pcap_info = pcap_result.get("pcap_info", {}) or {}
    ingestion_summary = pcap_result.get("ingestion_summary", {}) or {}
    postprocess_summary = pcap_result.get("postprocess_summary", {}) or {}

    final_class_counts = postprocess_summary.get("final_class_counts", {}) or {}
    detected_attack_classes = [
        {
            "class_name": class_name,
            "count": count,
            "brief_ru": CLASS_BRIEF_RU.get(class_name, "Класс сетевой угрозы, выявленный системой."),
        }
        for class_name, count in final_class_counts.items()
        if class_name != "Benign" and count > 0
    ]

    current_technique = mitre_context.get("current_technique")
    mitre_coverage: List[Dict[str, Any]] = []
    if isinstance(current_technique, dict) and current_technique.get("short_id"):
        technique_id = str(current_technique["short_id"])
        mitre_coverage.append(
            {
                "technique_id": technique_id,
                "technique_name": current_technique.get("name", "Unknown"),
                "count": 1,
                "brief_ru": MITRE_BRIEF_RU.get(
                    technique_id,
                    "Текущая техника MITRE ATT&CK, определенная по итоговому file-level verdict.",
                ),
                "mapping_confidence": mitre_context.get("mapping_confidence"),
            }
        )

    next_steps_distribution = []
    for step in (mitre_context.get("predicted_next_steps") or []):
        if not isinstance(step, dict):
            continue

        step_id = step.get("short_id") or step.get("technique_id") or step.get("id")
        if not step_id:
            continue

        step_id = str(step_id)
        step_name = str(step.get("name") or step.get("technique_name") or "Unknown")
        probability = step.get("probability", step.get("score"))

        next_steps_distribution.append(
            {
                "step_id": step_id,
                "technique_id": step.get("technique_id") or step_id,
                "short_id": step.get("short_id") or step_id,
                "id": step.get("id") or step_id,
                "step_name": step_name,
                "technique_name": step_name,
                "name": step_name,
                "count": 1,
                "brief_ru": MITRE_BRIEF_RU.get(
                    step_id,
                    "Прогнозируемый следующий шаг злоумышленника через граф MITRE.",
                ),
                "probability": probability,
                "score": probability,
                "source": step.get("source"),
                "confidence": step.get("confidence"),
                "rationale_ru": step.get("rationale_ru"),
                "reason": step.get("reason") or "graph_transition",
                "source_technique_id": step.get("source_technique_id"),
            }
        )


    related_techniques_distribution = []
    for related in (mitre_context.get("related_techniques") or []):
        if not isinstance(related, dict):
            continue

        related_id = related.get("short_id") or related.get("technique_id") or related.get("id")
        if not related_id:
            continue

        related_id = str(related_id)
        related_name = str(related.get("name") or related.get("technique_name") or "Unknown")

        related_techniques_distribution.append(
            {
                "technique_id": related.get("technique_id") or related_id,
                "short_id": related.get("short_id") or related_id,
                "id": related.get("id") or related_id,
                "technique_name": related_name,
                "name": related_name,
                "relation": related.get("relation"),
                "confidence": related.get("confidence"),
                "rationale_ru": related.get("rationale_ru"),
                "relationship_type": related.get("relationship_type") or "RELATED_TECHNIQUE",
                "reason": related.get("reason") or "related_context",
                "source_technique_id": related.get("source_technique_id"),
                "tactics": related.get("tactics") or [],
                "brief_ru": MITRE_BRIEF_RU.get(
                    related_id,
                    "Смежная техника MITRE ATT&CK, полезная как контекст расследования.",
                ),
            }
        )


    return {
        "source": "pcap",
        "pcap_meta": {
            "filename": pcap_info.get("filename"),
            "flow_count_extracted": pcap_info.get("flow_count_extracted"),
            "model_ready_flow_count": pcap_info.get("model_ready_flow_count"),
            "unsupported_records": ingestion_summary.get("unsupported_records", 0),
        },
        "risk_assessment": {
            "risk_level": _derive_pcap_risk_level(postprocess_summary),
            "dominant_attack_class": mitre_context.get("attack_class_for_mitre"),
            "dominant_attack_count": max(
                [count for cls, count in final_class_counts.items() if cls != "Benign"],
                default=0,
            ),
        },
        "pcap_verdict": {
            "final_file_verdict": postprocess_summary.get("final_file_verdict"),
            "final_file_reason": postprocess_summary.get("final_file_reason"),
            "flood_like_verdict": postprocess_summary.get("flood_like_verdict"),
            "flood_like_reason": postprocess_summary.get("flood_like_reason"),
            "scan_like_verdict": postprocess_summary.get("scan_like_verdict"),
            "scan_like_reason": postprocess_summary.get("scan_like_reason"),
            "benign_dominant_applied": postprocess_summary.get("benign_dominant_applied"),
            "benign_dominant_reason": postprocess_summary.get("benign_dominant_reason"),
        },
        "suppression_effect": {
            "original_class_counts": postprocess_summary.get("original_class_counts", {}),
            "final_class_counts": final_class_counts,
            "original_suspicious_count": postprocess_summary.get("original_suspicious_count"),
            "final_suspicious_count": postprocess_summary.get("final_suspicious_count"),
            "suspicious_reduction_count": postprocess_summary.get("suspicious_reduction_count"),
            "suspicious_reduction_ratio": postprocess_summary.get("suspicious_reduction_ratio"),
            "suppressed_count": postprocess_summary.get("suppressed_count"),
            "benign_noise_suppressed_count": postprocess_summary.get("benign_noise_suppressed_count"),
        },
        "detected_attack_classes": detected_attack_classes,
        "network_context_summary": {
            "flood_targets_preview": (postprocess_summary.get("flood_targets_preview") or [])[:3],
            "scan_pairs_preview": (postprocess_summary.get("scan_pairs_preview") or [])[:3],
            "unsupported_preview": (pcap_result.get("unsupported_preview") or [])[:3],
        },
        "mitre_coverage": mitre_coverage,
        "predicted_next_steps": next_steps_distribution,
        "related_techniques": related_techniques_distribution,
        "representative_attack_rows": _build_pcap_representative_rows(pcap_result),
    }


async def run_pcap_path(
    pcap_path: Path,
    filename: str,
    deps: PcapPipelineDeps,
    include_items: bool = False,
    include_report_context: bool = False,
) -> Dict[str, Any]:
    if deps.ml_model is None:
        raise HTTPException(status_code=500, detail="ML model is not loaded")
    if not deps.feature_names:
        raise HTTPException(status_code=500, detail="feature_names are not loaded")

    try:
        flows_raw = extract_ipv4_flows_v1(pcap_path)
    except RuntimeError as e:
        msg = str(e)
        logger.warning("PCAP extraction runtime error: %s", msg)

        if "cut short" in msg or "appears to have been cut short" in msg:
            response_payload = {
                "status": "invalid_pcap",
                "message": "PCAP file appears truncated or corrupted",
                "details": msg,
                "pcap_info": {
                    "filename": filename,
                },
                "ingestion_summary": {},
                "postprocess_summary": _empty_pcap_postprocess_summary(),
                "unsupported_preview": [],
            }

            if include_items:
                response_payload["items"] = []
                response_payload["raw_batch_response"] = {"items": [], "summary": {}}
            else:
                response_payload["items_preview"] = []

            return response_payload

        response_payload = {
            "status": "pcap_processing_error",
            "message": "Failed to parse PCAP with tshark",
            "details": msg,
            "pcap_info": {
                "filename": filename,
            },
            "ingestion_summary": {},
            "postprocess_summary": _empty_pcap_postprocess_summary(),
            "unsupported_preview": [],
        }

        if include_items:
            response_payload["items"] = []
            response_payload["raw_batch_response"] = {"items": [], "summary": {}}
        else:
            response_payload["items_preview"] = []

        return response_payload

    except Exception as e:
        logger.exception("Unexpected PCAP extraction error")
        raise HTTPException(status_code=500, detail=f"PCAP extraction failed: {str(e)}")

    batch_payload = build_batch_rows(flows_raw, deps.feature_names)

    model_ready_rows = batch_payload.get("rows", [])
    unsupported_preview = batch_payload.get("unsupported_preview", [])
    payload_stats = batch_payload.get("stats", {})

    if not model_ready_rows:
        response_payload = {
            "status": "no_model_ready_flows",
            "message": "No model-ready flows were produced from this PCAP",
            "pcap_info": {
                "filename": filename,
                "flow_count_extracted": len(flows_raw),
                "model_ready_flow_count": 0,
            },
            "ingestion_summary": payload_stats,
            "postprocess_summary": _empty_pcap_postprocess_summary(),
            "unsupported_preview": unsupported_preview[:20],
        }

        if include_items:
            response_payload["items"] = []
            response_payload["raw_batch_response"] = {"items": [], "summary": {}}
        else:
            response_payload["items_preview"] = []

        return response_payload

    raw_batch_response = _predict_rows_fast(
        rows=model_ready_rows,
        feature_names_list=deps.feature_names,
        deps=deps,
    )

    postprocess_items = _build_pcap_postprocess_items(
        batch_response=raw_batch_response,
        batch_payload=batch_payload,
        feature_names_list=deps.feature_names,
    )

    postprocessed = apply_guardrails(postprocess_items)

    items_full = postprocessed.get("items", [])
    unsupported_full = unsupported_preview or []

    response_payload = {
        "status": "ok",
        "message": "PCAP processed successfully",
        "pcap_info": {
            "filename": filename,
            "flow_count_extracted": len(flows_raw),
            "model_ready_flow_count": len(model_ready_rows),
        },
        "ingestion_summary": payload_stats,
        "postprocess_summary": postprocessed.get(
            "postprocess_summary",
            _empty_pcap_postprocess_summary(),
        ),
        "unsupported_preview": unsupported_full[:20],
    }

    if include_items:
        response_payload["items"] = items_full
        response_payload["raw_batch_response"] = raw_batch_response
    else:
        response_payload["items_preview"] = items_full[:20]

    if include_report_context:
        postprocess_summary = response_payload.get("postprocess_summary", {}) or {}
        mitre_context = await _build_pcap_mitre_context(postprocess_summary, deps.rag_service)
        narrative_payload = _build_pcap_narrative_payload(
            pcap_result=response_payload,
            mitre_context=mitre_context,
        )
        response_payload["mitre_context"] = mitre_context
        response_payload["narrative_payload"] = narrative_payload

    return response_payload


async def run_uploaded_pcap(
    file: UploadFile,
    deps: PcapPipelineDeps,
    include_items: bool = False,
    include_report_context: bool = False,
) -> Dict[str, Any]:
    filename = (file.filename or "").lower()
    if not (filename.endswith(".pcap") or filename.endswith(".pcapng")):
        raise HTTPException(
            status_code=400,
            detail="Only .pcap and .pcapng files are supported",
        )

    with TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir) / (file.filename or "upload.pcap")
        content = await file.read()
        tmp_path.write_bytes(content)

        return await run_pcap_path(
            pcap_path=tmp_path,
            filename=file.filename or "upload.pcap",
            deps=deps,
            include_items=include_items,
            include_report_context=include_report_context,
        )