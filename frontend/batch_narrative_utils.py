from __future__ import annotations

from typing import Any, Dict, List


CLASS_BRIEF_RU = {
    "Benign": "Легитимный или нормальный сетевой трафик без признаков атаки.",
    "DDoS": "Перегрузка сетевого ресурса большим объемом распределенного трафика.",
    "DoS": "Атака на отказ в обслуживании, направленная на истощение ресурсов цели.",
    "Reconnaissance": "Разведка и сбор информации о целевой инфраструктуре.",
    "scanning": "Сканирование сетевых сервисов, портов или узлов для поиска уязвимых точек.",
    "password": "Попытки атак на аутентификацию и подбор учетных данных.",
    "Brute Force": "Многократный перебор учетных данных или комбинаций доступа.",
    "Bot": "Автоматизированная вредоносная активность, характерная для бот-узлов или ботнета.",
}


MITRE_BRIEF_RU = {
    "T1498": "Техника, связанная с сетевым истощением ресурсов и перегрузкой сервиса.",
    "T1499": "Техника, связанная с истощением ресурсов конечного узла или службы.",
    "T1046": "Техника обнаружения сетевых сервисов и поиска доступных точек входа.",
    "T1110": "Техника подбора паролей и перебора вариантов аутентификации.",
    "T1078": "Техника использования валидных учетных данных после компрометации.",
    "T1090": "Техника проксирования или маскировки трафика через промежуточные узлы.",
    "T1190": "Техника эксплуатации публично доступного сервиса или веб-приложения.",
}


def _safe_response(item: Dict[str, Any]) -> Dict[str, Any]:
    raw = item.get("raw_response") or {}
    return raw if isinstance(raw, dict) else {}


def _safe_context(item: Dict[str, Any]) -> Dict[str, Any]:
    response = _safe_response(item)
    ctx = response.get("observed_context") or {}
    return ctx if isinstance(ctx, dict) else {}


def _safe_technique(item: Dict[str, Any]) -> Dict[str, Any] | None:
    response = _safe_response(item)
    tech = response.get("technique_info")
    return tech if isinstance(tech, dict) else None


def _safe_next_steps(item: Dict[str, Any]) -> List[Dict[str, Any]]:
    response = _safe_response(item)
    steps = response.get("predicted_next_steps") or []
    if not isinstance(steps, list):
        return []
    return [x for x in steps if isinstance(x, dict)]


def _top_n(mapping: Dict[str, Any], limit: int) -> Dict[str, Any]:
    items = list(mapping.items())[:limit]
    return {k: v for k, v in items}


def build_batch_narrative_payload(summary: Dict[str, Any], results: List[Dict[str, Any]]) -> Dict[str, Any]:
    detected_attack_classes = summary.get("attack_class_distribution", {})
    mitre_distribution = summary.get("mitre_distribution", {})
    next_steps_distribution = summary.get("next_steps_distribution", {})

    class_items = []
    for class_name, count in detected_attack_classes.items():
        class_items.append(
            {
                "class_name": class_name,
                "count": count,
                "brief_ru": CLASS_BRIEF_RU.get(class_name, "Класс сетевой угрозы, выявленный моделью."),
            }
        )

    mitre_items = []
    for technique_id, info in mitre_distribution.items():
        technique_name = info.get("name", "Unknown")
        count = info.get("count", 0)
        mitre_items.append(
            {
                "technique_id": technique_id,
                "technique_name": technique_name,
                "count": count,
                "brief_ru": MITRE_BRIEF_RU.get(
                    technique_id,
                    "Выявленная MITRE-техника, требующая дополнительной интерпретации аналитиком."
                ),
            }
        )

    next_step_items = []
    for step_id, info in next_steps_distribution.items():
        step_name = info.get("name", "Unknown")
        count = info.get("count", 0)
        next_step_items.append(
            {
                "step_id": step_id,
                "step_name": step_name,
                "count": count,
                "brief_ru": MITRE_BRIEF_RU.get(
                    step_id,
                    "Прогнозируемый следующий шаг, который может развивать текущую угрозу."
                ),
            }
        )

    suspicious_rows = []
    for item in results:
        if item.get("http_status") != 200:
            continue

        predicted_class = item.get("predicted_class")
        if not predicted_class or predicted_class == "Benign":
            continue

        response = _safe_response(item)
        context = _safe_context(item)
        technique = _safe_technique(item)
        next_steps = _safe_next_steps(item)

        suspicious_rows.append(
            {
                "row_index": item.get("row_index"),
                "predicted_class": predicted_class,
                "probability": item.get("probability"),
                "src_ip": context.get("src_ip"),
                "dst_ip": context.get("dst_ip"),
                "src_port": context.get("src_port"),
                "dst_port": context.get("dst_port"),
                "protocol": context.get("protocol"),
                "timestamp": context.get("timestamp"),
                "flow_id": context.get("flow_id"),
                "technique_id": (technique or {}).get("short_id") or (technique or {}).get("id"),
                "technique_name": (technique or {}).get("name"),
                "next_steps": [
                    {
                        "step_id": step.get("short_id") or step.get("technique_id"),
                        "step_name": step.get("name"),
                        "probability": step.get("probability"),
                    }
                    for step in next_steps[:3]
                ],
            }
        )

    suspicious_rows = sorted(
        suspicious_rows,
        key=lambda x: (x.get("probability") is not None, x.get("probability") or 0.0),
        reverse=True,
    )

    payload = {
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
            "top_src_ips": _top_n(summary.get("top_src_ips", {}), 5),
            "top_dst_ips": _top_n(summary.get("top_dst_ips", {}), 5),
            "top_dst_ports": _top_n(summary.get("top_dst_ports", {}), 5),
        },
        "mitre_coverage": mitre_items[:10],
        "predicted_next_steps": next_step_items[:10],
        "representative_attack_rows": suspicious_rows[:10],
    }

    return payload