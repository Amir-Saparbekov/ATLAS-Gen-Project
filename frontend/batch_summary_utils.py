from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional

import pandas as pd


def _safe_get_observed_context(item: Dict[str, Any]) -> Dict[str, Any]:
    response = item.get("raw_response") or {}
    if not isinstance(response, dict):
        return {}
    observed_context = response.get("observed_context") or {}
    return observed_context if isinstance(observed_context, dict) else {}


def _safe_get_technique(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    response = item.get("raw_response") or {}
    if not isinstance(response, dict):
        return None
    technique = response.get("technique_info")
    return technique if isinstance(technique, dict) else None


def _safe_get_next_steps(item: Dict[str, Any]) -> List[Dict[str, Any]]:
    response = item.get("raw_response") or {}
    if not isinstance(response, dict):
        return []

    next_steps = response.get("predicted_next_steps") or []
    if not isinstance(next_steps, list):
        return []

    cleaned: List[Dict[str, Any]] = []
    for step in next_steps:
        if isinstance(step, dict):
            cleaned.append(step)
    return cleaned


def _top_pairs(mapping: Dict[str, Any], limit: int = 3) -> List[tuple[str, Any]]:
    return list(mapping.items())[:limit]


def _format_counter_top(mapping: Dict[str, int], limit: int = 3, item_label: str = "") -> str:
    items = _top_pairs(mapping, limit=limit)
    if not items:
        return "нет данных"

    parts = []
    for key, value in items:
        if item_label:
            parts.append(f"{key} ({value} {item_label})")
        else:
            parts.append(f"{key} ({value})")
    return ", ".join(parts)


def _format_mitre_top(mapping: Dict[str, Dict[str, Any]], limit: int = 3) -> str:
    items = _top_pairs(mapping, limit=limit)
    if not items:
        return "нет данных"

    parts = []
    for technique_id, info in items:
        name = info.get("name", "Unknown")
        count = info.get("count", 0)
        parts.append(f"{technique_id} — {name} ({count})")
    return ", ".join(parts)


def _format_next_steps_top(mapping: Dict[str, Dict[str, Any]], limit: int = 3) -> str:
    items = _top_pairs(mapping, limit=limit)
    if not items:
        return "нет данных"

    parts = []
    for step_id, info in items:
        name = info.get("name", "Unknown")
        count = info.get("count", 0)
        parts.append(f"{step_id} — {name} ({count})")
    return ", ".join(parts)


def assess_batch_risk(summary: Dict[str, Any]) -> str:
    total_rows = summary.get("total_rows", 0)
    attack_rows = summary.get("attack_rows", 0)
    attack_ratio = summary.get("attack_ratio", 0.0)
    detected_classes = summary.get("detected_attack_classes", [])

    if total_rows == 0:
        return "не определен"

    if attack_rows == 0:
        return "низкий"

    if attack_ratio >= 0.6 or len(detected_classes) >= 3:
        return "высокий"

    if attack_ratio >= 0.25:
        return "средний"

    return "повышенный"


def build_batch_conclusion(summary: Dict[str, Any]) -> Dict[str, Any]:
    risk_level = assess_batch_risk(summary)

    attack_class_distribution = summary.get("attack_class_distribution", {})
    dominant_attack_class = None
    dominant_attack_count = 0
    if attack_class_distribution:
        dominant_attack_class, dominant_attack_count = max(
            attack_class_distribution.items(),
            key=lambda x: x[1]
        )

    mitre_distribution = summary.get("mitre_distribution", {})
    next_steps_distribution = summary.get("next_steps_distribution", {})

    top_src_ips = summary.get("top_src_ips", {})
    top_dst_ips = summary.get("top_dst_ips", {})
    top_dst_ports = summary.get("top_dst_ports", {})

    total_rows = summary.get("total_rows", 0)
    benign_rows = summary.get("benign_rows", 0)
    attack_rows = summary.get("attack_rows", 0)
    attack_ratio = summary.get("attack_ratio", 0.0)
    detected_attack_classes = summary.get("detected_attack_classes", [])

    if attack_rows == 0:
        executive_summary = (
            f"В загруженном CSV обработано {total_rows} строк. "
            f"Атакующие классы не обнаружены, преобладает benign-трафик ({benign_rows} строк). "
            f"На текущем уровне анализа риск оценивается как низкий."
        )
    else:
        executive_summary = (
            f"В загруженном CSV обработано {total_rows} строк, из них {attack_rows} "
            f"классифицированы как атакующие ({attack_ratio * 100:.1f}%). "
            f"Обнаружены классы: {', '.join(detected_attack_classes)}. "
            f"Доминирующий класс — {dominant_attack_class} ({dominant_attack_count} строк). "
            f"Общий уровень риска оценивается как {risk_level}."
        )

    operational_context = (
        f"Наиболее часто встречающиеся Source IP: {_format_counter_top(top_src_ips, limit=3, item_label='событ.')}.\n"
        f"Наиболее часто встречающиеся Destination IP: {_format_counter_top(top_dst_ips, limit=3, item_label='событ.')}.\n"
        f"Наиболее часто встречающиеся Destination port: {_format_counter_top(top_dst_ports, limit=3, item_label='событ.')}.")
    
    mitre_summary = (
        f"Основные MITRE techniques: {_format_mitre_top(mitre_distribution, limit=3)}.\n"
        f"Наиболее частые прогнозируемые следующие шаги: {_format_next_steps_top(next_steps_distribution, limit=3)}."
    )

    recommended_actions: List[str] = []

    if attack_rows == 0:
        recommended_actions = [
            "Продолжить штатный мониторинг трафика без немедленной эскалации.",
            "Сохранить результаты batch-анализа как контрольный benign baseline.",
            "При появлении новых аномальных CSV-пакетов выполнить повторный анализ и сравнение."
        ]
    else:
        if top_src_ips:
            top_src = next(iter(top_src_ips.keys()))
            recommended_actions.append(
                f"Проверить активность источника {top_src} и связанных с ним потоков в смежных логах."
            )
        if top_dst_ips:
            top_dst = next(iter(top_dst_ips.keys()))
            recommended_actions.append(
                f"Оценить состояние целевого узла {top_dst} на предмет признаков воздействия или перегрузки."
            )
        if top_dst_ports:
            top_port = next(iter(top_dst_ports.keys()))
            recommended_actions.append(
                f"Проверить сервисы, работающие на Destination port {top_port}, и связанный трафик."
            )
        if mitre_distribution:
            recommended_actions.append(
                "Использовать выявленные MITRE techniques для корреляции с правилами SIEM / IDS / IPS."
            )
        recommended_actions.append(
            "Приоритизировать ручную проверку строк, относящихся к доминирующему атакующему классу."
        )

    return {
        "risk_level": risk_level,
        "dominant_attack_class": dominant_attack_class,
        "dominant_attack_count": dominant_attack_count,
        "executive_summary": executive_summary,
        "operational_context": operational_context,
        "mitre_summary": mitre_summary,
        "recommended_actions": recommended_actions,
    }


def summarize_batch_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_rows = len(results)
    success_rows = 0
    benign_rows = 0
    attack_rows = 0
    error_rows = 0

    class_counter: Counter[str] = Counter()
    attack_class_counter: Counter[str] = Counter()
    src_ip_counter: Counter[str] = Counter()
    dst_ip_counter: Counter[str] = Counter()
    dst_port_counter: Counter[str] = Counter()

    mitre_counter: Counter[str] = Counter()
    mitre_name_map: Dict[str, str] = {}

    next_step_counter: Counter[str] = Counter()
    next_step_name_map: Dict[str, str] = {}

    for item in results:
        http_status = item.get("http_status")
        predicted_class = item.get("predicted_class")
        observed_context = _safe_get_observed_context(item)
        technique = _safe_get_technique(item)
        next_steps = _safe_get_next_steps(item)

        if http_status == 200:
            success_rows += 1
        else:
            error_rows += 1

        if predicted_class:
            class_counter[str(predicted_class)] += 1

        if predicted_class == "Benign":
            benign_rows += 1
        elif predicted_class and predicted_class not in {"ERROR", "HTTP_ERROR", "UNKNOWN"}:
            attack_rows += 1
            attack_class_counter[str(predicted_class)] += 1

            src_ip = observed_context.get("src_ip")
            dst_ip = observed_context.get("dst_ip")
            dst_port = observed_context.get("dst_port")

            if src_ip:
                src_ip_counter[str(src_ip)] += 1
            if dst_ip:
                dst_ip_counter[str(dst_ip)] += 1
            if dst_port is not None:
                dst_port_counter[str(dst_port)] += 1

            if technique:
                technique_id = technique.get("short_id") or technique.get("id")
                technique_name = technique.get("name") or "Unknown"

                if technique_id:
                    technique_id_str = str(technique_id)
                    mitre_counter[technique_id_str] += 1
                    mitre_name_map[technique_id_str] = str(technique_name)

            for step in next_steps:
                step_id = step.get("short_id") or step.get("technique_id")
                step_name = step.get("name") or "Unknown"

                if step_id:
                    step_id_str = str(step_id)
                    next_step_counter[step_id_str] += 1
                    next_step_name_map[step_id_str] = str(step_name)

    attack_ratio = (attack_rows / total_rows) if total_rows > 0 else 0.0

    mitre_distribution = {
        technique_id: {
            "name": mitre_name_map.get(technique_id, "Unknown"),
            "count": count,
        }
        for technique_id, count in mitre_counter.most_common(20)
    }

    next_steps_distribution = {
        step_id: {
            "name": next_step_name_map.get(step_id, "Unknown"),
            "count": count,
        }
        for step_id, count in next_step_counter.most_common(20)
    }

    summary = {
        "total_rows": total_rows,
        "success_rows": success_rows,
        "error_rows": error_rows,
        "benign_rows": benign_rows,
        "attack_rows": attack_rows,
        "attack_ratio": attack_ratio,
        "detected_attack_classes": sorted(list(attack_class_counter.keys())),
        "class_distribution": dict(class_counter),
        "attack_class_distribution": dict(attack_class_counter),
        "top_src_ips": dict(src_ip_counter.most_common(10)),
        "top_dst_ips": dict(dst_ip_counter.most_common(10)),
        "top_dst_ports": dict(dst_port_counter.most_common(10)),
        "mitre_distribution": mitre_distribution,
        "next_steps_distribution": next_steps_distribution,
    }

    summary["batch_conclusion"] = build_batch_conclusion(summary)
    return summary


def summary_tables(summary: Dict[str, Any]) -> Dict[str, pd.DataFrame]:
    class_df = pd.DataFrame(
        [
            {"predicted_class": k, "count": v}
            for k, v in summary.get("class_distribution", {}).items()
        ]
    )
    if not class_df.empty:
        class_df = class_df.sort_values("count", ascending=False).reset_index(drop=True)

    attack_class_df = pd.DataFrame(
        [
            {"attack_class": k, "count": v}
            for k, v in summary.get("attack_class_distribution", {}).items()
        ]
    )
    if not attack_class_df.empty:
        attack_class_df = attack_class_df.sort_values("count", ascending=False).reset_index(drop=True)

    src_ip_df = pd.DataFrame(
        [
            {"src_ip": k, "count": v}
            for k, v in summary.get("top_src_ips", {}).items()
        ]
    )

    dst_ip_df = pd.DataFrame(
        [
            {"dst_ip": k, "count": v}
            for k, v in summary.get("top_dst_ips", {}).items()
        ]
    )

    dst_port_df = pd.DataFrame(
        [
            {"dst_port": k, "count": v}
            for k, v in summary.get("top_dst_ports", {}).items()
        ]
    )

    mitre_df = pd.DataFrame(
        [
            {
                "technique_id": technique_id,
                "technique_name": info["name"],
                "count": info["count"],
                "label": f"{technique_id} — {info['name']}",
            }
            for technique_id, info in summary.get("mitre_distribution", {}).items()
        ]
    )
    if not mitre_df.empty:
        mitre_df = mitre_df.sort_values("count", ascending=False).reset_index(drop=True)

    next_steps_df = pd.DataFrame(
        [
            {
                "step_id": step_id,
                "step_name": info["name"],
                "count": info["count"],
                "label": f"{step_id} — {info['name']}",
            }
            for step_id, info in summary.get("next_steps_distribution", {}).items()
        ]
    )
    if not next_steps_df.empty:
        next_steps_df = next_steps_df.sort_values("count", ascending=False).reset_index(drop=True)

    return {
        "class_df": class_df,
        "attack_class_df": attack_class_df,
        "src_ip_df": src_ip_df,
        "dst_ip_df": dst_ip_df,
        "dst_port_df": dst_port_df,
        "mitre_df": mitre_df,
        "next_steps_df": next_steps_df,
    }