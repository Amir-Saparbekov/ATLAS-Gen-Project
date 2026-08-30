from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Set

import requests


OLLAMA_BASE_URL = os.getenv("OLLAMA_API_URL", "http://127.0.0.1:11434")
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "t-tech/T-lite-it-2.1:q5_0")

MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d+)?\b", re.IGNORECASE)

OVERCLAIM_PATTERNS = [
    r"\bточно\b",
    r"\bобязательно\b",
    r"\bнеизбежно\b",
    r"\bгарантированно\b",
    r"\bперейд[её]т\b",
    r"\bподтверждена эксплуатация\b",
    r"\bподтверждено использование\b",
    r"\bполный отказ сервиса\b",
]

DOMINANCE_PATTERNS = [
    r"\bдоминирующ\w+\b",
    r"\bпреоблада\w+\b",
    r"\bосновн\w+ угроз\w*\b",
    r"\bглавн\w+ угроз\w*\b",
]

SOFT_REPLACEMENTS = {
    "подтверждены техники MITRE": "выявлены MITRE-сопоставления",
    "подтверждена техника MITRE": "выявлено MITRE-сопоставление",
    "система перейдет": "могут последовать признаки перехода",
    "атака активно развивается": "по текущим данным активность может развиваться дальше",
    "атакующий стремится": "по текущим данным вероятен сценарий, при котором злоумышленник может стремиться",
}


def _extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    text = text.strip()

    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:].strip()

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    first = text.find("{")
    last = text.rfind("}")
    if first == -1 or last == -1 or last <= first:
        return None

    candidate = text[first:last + 1]
    try:
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        return None

    return None


def _compact_payload(narrative_payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "batch_meta": narrative_payload.get("batch_meta", {}),
        "risk_assessment": narrative_payload.get("risk_assessment", {}),
        "detected_attack_classes": narrative_payload.get("detected_attack_classes", []),
        "network_context_summary": narrative_payload.get("network_context_summary", {}),
        "mitre_coverage": narrative_payload.get("mitre_coverage", []),
        "predicted_next_steps": narrative_payload.get("predicted_next_steps", []),
        "representative_attack_rows": (narrative_payload.get("representative_attack_rows") or [])[:4],
    }


def _safe_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _safe_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _allowed_classes(payload: Dict[str, Any]) -> List[str]:
    items = _safe_list(payload.get("detected_attack_classes"))
    classes = []
    for item in items:
        if isinstance(item, dict):
            class_name = str(item.get("class_name", "")).strip()
            if class_name:
                classes.append(class_name)
    return classes


def _allowed_mitre_ids(payload: Dict[str, Any]) -> Set[str]:
    allowed: Set[str] = set()

    for item in _safe_list(payload.get("mitre_coverage")):
        if isinstance(item, dict):
            tid = str(item.get("technique_id", "")).strip()
            if tid:
                allowed.add(tid.upper())

    for item in _safe_list(payload.get("predicted_next_steps")):
        if isinstance(item, dict):
            sid = str(item.get("step_id", "")).strip()
            if sid:
                allowed.add(sid.upper())

    return allowed


def _extract_mitre_ids_from_text(text: str) -> Set[str]:
    return {m.upper() for m in MITRE_ID_RE.findall(text or "")}


def _contains_overclaim(text: str) -> bool:
    lowered = (text or "").lower()
    return any(re.search(pattern, lowered) for pattern in OVERCLAIM_PATTERNS)


def _contains_dominance_claim(text: str) -> bool:
    lowered = (text or "").lower()
    return any(re.search(pattern, lowered) for pattern in DOMINANCE_PATTERNS)


def _soften_text(text: str) -> str:
    result = text or ""

    for src, dst in SOFT_REPLACEMENTS.items():
        result = result.replace(src, dst)

    result = re.sub(
        r"\bс высокой вероятностью перейдет\b",
        "по текущим данным вероятен сценарий",
        result,
        flags=re.IGNORECASE,
    )
    result = re.sub(r"\bперейдет к\b", "может перейти к", result, flags=re.IGNORECASE)
    result = re.sub(r"\bпрогнозируется\b", "по текущим данным вероятен сценарий", result, flags=re.IGNORECASE)
    result = re.sub(r"\bподтверждены\b", "выявлены", result, flags=re.IGNORECASE)

    return result.strip()


def _join_top_keys(mapping: Dict[str, Any], limit: int = 4) -> str:
    if not mapping:
        return "нет данных"
    return ", ".join(list(mapping.keys())[:limit])


def _class_items(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [x for x in _safe_list(payload.get("detected_attack_classes")) if isinstance(x, dict)]


def _mitre_items(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [x for x in _safe_list(payload.get("mitre_coverage")) if isinstance(x, dict)]


def _next_step_items(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [x for x in _safe_list(payload.get("predicted_next_steps")) if isinstance(x, dict)]


def _has_unique_dominant_class(payload: Dict[str, Any]) -> bool:
    items = _class_items(payload)
    counts = [int(x.get("count", 0)) for x in items]
    if not counts:
        return False
    max_count = max(counts)
    return counts.count(max_count) == 1


def _dominant_class(payload: Dict[str, Any]) -> Optional[str]:
    items = _class_items(payload)
    if not items or not _has_unique_dominant_class(payload):
        return None

    best = max(items, key=lambda x: int(x.get("count", 0)))
    name = str(best.get("class_name", "")).strip()
    return name or None


def _fallback_executive_summary(payload: Dict[str, Any]) -> str:
    meta = _safe_dict(payload.get("batch_meta"))
    total_rows = int(meta.get("total_rows", 0))
    attack_rows = int(meta.get("attack_rows", 0))
    attack_ratio = float(meta.get("attack_ratio", 0.0))

    classes = _allowed_classes(payload)
    dom = _dominant_class(payload)

    if dom:
        return (
            f"Анализ {total_rows} строк сетевого трафика показал высокий уровень атакующей активности: "
            f"{attack_rows} строк ({attack_ratio * 100:.1f}%) классифицированы как атакующие. "
            f"Среди наиболее часто встречающихся классов выделяется {dom}, при этом также присутствуют "
            f"{', '.join([c for c in classes if c != dom])}."
        )

    return (
        f"Анализ {total_rows} строк сетевого трафика показал высокий уровень атакующей активности: "
        f"{attack_rows} строк ({attack_ratio * 100:.1f}%) классифицированы как атакующие. "
        f"В текущем CSV одинаково часто встречаются следующие классы: {', '.join(classes) if classes else 'атакующие классы не выявлены'}."
    )


def _fallback_confirmed_findings(payload: Dict[str, Any]) -> str:
    meta = _safe_dict(payload.get("batch_meta"))
    net = _safe_dict(payload.get("network_context_summary"))

    total_rows = int(meta.get("total_rows", 0))
    attack_rows = int(meta.get("attack_rows", 0))
    attack_ratio = float(meta.get("attack_ratio", 0.0))

    class_parts = [f"{x.get('class_name', 'Unknown')} — {int(x.get('count', 0))}" for x in _class_items(payload)]
    mitre_parts = [f"{x.get('technique_id', 'N/A')}" for x in _mitre_items(payload)[:5]]

    return (
        f"В загруженном CSV обработано {total_rows} строк, из них {attack_rows} "
        f"классифицированы как атакующие ({attack_ratio * 100:.1f}%). "
        f"По классам зафиксированы: {', '.join(class_parts) if class_parts else 'атакующие классы не выявлены'}. "
        f"Среди наиболее часто встречающихся Source IP: {_join_top_keys(_safe_dict(net.get('top_src_ips')))}. "
        f"Среди наиболее часто встречающихся Destination IP: {_join_top_keys(_safe_dict(net.get('top_dst_ips')))}. "
        f"Среди наиболее часто встречающихся Destination port: {_join_top_keys(_safe_dict(net.get('top_dst_ports')))}. "
        f"Наиболее частые MITRE-сопоставления: {', '.join(mitre_parts) if mitre_parts else 'не выявлены'}."
    )


def _fallback_plain_language(payload: Dict[str, Any]) -> str:
    dom = _dominant_class(payload)
    if dom:
        return (
            f"Простыми словами: в этом наборе трафика часто встречается активность, похожая на {dom}, "
            f"но она сочетается и с другими признаками подготовки или развития атаки. "
            f"Это похоже не на одиночное случайное событие, а на более широкий вредоносный сценарий."
        )

    return (
        "Простыми словами: в трафике одновременно видны признаки нарушения доступности, разведки, сканирования, "
        "активности против аутентификации и бот-активности. Это указывает не на один изолированный тип события, "
        "а на смешанный набор вредоносной активности, который требует ручной проверки."
    )


def _fallback_classes_text(payload: Dict[str, Any]) -> str:
    items = _class_items(payload)
    if not items:
        return "Атакующие классы в загруженном CSV не были выявлены."

    parts = []
    for item in items:
        class_name = item.get("class_name", "Unknown")
        count = int(item.get("count", 0))
        brief = str(item.get("brief_ru", "")).strip()
        parts.append(f"{class_name} — {count}. {brief}")
    return " ".join(parts)


def _fallback_mitre_text(payload: Dict[str, Any]) -> str:
    items = _mitre_items(payload)
    if not items:
        return "MITRE coverage по загруженному CSV не выявлено."

    parts = []
    for item in items:
        tid = item.get("technique_id", "N/A")
        name = item.get("technique_name", "Unknown")
        count = int(item.get("count", 0))
        brief = str(item.get("brief_ru", "")).strip()
        parts.append(f"{tid} ({name}) — {count}. {brief}")
    return " ".join(parts)


def _fallback_next_steps_text(payload: Dict[str, Any]) -> str:
    items = _next_step_items(payload)
    if not items:
        return "Прогнозируемые следующие шаги по текущему CSV не определены."

    parts = []
    for item in items:
        sid = item.get("step_id", "N/A")
        name = item.get("step_name", "Unknown")
        count = int(item.get("count", 0))
        brief = str(item.get("brief_ru", "")).strip()
        parts.append(f"{sid} ({name}) — {count}. {brief}")
    return (
        "Среди наиболее частых прогнозируемых следующих шагов: "
        + " ".join(parts)
        + " Это прогноз, а не подтвержденный факт по текущему CSV."
    )


def _fallback_manual_validation(payload: Dict[str, Any]) -> str:
    net = _safe_dict(payload.get("network_context_summary"))
    classes = set(_allowed_classes(payload))

    points: List[str] = []

    top_dst = _safe_dict(net.get("top_dst_ips"))
    top_ports = _safe_dict(net.get("top_dst_ports"))
    top_src = _safe_dict(net.get("top_src_ips"))

    if top_dst:
        points.append(
            f"Подтвердить, испытывали ли целевые узлы {', '.join(list(top_dst.keys())[:3])} реальную деградацию доступности."
        )
    if top_ports:
        points.append(
            f"Проверить, действительно ли активность на портах {', '.join(list(top_ports.keys())[:3])} соответствует атаке, а не штатной нагрузке."
        )
    if top_src:
        points.append(
            f"Провести ручную валидацию активности наиболее частых Source IP: {', '.join(list(top_src.keys())[:3])}."
        )
    if "password" in classes or "Brute Force" in classes:
        points.append("Проверить логи аутентификации на предмет неудачных и подозрительных попыток входа.")
    if "scanning" in classes or "Reconnaissance" in classes:
        points.append("Убедиться, что часть событий scanning / reconnaissance не относится к легитимному техническому трафику.")

    points.append("Убедиться, что прогнозируемые следующие шаги не интерпретируются как уже подтвержденные события.")
    return " ".join(points)


def _fallback_limitations(payload: Dict[str, Any]) -> str:
    return (
        "Вывод сформирован по flow-признакам и агрегированному batch summary, а не по полному содержимому пакетов. "
        "MITRE-сопоставления и predicted next steps являются аналитической интерпретацией и вероятностной оценкой. "
        "Текущий CSV сам по себе не доказывает успешную компрометацию, использование учетных данных или эксплуатацию уязвимости."
    )


def _format_actions(actions: List[str], executive_summary: str = "", next_steps_text: str = "") -> str:
    cleaned = [str(x).strip() for x in actions if str(x).strip()]
    if not cleaned:
        return ""

    lines: List[str] = []
    if executive_summary:
        lines.append(f"Ситуация: {executive_summary}")

    if next_steps_text:
        lines.append("")
        lines.append(f"Ожидаемое развитие: {next_steps_text}")

    lines.append("")
    lines.append("Рекомендации:")
    for i, action in enumerate(cleaned, start=1):
        lines.append(f"{i}. {action}")

    return "\n".join(lines).strip()


def _fallback_recommendations(payload: Dict[str, Any]) -> str:
    net = _safe_dict(payload.get("network_context_summary"))
    dominant_class = _dominant_class(payload)

    lines = [
        "Ситуация: В загруженном CSV выявлена смешанная вредоносная активность, требующая ручной проверки и сдерживания.",
        "",
        "Ожидаемое развитие: Возможны дальнейшие попытки развития уже обнаруженной активности, особенно по направлениям, отраженным в MITRE coverage и predicted next steps. Это прогноз, а не подтвержденный факт.",
        "",
        "Рекомендации:",
    ]

    step = 1
    top_src = _safe_dict(net.get("top_src_ips"))
    top_dst = _safe_dict(net.get("top_dst_ips"))
    top_ports = _safe_dict(net.get("top_dst_ports"))

    if top_src:
        lines.append(f"{step}. Проверить активность наиболее частых Source IP: {', '.join(list(top_src.keys())[:3])}.")
        step += 1
    if top_dst:
        lines.append(f"{step}. Оценить состояние наиболее часто затрагиваемых целевых узлов: {', '.join(list(top_dst.keys())[:3])}.")
        step += 1
    if top_ports:
        lines.append(f"{step}. Проверить сервисы, работающие на наиболее часто затрагиваемых портах: {', '.join(list(top_ports.keys())[:3])}.")
        step += 1

    if dominant_class:
        lines.append(f"{step}. Выполнить ручную валидацию строк, относящихся к классу {dominant_class}.")
    else:
        lines.append(f"{step}. Выполнить ручную валидацию строк по всем выявленным атакующим классам, так как явного количественного доминирования одного класса нет.")

    return "\n".join(lines).strip()


def build_batch_llm_prompt(narrative_payload: Dict[str, Any]) -> str:
    compact_payload = _compact_payload(narrative_payload)
    payload_text = json.dumps(compact_payload, ensure_ascii=False, indent=2)

    return f"""
Ты — аналитический модуль кибербезопасности ATLAS-Gen.

Ниже дан агрегированный JSON по загруженному CSV с сетевым трафиком.
Сделай краткий аналитический вывод на русском языке.

Верни СТРОГО JSON с полями:
{{
  "executive_summary_ru": "...",
  "plain_language_interpretation_ru": "...",
  "manual_validation_points_ru": "...",
  "recommendation_text_ru": "Ситуация: ...\\n\\nОжидаемое развитие: ...\\n\\nРекомендации:\\n1. ...\\n2. ...\\n3. ..."
}}

Строгие правила:
- Используй только данные из JSON.
- Не выдумывай IP, порты, техники, числа, вероятности и факты.
- Не добавляй новые MITRE-техники.
- Не объединяй классы через "/" и не пропускай классы.
- Не используй формулировки "перейдет", "точно", "обязательно", "подтверждена эксплуатация", "полный отказ сервиса".
- Для прогнозов используй только осторожные формулировки: "возможны", "могут последовать", "вероятен сценарий".
- Если в данных нет уникального доминирующего класса, не пиши, что одна угроза доминирует.
- Никакого текста вне JSON.

JSON:
{payload_text}
""".strip()


def _validate_text_against_mitre(text: str, payload: Dict[str, Any]) -> bool:
    allowed = _allowed_mitre_ids(payload)
    found = _extract_mitre_ids_from_text(text)
    extra = {x for x in found if x not in allowed}
    return len(extra) == 0


def _validate_text_dominance(text: str, payload: Dict[str, Any]) -> bool:
    if _has_unique_dominant_class(payload):
        return True
    return not _contains_dominance_claim(text)


def _normalize_llm_output(parsed: Dict[str, Any], narrative_payload: Dict[str, Any], raw_text: str) -> Dict[str, Any]:
    executive_summary = (
        str(parsed.get("executive_summary_ru", "")).strip()
        or str(parsed.get("executive_summary", "")).strip()
        or str(parsed.get("summary_ru", "")).strip()
        or str(parsed.get("summary", "")).strip()
    )

    plain_language_interpretation = (
        str(parsed.get("plain_language_interpretation_ru", "")).strip()
        or str(parsed.get("plain_language_interpretation", "")).strip()
    )

    manual_validation_points = (
        str(parsed.get("manual_validation_points_ru", "")).strip()
        or str(parsed.get("manual_validation_points", "")).strip()
    )

    recommendation_text = (
        str(parsed.get("recommendation_text_ru", "")).strip()
        or str(parsed.get("recommendation_text", "")).strip()
    )

    recommended_actions = parsed.get("recommended_actions", [])
    if not isinstance(recommended_actions, list):
        recommended_actions = []

    if not executive_summary:
        executive_summary = _fallback_executive_summary(narrative_payload)
    if not plain_language_interpretation:
        plain_language_interpretation = _fallback_plain_language(narrative_payload)
    if not manual_validation_points:
        manual_validation_points = _fallback_manual_validation(narrative_payload)

    if not recommendation_text and recommended_actions:
        recommendation_text = _format_actions(
            [str(x) for x in recommended_actions],
            executive_summary=executive_summary,
            next_steps_text=_fallback_next_steps_text(narrative_payload),
        )

    if not recommendation_text:
        recommendation_text = _fallback_recommendations(narrative_payload)

    executive_summary = _soften_text(executive_summary)
    plain_language_interpretation = _soften_text(plain_language_interpretation)
    manual_validation_points = _soften_text(manual_validation_points)
    recommendation_text = _soften_text(recommendation_text)

    if not _validate_text_against_mitre(executive_summary, narrative_payload):
        executive_summary = _fallback_executive_summary(narrative_payload)

    if not _validate_text_dominance(executive_summary, narrative_payload):
        executive_summary = _fallback_executive_summary(narrative_payload)

    if _contains_overclaim(plain_language_interpretation) or not _validate_text_against_mitre(plain_language_interpretation, narrative_payload):
        plain_language_interpretation = _fallback_plain_language(narrative_payload)

    if _contains_overclaim(manual_validation_points) or not _validate_text_against_mitre(manual_validation_points, narrative_payload):
        manual_validation_points = _fallback_manual_validation(narrative_payload)

    if _contains_overclaim(recommendation_text) or not _validate_text_against_mitre(recommendation_text, narrative_payload):
        recommendation_text = _fallback_recommendations(narrative_payload)

    confirmed_findings = _fallback_confirmed_findings(narrative_payload)
    detected_classes_explanation = _fallback_classes_text(narrative_payload)
    mitre_explanation = _fallback_mitre_text(narrative_payload)
    next_steps_explanation = _fallback_next_steps_text(narrative_payload)
    limitations = _fallback_limitations(narrative_payload)

    ok = any(
        [
            executive_summary.strip(),
            confirmed_findings.strip(),
            plain_language_interpretation.strip(),
            detected_classes_explanation.strip(),
            mitre_explanation.strip(),
            next_steps_explanation.strip(),
            manual_validation_points.strip(),
            limitations.strip(),
            recommendation_text.strip(),
        ]
    )

    return {
        "ok": ok,
        "executive_summary_ru": executive_summary,
        "confirmed_findings_ru": confirmed_findings,
        "plain_language_interpretation_ru": plain_language_interpretation,
        "detected_classes_explanation_ru": detected_classes_explanation,
        "mitre_explanation_ru": mitre_explanation,
        "next_steps_explanation_ru": next_steps_explanation,
        "manual_validation_points_ru": manual_validation_points,
        "limitations_ru": limitations,
        "recommendation_text_ru": recommendation_text,
        "raw_text": raw_text,
        "parsed_json": parsed,
    }


def generate_batch_llm_summary(
    narrative_payload: Dict[str, Any],
    model_name: str = DEFAULT_OLLAMA_MODEL,
    timeout: int = 240,
) -> Dict[str, Any]:
    prompt = build_batch_llm_prompt(narrative_payload)

    system_prompt = """Ты — аналитический модуль кибербезопасности ATLAS-Gen.
Используй только входные данные.
Ничего не выдумывай.
Пиши на русском языке.
Верни строго JSON.
"""

    body = {
        "model": model_name,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "temperature": 0.1,
        "top_p": 0.9,
        "repeat_penalty": 1.1,
    }

    response = requests.post(
        f"{OLLAMA_BASE_URL}/api/chat",
        json=body,
        timeout=timeout,
    )
    response.raise_for_status()

    data = response.json()
    raw_text = data.get("message", {}).get("content", "").strip()
    parsed = _extract_json_object(raw_text)

    if parsed is None:
        return {
            "ok": False,
            "executive_summary_ru": _fallback_executive_summary(narrative_payload),
            "confirmed_findings_ru": _fallback_confirmed_findings(narrative_payload),
            "plain_language_interpretation_ru": _fallback_plain_language(narrative_payload),
            "detected_classes_explanation_ru": _fallback_classes_text(narrative_payload),
            "mitre_explanation_ru": _fallback_mitre_text(narrative_payload),
            "next_steps_explanation_ru": _fallback_next_steps_text(narrative_payload),
            "manual_validation_points_ru": _fallback_manual_validation(narrative_payload),
            "limitations_ru": _fallback_limitations(narrative_payload),
            "recommendation_text_ru": _fallback_recommendations(narrative_payload),
            "raw_text": raw_text,
            "parsed_json": None,
        }

    return _normalize_llm_output(parsed, narrative_payload, raw_text)