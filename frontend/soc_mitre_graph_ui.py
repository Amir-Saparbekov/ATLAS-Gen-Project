from typing import Any, Dict, List, Optional, Set

import pandas as pd
import streamlit as st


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
        "T1190": "эксплуатация публичного приложения или уязвимого сервиса",
        "T1133": "использование внешних удалённых сервисов для доступа",
        "T1078": "использование валидных учётных записей",
        "T1110": "попытки подбора или перебора учётных данных",
    }
    return mapping.get(str(technique_id or "").strip(), "")
# --- /ATLAS-Gen UI helper ---



REASON_LABELS = {
    "graph_transition": "Связанная техника по графу переходов ATT&CK",
}

NEXT_STEP_ACTIONS = {
    "T1498": "Проверить PPS/flow rate, загрузку канала, firewall/upstream filtering. Не блокировать один IP, если трафик выглядит как many-source/spoofed flood.",
    "T1499": "Проверить лимиты соединений, состояние сервиса, CPU/RAM, логи приложения. Если источник один и нелегитимный — ограничить его на firewall/WAF или уровне сервиса.",
    "T1190": "Проверить web/app логи, URI, payload-паттерны, ошибки 4xx/5xx. При подтверждении — изолировать endpoint, включить WAF-правила, сохранить логи.",
    "T1133": "Проверить RDP/SSH/VPN/SMB/админ-панели, успешные и неуспешные входы. При подтверждении — ограничить внешний доступ и усилить MFA/ACL.",
    "T1078": "Проверить успешные подозрительные логины, новые IP и необычные учётные записи. При подтверждении — заблокировать/сбросить сессию и сменить пароль.",
    "T1110": "Проверить серию неуспешных логинов и частоту попыток. При подтверждении — rate limit, lockout policy, блокировка источника после проверки.",
}

NEXT_STEP_EXPLANATIONS = {
    "T1498": {
        "meaning": "Возможное расширение атаки до сетевого отказа в обслуживании: перегрузка канала, сетевых зависимостей или доступности ресурса.",
        "confirm": "Проверить рост PPS/flow rate, множество источников, перегрузку сетевого канала, firewall/upstream логи и доступность сервиса извне.",
        "refute": "Если нет роста сетевой нагрузки, нет распределённости источников и недоступность не подтверждается метриками сети — T1498 остаётся только гипотезой.",
    },
    "T1499": {
        "meaning": "Возможное продолжение отказа в обслуживании на уровне конечного узла, приложения или конкретного сервиса.",
        "confirm": "Проверить логи приложения, число соединений к порту, ошибки timeout/reset, CPU/RAM сервера, лимиты подключений и состояние процесса сервиса.",
        "refute": "Если сервис стабилен, ошибок нет, лимиты не исчерпаны и нет деградации доступности — endpoint DoS не подтверждён.",
    },
    "T1190": {
        "meaning": "После обнаружения открытого сервиса возможна попытка эксплуатации публичного приложения или уязвимого сервиса.",
        "confirm": "Проверить HTTP/app/server логи, необычные URI, ошибки 4xx/5xx, payload-паттерны, обращения к найденным портам после сканирования.",
        "refute": "Если после сканирования нет попыток обращения к уязвимым endpoint, exploit-паттернов и ошибок приложения — эксплуатация не подтверждена.",
    },
    "T1133": {
        "meaning": "После разведки возможна попытка использовать внешние удалённые сервисы для доступа.",
        "confirm": "Проверить подключения к RDP/SSH/VPN/SMB/админ-панелям, неуспешные и успешные логины, новые внешние источники.",
        "refute": "Если после сканирования нет попыток входа в удалённые сервисы и нет новых сессий доступа — T1133 не подтверждён.",
    },
    "T1078": {
        "meaning": "Возможный переход к использованию валидных учётных записей после получения или подбора доступа.",
        "confirm": "Проверить успешные логины, необычные учётные записи, входы с новых IP, нестандартное время входа и дальнейшие действия пользователя.",
        "refute": "Если нет успешных подозрительных логинов и признаков использования учётных записей — T1078 остаётся гипотезой.",
    },
    "T1110": {
        "meaning": "Возможный brute force или password guessing по сетевому сервису.",
        "confirm": "Проверить серию неуспешных логинов, один источник против многих пользователей или много попыток против одной учётной записи.",
        "refute": "Если нет повторяющихся попыток аутентификации и ошибок входа — brute force не подтверждён.",
    },
}


def _safe_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _first_present(*values: Any, default: Any = "—") -> Any:
    for value in values:
        if value is not None and value != "":
            return value
    return default


def _format_probability(value: Any) -> str:
    if value is None or value == "":
        return "—"
    try:
        number = float(value)
        if 0 <= number <= 1:
            return f"{number:.2f}"
        return f"{number:.2f}"
    except Exception:
        return str(value)


def _normalize_technique(raw: Any) -> Dict[str, Any]:
    raw = _safe_dict(raw)
    if not raw:
        return {}

    tid = _first_present(
        raw.get("short_id"),
        raw.get("id"),
        raw.get("technique_id"),
        default="unknown",
    )

    return {
        "id": str(tid),
        "short_id": str(tid),
        "name": _first_present(raw.get("name"), raw.get("technique_name"), default="unknown"),
        "description": raw.get("description"),
    }


def _normalize_step(raw: Any) -> Dict[str, Any]:
    raw = _safe_dict(raw)

    tid = _first_present(
        raw.get("short_id"),
        raw.get("technique_id"),
        raw.get("id"),
        raw.get("technique"),
        default="unknown",
    )

    probability = _first_present(
        raw.get("probability"),
        raw.get("score"),
        raw.get("confidence"),
        default=None,
    )

    reason = _first_present(raw.get("reason"), default="—")
    explain = NEXT_STEP_EXPLANATIONS.get(str(tid), {})

    return {
        "technique": str(tid),
        "name": _first_present(raw.get("name"), raw.get("technique_name"), default="unknown"),
        "probability": probability,
        "probability_text": _format_probability(probability),
        "reason": reason,
        "reason_ru": REASON_LABELS.get(str(reason), str(reason)),
        "meaning": explain.get("meaning", "Связанная техника из графа MITRE ATT&CK; требуется ручная проверка по evidence."),
        "confirm": explain.get("confirm", "Проверить логи, сетевые метрики и связанные события после текущего incident."),
        "refute": explain.get("refute", "Если подтверждающих событий нет, считать только гипотезой, а не фактом атаки."),
        "action": NEXT_STEP_ACTIONS.get(
            str(tid),
            "Использовать как приоритет проверки: сначала подтвердить по логам, PCAP и метрикам, затем принимать ограничительные меры."
        ),
    }


def _window_id_set(incident: Dict[str, Any]) -> Set[str]:
    result: Set[str] = set()
    for item in _safe_list(incident.get("window_ids")):
        if item:
            result.add(str(item))
    return result


def _matching_windows(incident: Dict[str, Any], windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ids = _window_id_set(incident)
    if not ids:
        return windows

    matched = []
    for window in windows:
        wid = window.get("window_id")
        if wid and str(wid) in ids:
            matched.append(window)
    return matched


def build_mitre_graph_context(
    *,
    detail: Optional[Dict[str, Any]] = None,
    incident: Optional[Dict[str, Any]] = None,
    windows: Optional[List[Dict[str, Any]]] = None,
    mitre_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    detail = _safe_dict(detail)
    incident = _safe_dict(incident)
    windows = [w for w in _safe_list(windows) if isinstance(w, dict)]
    mitre_context = _safe_dict(mitre_context)

    related_windows = _matching_windows(incident, windows)

    current = _normalize_technique(mitre_context.get("current_technique"))

    if not current:
        current = _normalize_technique(detail.get("current_technique"))

    if not current:
        current = _normalize_technique(incident.get("current_technique"))

    if not current and incident.get("current_technique_id"):
        current = {
            "id": str(incident.get("current_technique_id")),
            "short_id": str(incident.get("current_technique_id")),
            "name": _first_present(incident.get("current_technique_name"), default="unknown"),
            "description": None,
        }

    if not current:
        for window in related_windows:
            raw = window.get("current_technique")
            if not isinstance(raw, dict):
                raw = _safe_dict(window.get("mitre_context")).get("current_technique")
            current = _normalize_technique(raw)
            if current:
                break

    raw_steps: List[Any] = []

    raw_steps.extend(_safe_list(mitre_context.get("predicted_next_steps")))
    raw_steps.extend(_safe_list(detail.get("predicted_next_steps")))

    for window in related_windows:
        raw_steps.extend(_safe_list(window.get("predicted_next_steps")))
        raw_steps.extend(_safe_list(_safe_dict(window.get("mitre_context")).get("predicted_next_steps")))

    dedup: Dict[str, Dict[str, Any]] = {}
    for step in raw_steps:
        normalized = _normalize_step(step)
        key = normalized.get("technique") or normalized.get("name")
        if key and key != "unknown" and key not in dedup:
            dedup[key] = normalized

    return {
        "current_technique": current,
        "predicted_next_steps": list(dedup.values()),
        "related_window_count": len(related_windows),
        "source": "windows_by_incident.window_ids + Neo4j NEXT_TECHNIQUE",
    }


def render_mitre_graph_block(
    *,
    detail: Optional[Dict[str, Any]] = None,
    incident: Optional[Dict[str, Any]] = None,
    windows: Optional[List[Dict[str, Any]]] = None,
    mitre_context: Optional[Dict[str, Any]] = None,
) -> None:
    graph = build_mitre_graph_context(
        detail=detail,
        incident=incident,
        windows=windows,
        mitre_context=mitre_context,
    )

    current = _safe_dict(graph.get("current_technique"))
    steps = _safe_list(graph.get("predicted_next_steps"))

    if not current and not steps:
        return

    st.markdown("## MITRE ATT&CK / Возможное развитие атаки")
    st.caption(
        "Это не точное предсказание будущего, а гипотеза возможного развития атаки. "
        "Она строится по текущей MITRE-технике и связям NEXT_TECHNIQUE в графе знаний."
    )

    col1, col2, col3 = st.columns([1, 2, 1])

    with col1:
        st.metric("Текущая техника", _first_present(current.get("short_id"), current.get("id"), default="unknown"))

    with col2:
        st.metric("Название", _first_present(current.get("name"), default="unknown"))

    with col3:
        st.metric("Подтверждено в окнах анализа", graph.get("related_window_count", 0))

    description = current.get("description")
    if description:
        st.markdown("**Что означает текущая техника**")
        st.write(description)

    if not steps:
        st.info("Для этой техники пока не найдено связанных NEXT_TECHNIQUE шагов.")
        return

    st.markdown("### Практическая интерпретация next steps")
    st.caption(
        "Сырые строки графа скрыты: ниже показаны только практические SOC-гипотезы, "
        "что проверить, что опровергает сценарий и как реагировать при подтверждении."
    )

    for step in steps:
        tid = step.get("technique", "unknown")
        name = step.get("name", "unknown")
        probability = _soc_probability_text(step.get("probability", step.get("score", step.get("probability_text", "—"))))

        with st.container(border=True):
            st.markdown(f"#### {tid} — {name}")
            c1, c2 = st.columns([1, 3])
            c1.metric("Оценка гипотезы", probability)
            c2.markdown(f"**Смысл гипотезы:** {step.get('meaning')}")

            st.markdown("**Что проверить для подтверждения**")
            st.info(step.get("confirm"))

            st.markdown("**Что должно отсутствовать, чтобы гипотезу опровергнуть**")
            st.write(step.get("refute"))

            st.markdown("**Реагирование, если гипотеза подтверждается**")
            st.warning(step.get("action"))
