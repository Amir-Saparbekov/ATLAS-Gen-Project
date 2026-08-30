from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .telegram_notification_service import TelegramNotificationService

logger = logging.getLogger(__name__)
_ACTIVE_TELEGRAM_SESSION_STATUSES = {"running", "starting"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except Exception:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


_SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "низкий": 1,
    "средний": 2,
    "высокий": 3,
    "критический": 4,
}


_TECHNIQUE_NAMES = {
    "T1498": "Network Denial of Service / сетевой отказ в обслуживании",
    "T1499": "Endpoint Denial of Service / отказ в обслуживании конечного узла",
    "T1046": "Network Service Discovery / обнаружение сетевых сервисов",
    "T1595": "Active Scanning / активное сканирование и разведка",
    "T1110": "Brute Force / подбор учётных данных",
    "T1110.001": "Password Guessing / подбор пароля",
}


class LiveNotificationService:
    """
    SOC notification policy layer.

    It is intentionally separate from Telegram transport:
    - decides whether an event deserves an outbound notification;
    - applies cooldown/deduplication;
    - stores notification audit trail in SQLite;
    - sends via Telegram only after the notification is accepted by policy.
    """

    def __init__(
        self,
        store: Any,
        *,
        telegram_service: Optional[TelegramNotificationService] = None,
        cooldown_seconds: Optional[int] = None,
    ) -> None:
        self.store = store
        self.telegram = telegram_service or TelegramNotificationService()
        self.cooldown_seconds = int(cooldown_seconds or os.getenv("ATLAS_TELEGRAM_COOLDOWN_SECONDS", "300") or 300)

    def _severity_rank(self, severity: Any) -> int:
        return _SEVERITY_RANK.get(str(severity or "").strip().lower(), 0)

    def _target_label(self, target_key: Any) -> str:
        text = str(target_key or "").strip()
        if not text:
            return "не определена"
        if text.startswith("scan:"):
            return text.replace("scan:", "scan ")
        if text.startswith("flood:"):
            return text.replace("flood:", "flood target ")
        if text.startswith("dos:"):
            return text.replace("dos:", "dos target ")
        return text

    def _extract_technique(self, alert: Dict[str, Any], incident: Dict[str, Any]) -> str:
        tid = (
            incident.get("current_technique_id")
            or alert.get("current_technique_id")
            or incident.get("technique_id")
            or alert.get("technique_id")
        )
        name = (
            incident.get("current_technique_name")
            or alert.get("current_technique_name")
            or _TECHNIQUE_NAMES.get(str(tid or ""))
        )
        if tid and name:
            return f"{tid} ({name})"
        if tid:
            return str(tid)
        return "не определена"

    def _extract_action(self, verdict: str, target_key: str, evidence: Dict[str, Any]) -> str:
        verdict_l = verdict.lower()
        if "ddos" in verdict_l or str(target_key).startswith("flood:"):
            return "Проверить перегрузку сервиса, PPS/flow rate, rate limiting и firewall/upstream filtering. Не блокировать один IP без PCAP-валидации."
        if verdict == "DoS" or str(target_key).startswith("dos:"):
            return "Проверить количество соединений, логи сервиса, лимиты подключений и доступность целевого порта."
        if "recon" in verdict_l:
            return "Проверить источник разведки, глубину сканирования, затронутые порты/сервисы и наличие последующих попыток эксплуатации."
        if "scan" in verdict_l or str(target_key).startswith("scan:"):
            return "Проверить источник сканирования, список затронутых портов и разрешённость активности."
        if "brute" in verdict_l or "password" in verdict_l:
            return "Проверить попытки аутентификации, источник, целевые учётные записи и ограничения ограничения частоты входа."
        return "Сопоставить evidence с PCAP/Wireshark, firewall-логами и журналами целевого хоста."

    def _build_message(
        self,
        *,
        notification_type: str,
        session_id: str,
        alert: Dict[str, Any],
        incident: Dict[str, Any],
        window: Dict[str, Any],
        rollups: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        verdict = str(
            incident.get("dominant_verdict")
            or incident.get("dominant_attack_class_for_mitre")
            or alert.get("final_file_verdict")
            or alert.get("attack_class_for_mitre")
            or "unknown"
        )
        severity = str(incident.get("severity") or alert.get("severity") or "unknown")
        incident_id = str(incident.get("incident_id") or "")
        alert_id = str(alert.get("alert_id") or "")
        target_key = str(incident.get("target_key") or alert.get("target_key") or "")
        evidence = _safe_dict(alert.get("evidence"))
        summary = str(incident.get("summary") or alert.get("summary") or "").strip()
        technique = self._extract_technique(alert, incident)
        action = self._extract_action(verdict, target_key, evidence)

        flow_count = window.get("model_ready_flow_count") or window.get("flow_count_extracted")
        if not flow_count and rollups:
            try:
                flow_count = sum(int(r.get("flow_count_total") or 0) for r in rollups if isinstance(r, dict))
            except Exception:
                flow_count = None

        prefix = "🚨 ATLAS-Gen SOC Alert"
        if notification_type == "escalation":
            prefix = "🚨 ATLAS-Gen SOC Escalation"
        elif notification_type == "cooldown_update":
            prefix = "⚠️ ATLAS-Gen SOC Update"

        lines = [
            prefix,
            "",
            f"Критичность: {severity}",
            f"Тип: {verdict}",
            f"MITRE: {technique}",
            f"Цель: {self._target_label(target_key)}",
        ]
        if flow_count is not None:
            lines.append(f"Flow-потоки: {flow_count}")

        top_flood = _safe_dict(evidence.get("top_flood_target"))
        top_scan = _safe_dict(evidence.get("top_scan_pair"))
        if top_flood:
            if top_flood.get("target_share") is not None:
                lines.append(f"Доля цели: {top_flood.get('target_share')}%")
            if top_flood.get("unique_src_ips") is not None:
                lines.append(f"Unique source IP: {top_flood.get('unique_src_ips')}")
        if top_scan:
            if top_scan.get("src_ip"):
                lines.append(f"Источник: {top_scan.get('src_ip')}")
            if top_scan.get("dst_ip"):
                lines.append(f"Назначение: {top_scan.get('dst_ip')}")
            if top_scan.get("unique_dst_ports") is not None:
                lines.append(f"Целевых портов: {top_scan.get('unique_dst_ports')}")

        lines.extend([
            "",
            f"session_id: {session_id}",
            f"incident_id: {incident_id}",
        ])
        if alert_id:
            lines.append(f"alert_id: {alert_id}")

        if summary:
            lines.extend(["", f"Ключевые признаки: {summary}"])
        lines.extend(["", f"Реакция: {action}"])
        return "\n".join(lines)

    def _decide_notification_type(
        self,
        *,
        cooldown_key: str,
        severity: str,
    ) -> Optional[str]:
        if not hasattr(self.store, "get_last_notification"):
            return "new_incident"

        last = self.store.get_last_notification(cooldown_key=cooldown_key, channel="telegram")
        if not last:
            return "new_incident"

        last_severity = str(last.get("severity") or "")
        if self._severity_rank(severity) > self._severity_rank(last_severity):
            return "escalation"

        last_created = _parse_iso(last.get("created_at") or last.get("updated_at"))
        if last_created is None:
            return "cooldown_update"

        age = (datetime.now(timezone.utc) - last_created).total_seconds()
        if age >= self.cooldown_seconds:
            return "cooldown_update"

        return None

    def _is_session_active_for_telegram(self, session_id: str) -> tuple[bool, str]:
        safe_session_id = str(session_id or "").strip()
        if not safe_session_id:
            return False, "missing_session_id"
        if not hasattr(self.store, "get_session"):
            return False, "session_store_unavailable"
        try:
            session = self.store.get_session(safe_session_id)
        except Exception:
            return False, "session_lookup_error"
        if not isinstance(session, dict):
            return False, "missing"
        status = str(session.get("status") or "").strip().lower()
        if status in _ACTIVE_TELEGRAM_SESSION_STATUSES:
            return True, status
        return False, status or "unknown"

    def handle_attack_event(
        self,
        *,
        session_id: str,
        alert_payload: Dict[str, Any],
        incident_payload: Dict[str, Any],
        window_payload: Dict[str, Any],
        rollups: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        alert = alert_payload if isinstance(alert_payload, dict) else {}
        incident = incident_payload if isinstance(incident_payload, dict) else {}
        window = window_payload if isinstance(window_payload, dict) else {}

        incident_id = str(incident.get("incident_id") or "")
        alert_id = str(alert.get("alert_id") or "")
        target_key = str(incident.get("target_key") or alert.get("target_key") or "no-target")
        severity = str(incident.get("severity") or alert.get("severity") or "low")
        verdict_for_notification = str(
            incident.get("dominant_verdict")
            or incident.get("dominant_attack_class_for_mitre")
            or alert.get("final_file_verdict")
            or alert.get("attack_class_for_mitre")
            or ""
        ).strip().lower()

        if not incident_id or not alert_id:
            return None
        if verdict_for_notification in {"benign", "normal", "normal traffic"}:
            return None

        cooldown_key = f"incident:{incident_id}:{target_key}"
        notification_type = self._decide_notification_type(cooldown_key=cooldown_key, severity=severity)
        if notification_type is None:
            skipped_payload = {
                "session_id": session_id,
                "incident_id": incident_id,
                "alert_id": alert_id,
                "window_id": alert.get("window_id") or window.get("window_id"),
                "created_at": _now_iso(),
                "updated_at": _now_iso(),
                "notification_type": "skipped_by_cooldown",
                "channel": "telegram",
                "severity": severity,
                "title": "ATLAS-Gen SOC Notification skipped by cooldown",
                "message": "Telegram notification skipped: cooldown is active for this incident/target.",
                "target_key": target_key,

                # Important: use a different cooldown_key so skipped audit rows
                # do not reset the real cooldown timer.
                "cooldown_key": f"skipped:{cooldown_key}",

                "delivery_status": "skipped_by_cooldown",
                "delivery_error": "cooldown_active",
                "delivered_at": None,
                "payload": {
                    "original_cooldown_key": cooldown_key,
                    "cooldown_seconds": self.cooldown_seconds,
                    "alert": alert,
                    "incident": incident,
                    "telegram_status": self.telegram.status(),
                },
            }

            if hasattr(self.store, "add_notification"):
                return self.store.add_notification(skipped_payload)
            return skipped_payload

        session_active, session_status = self._is_session_active_for_telegram(session_id)
        if not session_active:
            logger.info(
                "Telegram notification skipped: stale/stopped session session_id=%s status=%s",
                session_id,
                session_status,
            )
            return {
                "session_id": session_id,
                "incident_id": incident_id,
                "alert_id": alert_id,
                "window_id": alert.get("window_id") or window.get("window_id"),
                "notification_type": "skipped_stale_session",
                "channel": "telegram",
                "severity": severity,
                "title": "ATLAS-Gen SOC Notification skipped: stale/stopped session",
                "message": "Telegram notification skipped: stale/stopped session.",
                "target_key": target_key,
                "cooldown_key": cooldown_key,
                "delivery_status": "skipped_stale_session",
                "delivery_error": session_status,
                "delivered_at": None,
                "payload": {
                    "session_status": session_status,
                    "stale_session_guard": True,
                },
            }

        message = self._build_message(
            notification_type=notification_type,
            session_id=session_id,
            alert=alert,
            incident=incident,
            window=window,
            rollups=rollups or [],
        )

        notification_payload = {
            "session_id": session_id,
            "incident_id": incident_id,
            "alert_id": alert_id,
            "window_id": alert.get("window_id") or window.get("window_id"),
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "notification_type": notification_type,
            "channel": "telegram",
            "severity": severity,
            "title": "ATLAS-Gen SOC Alert",
            "message": message,
            "target_key": target_key,
            "cooldown_key": cooldown_key,
            "delivery_status": "created",
            "delivery_error": None,
            "delivered_at": None,
            "payload": {
                "alert": alert,
                "incident": incident,
                "rollups_count": len(rollups or []),
                "telegram_status": self.telegram.status(),
            },
        }

        if not hasattr(self.store, "add_notification"):
            send_result = self.telegram.send_message(message)
            notification_payload.update(send_result)
            return notification_payload

        stored = self.store.add_notification(notification_payload)
        notification_id = stored.get("notification_id")

        send_result = self.telegram.send_message(message)
        delivery_status = str(send_result.get("delivery_status") or ("sent" if send_result.get("ok") else "failed"))
        delivery_error = send_result.get("error")
        delivered_at = send_result.get("delivered_at")

        if notification_id and hasattr(self.store, "update_notification_delivery"):
            self.store.update_notification_delivery(
                notification_id=str(notification_id),
                delivery_status=delivery_status,
                delivered_at=delivered_at,
                delivery_error=delivery_error,
                response_payload=send_result,
            )
            refreshed = self.store.get_notification(str(notification_id)) if hasattr(self.store, "get_notification") else None
            return refreshed or stored

        stored.update(send_result)
        return stored

    def send_test_message(self) -> Dict[str, Any]:
        message = (
            "🧪 ATLAS-Gen test notification\n\n"
            "Telegram-канал уведомлений подключён. "
            "Это тестовое сообщение, оно не связано с реальной атакой."
        )
        result = self.telegram.send_message(message)
        result["telegram_config"] = self.telegram.status()
        return result


# === SOC PHASE 4 RUNTIME TELEGRAM REFRESH FIX ================================
# Telegram token/chat_id can be entered from frontend after backend startup.
# Therefore LiveNotificationService must refresh TelegramNotificationService
# before sending, otherwise it may keep an old disabled instance.
try:
    _atlas_original_handle_attack_event
except NameError:
    _atlas_original_handle_attack_event = LiveNotificationService.handle_attack_event

try:
    _atlas_original_send_test_message
except NameError:
    _atlas_original_send_test_message = LiveNotificationService.send_test_message



def _atlas_load_telegram_runtime_config_file_into_env():
    import json
    import os
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "runtime_data" / "config" / "telegram_runtime_config.json"
    if not path.exists():
        return {"loaded": False, "path": str(path)}

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"loaded": False, "path": str(path), "error": str(exc)}

    token = str(data.get("bot_token") or "").strip()
    chat_id = str(data.get("chat_id") or "").strip()
    enabled = bool(data.get("enabled", False))

    try:
        cooldown_seconds = int(data.get("cooldown_seconds", 300))
    except Exception:
        cooldown_seconds = 300

    cooldown_seconds = max(30, min(cooldown_seconds, 86400))

    if token:
        os.environ["ATLAS_TELEGRAM_BOT_TOKEN"] = token
    else:
        os.environ.pop("ATLAS_TELEGRAM_BOT_TOKEN", None)

    if chat_id:
        os.environ["ATLAS_TELEGRAM_CHAT_ID"] = chat_id
    else:
        os.environ.pop("ATLAS_TELEGRAM_CHAT_ID", None)

    os.environ["ATLAS_TELEGRAM_ENABLED"] = "1" if enabled else "0"
    os.environ["ATLAS_TELEGRAM_COOLDOWN_SECONDS"] = str(cooldown_seconds)

    return {"loaded": True, "path": str(path)}


def _atlas_refresh_runtime_telegram(self):
    _atlas_load_telegram_runtime_config_file_into_env()

    try:
        self.telegram = TelegramNotificationService()
    except Exception:
        pass

    try:
        self.cooldown_seconds = int(
            os.getenv(
                "ATLAS_TELEGRAM_COOLDOWN_SECONDS",
                str(getattr(self, "cooldown_seconds", 300)),
            )
            or 300
        )
    except Exception:
        self.cooldown_seconds = 300


def _atlas_handle_attack_event_with_runtime_refresh(self, *args, **kwargs):
    _atlas_refresh_runtime_telegram(self)
    return _atlas_original_handle_attack_event(self, *args, **kwargs)


def _atlas_send_test_message_with_runtime_refresh(self, *args, **kwargs):
    _atlas_refresh_runtime_telegram(self)
    return _atlas_original_send_test_message(self, *args, **kwargs)


LiveNotificationService.handle_attack_event = _atlas_handle_attack_event_with_runtime_refresh
LiveNotificationService.send_test_message = _atlas_send_test_message_with_runtime_refresh
# === /SOC PHASE 4 RUNTIME TELEGRAM REFRESH FIX ===============================


# === SOC PHASE 4.3 FINAL TELEGRAM FORMATTER START ===
# Final SOC-oriented Telegram formatter.
# Critical rule:
# - DDoS/DoS: use top_flood_target / inbound_flood pattern as source of truth.
# - Scanning/reconnaissance: use top_scan_pair / inbound_port_scan pattern as source of truth.
# This prevents false DDoS messages like "Источник: random IP / Flow-потоки: 2".

def _atlas_safe_dict_v43(value):
    return value if isinstance(value, dict) else {}


def _atlas_int_v43(value, default=None):
    try:
        if value is None:
            return default
        return int(float(value))
    except Exception:
        return default


def _atlas_float_v43(value, default=None):
    try:
        if value is None:
            return default
        return float(value)
    except Exception:
        return default


def _atlas_pct_v43(value):
    val = _atlas_float_v43(value)
    if val is None:
        return None
    if 0 <= val <= 1:
        val *= 100
    return f"{val:.1f}%"


def _atlas_proto_v43(value):
    text = str(value or "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    if text:
        return f"proto {text}"
    return "не определён"


def _atlas_ru_severity_v43(value):
    raw = str(value or "").strip().lower()
    mapping = {
        "critical": "Критическая",
        "high": "Высокая",
        "medium": "Средняя",
        "low": "Низкая",
        "info": "Информационная",
        "критическая": "Критическая",
        "высокая": "Высокая",
        "средняя": "Средняя",
        "низкая": "Низкая",
        "критический": "Критическая",
        "высокий": "Высокая",
        "средний": "Средняя",
        "низкий": "Низкая",
    }
    return mapping.get(raw, str(value or "Не определена"))


def _atlas_ru_status_v43(value):
    raw = str(value or "").strip().lower()
    mapping = {
        "open": "Открыт",
        "cooldown": "Открыт",
        "closed": "Закрыт",
        "resolved": "Закрыт",
    }
    return mapping.get(raw, "")


def _atlas_is_benign_or_bot_v43(value):
    raw = str(value or "").strip().lower()
    return raw in {"benign", "normal", "normal traffic", "benign-dominant", "bot", "bot-like"} or "bot-like" in raw


def _atlas_human_target_key_v43(target_key):
    text = str(target_key or "").strip()
    if not text:
        return ""
    if text.startswith("flood:"):
        rest = text[len("flood:"):]
        parts = rest.split(":")
        if len(parts) >= 3:
            return f"{parts[0]}:{parts[1]}/{_atlas_proto_v43(parts[2])}"
    if text.startswith("dos:"):
        rest = text[len("dos:"):]
        parts = rest.split(":")
        if len(parts) >= 3:
            return f"{parts[0]}:{parts[1]}/{_atlas_proto_v43(parts[2])}"
    if text.startswith("scan:") or text.startswith("recon:"):
        _, rest = text.split(":", 1)
        parts = rest.split(":")
        if len(parts) >= 2:
            return f"{parts[0]} / {_atlas_proto_v43(parts[-1])}"
    return text


def _atlas_technique_text_v43(alert, incident, verdict):
    if _atlas_is_benign_or_bot_v43(verdict):
        return ""

    tid = (
        incident.get("current_technique_id")
        or alert.get("current_technique_id")
        or incident.get("technique_id")
        or alert.get("technique_id")
    )
    tid = str(tid or "").strip()
    if not tid or tid in {"—", "-", "unknown", "None", "не определена"}:
        return ""
    if not tid.upper().startswith("T"):
        return ""

    name = (
        incident.get("current_technique_name")
        or alert.get("current_technique_name")
        or _TECHNIQUE_NAMES.get(tid)
    )
    if name:
        return f"{tid} — {name}"
    return tid


def _atlas_ru_attack_v43(value):
    raw = str(value or "").strip()
    low = raw.lower()

    if low == "ddos":
        return "DDoS-атака"
    if low == "dos":
        return "DoS-атака"
    if "recon" in low or low == "reconnaissance":
        return "Разведка"
    if "scan" in low:
        return "Сканирование портов"
    if "brute" in low or "password" in low:
        return "Подбор учётных данных"
    if "bot" in low:
        return "Bot-like активность"
    if "mixed" in low:
        return "Смешанная подозрительная активность"
    if low in {"", "-", "none", "unknown"}:
        return "Подозрительная активность"

    return raw


def _atlas_first_pattern_v43(evidence):
    patterns = evidence.get("attack_patterns_detected")
    if not isinstance(patterns, list):
        return {}, {}

    for item in patterns:
        if not isinstance(item, dict):
            continue
        details = item.get("details")
        if not isinstance(details, dict):
            details = {}
        return item, details

    return {}, {}


def _atlas_is_flood_v43(verdict, target_key, evidence):
    verdict_l = str(verdict or "").strip().lower()
    target_l = str(target_key or "").strip().lower()
    flood_l = str(evidence.get("flood_like_verdict") or "").strip().lower()

    return (
        verdict_l in {"ddos", "dos"}
        or "ddos" in verdict_l
        or target_l.startswith("flood:")
        or target_l.startswith("dos:")
        or flood_l in {"ddos", "dos"}
    )


def _atlas_is_scan_v43(verdict, target_key, evidence):
    verdict_l = str(verdict or "").strip().lower()
    target_l = str(target_key or "").strip().lower()
    scan_l = str(evidence.get("scan_like_verdict") or "").strip().lower()

    return (
        "scan" in verdict_l
        or "recon" in verdict_l
        or target_l.startswith("scan:")
        or "scan" in scan_l
        or "recon" in scan_l
    )




def _atlas_is_recon_v43(verdict, target_key, evidence):
    verdict_l = str(verdict or "").strip().lower()
    target_l = str(target_key or "").strip().lower()
    scan_l = str(evidence.get("scan_like_verdict") or "").strip().lower()

    pattern, details = _atlas_first_pattern_v43(evidence)
    pattern_l = str(pattern.get("pattern_type") or "").strip().lower()
    pattern_verdict_l = str(pattern.get("verdict") or "").strip().lower()
    scan_depth_l = str(details.get("scan_depth") or "").strip().lower()

    return (
        "recon" in verdict_l
        or scan_l == "reconnaissance"
        or pattern_verdict_l == "reconnaissance"
        or pattern_l == "aggressive_reconnaissance"
        or scan_depth_l == "aggressive_reconnaissance"
        or target_l.startswith("recon:")
    )


def _atlas_recon_evidence_v43(data):
    src = data.get("src_ip") or "unknown"
    dst = data.get("dst_ip") or "unknown"
    proto = _atlas_proto_v43(data.get("protocol"))
    ports = data.get("unique_dst_ports")
    flows = data.get("flow_count")

    if ports is not None and flows is not None:
        return (
            f"Зафиксирована активная разведка: источник {src} обращался к {dst} "
            f"по {ports} портам в {flows} flow-потоках / {proto}. "
            f"Паттерн соответствует aggressive reconnaissance."
        )

    return (
        f"Зафиксирована активная разведка: источник {src} обращался к {dst} / {proto}. "
        f"Паттерн соответствует aggressive reconnaissance."
    )


def _atlas_flood_pattern_v43(unique_src_ips):
    unique_src = _atlas_int_v43(unique_src_ips, default=0)

    if unique_src >= 50:
        return "много источников / возможный spoofed traffic"
    if unique_src >= 5:
        return "несколько источников / распределённая нагрузка"
    if unique_src == 1:
        return "один источник / service pressure"
    if unique_src > 1:
        return "малое число источников / service pressure"

    return "flood-like нагрузка"


def _atlas_extract_flood_data_v43(evidence, window):
    top_flood = _atlas_safe_dict_v43(evidence.get("top_flood_target"))
    _, pattern_details = _atlas_first_pattern_v43(evidence)

    dst_ip = top_flood.get("dst_ip") or pattern_details.get("dst_ip")
    dst_port = top_flood.get("dst_port") or pattern_details.get("dst_port")
    protocol = top_flood.get("protocol") or pattern_details.get("protocol")
    src_ip = top_flood.get("src_ip") or pattern_details.get("src_ip")

    flow_count = (
        top_flood.get("flow_count")
        or pattern_details.get("flow_count")
        or window.get("model_ready_flow_count")
        or window.get("flow_count_extracted")
    )

    total_items = pattern_details.get("total_items")
    unique_src_ips = top_flood.get("unique_src_ips") or pattern_details.get("unique_src_ips")
    target_share = top_flood.get("target_share") or pattern_details.get("target_share")

    return {
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "src_ip": src_ip,
        "flow_count": flow_count,
        "total_items": total_items,
        "unique_src_ips": unique_src_ips,
        "target_share": target_share,
    }


def _atlas_extract_scan_data_v43(evidence, window):
    top_scan = _atlas_safe_dict_v43(evidence.get("top_scan_pair"))
    _, pattern_details = _atlas_first_pattern_v43(evidence)

    src_ip = top_scan.get("src_ip") or pattern_details.get("src_ip")
    dst_ip = top_scan.get("dst_ip") or pattern_details.get("dst_ip")
    protocol = top_scan.get("protocol") or pattern_details.get("protocol")

    flow_count = (
        top_scan.get("flow_count")
        or pattern_details.get("flow_count")
        or window.get("model_ready_flow_count")
        or window.get("flow_count_extracted")
    )

    unique_dst_ports = top_scan.get("unique_dst_ports") or pattern_details.get("unique_dst_ports")

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "flow_count": flow_count,
        "unique_dst_ports": unique_dst_ports,
    }


def _atlas_flood_evidence_v43(data):
    dst_ip = data.get("dst_ip") or "неизвестная цель"
    dst_port = data.get("dst_port")
    protocol = _atlas_proto_v43(data.get("protocol"))

    target = str(dst_ip)
    if dst_port not in (None, "", "-"):
        target = f"{target}:{dst_port}"

    flow_count = data.get("flow_count")
    total_items = data.get("total_items")
    unique_src_ips = data.get("unique_src_ips")
    target_share = _atlas_pct_v43(data.get("target_share"))

    parts = []

    if flow_count is not None and total_items is not None:
        parts.append(f"{flow_count} из {total_items} flow-потоков")
    elif flow_count is not None:
        parts.append(f"{flow_count} flow-потоков")

    if unique_src_ips is not None:
        parts.append(f"{unique_src_ips} уникальных source IP")

    if target_share:
        parts.append(f"доля цели {target_share}")

    if not parts:
        return f"Зафиксирован входящий flood на {target} / {protocol}."

    return f"Зафиксирован входящий flood на {target} / {protocol}: " + "; ".join(parts) + "."


def _atlas_scan_evidence_v43(data):
    src_ip = data.get("src_ip") or "неизвестный источник"
    dst_ip = data.get("dst_ip") or "неизвестная цель"
    protocol = _atlas_proto_v43(data.get("protocol"))
    flow_count = data.get("flow_count")
    unique_dst_ports = data.get("unique_dst_ports")

    if unique_dst_ports is not None and flow_count is not None:
        return (
            f"Зафиксировано сканирование: источник {src_ip} обращался к {dst_ip} "
            f"по {unique_dst_ports} портам в {flow_count} flow-потоках / {protocol}."
        )

    if flow_count is not None:
        return (
            f"Зафиксирована scan/recon-активность: источник {src_ip} обращался к {dst_ip}; "
            f"flow-потоки: {flow_count} / {protocol}."
        )

    return f"Зафиксирована scan/recon-активность: источник {src_ip}, цель {dst_ip}."


def _atlas_action_v43(verdict, is_flood, is_scan):
    verdict_l = str(verdict or "").lower()

    if is_flood and "ddos" in verdict_l:
        return (
            "Проверить перегрузку сервиса, PPS/flow rate, rate limiting и firewall/upstream filtering. "
            "Не блокировать один IP без PCAP/Wireshark-валидации: возможны spoofed/random-source источники."
        )

    if is_flood:
        return (
            "Проверить количество соединений, логи сервиса, лимиты подключений и доступность целевого порта. "
            "Если источник подтверждён как нелегитимный — ограничить его на firewall/WAF или на уровне сервиса."
        )

    if is_scan:
        return (
            "Проверить, является ли сканирование разрешённым. Если активность несанкционированная — "
            "ограничить источник и проверить открытые сервисы цели."
        )

    return (
        "Сопоставить evidence с PCAP/Wireshark, firewall-логами, DNS/web-логами "
        "и журналами целевого хоста."
    )



def _atlas_header_v44(notification_type):
    if notification_type == "escalation":
        return "🚨 ATLAS-Gen SOC Escalation"
    if notification_type == "cooldown_update":
        return "⚠️ ATLAS-Gen SOC Update"
    return "🚨 ATLAS-Gen SOC Alert"


def _atlas_append_technical_binding_v44(lines, *, incident_id, session_id, alert_id=None):
    lines.extend(["", "Техническая привязка:"])
    if incident_id:
        lines.append(f"- Incident ID: {incident_id}")
    if session_id:
        lines.append(f"- Session ID: {session_id}")
    if alert_id:
        lines.append(f"- Alert ID: {alert_id}")


def _atlas_source_label_flood_v44(verdict, unique_src_ips, source_ip):
    unique_src_count = _atlas_int_v43(unique_src_ips, default=None)
    source_ip = str(source_ip or "").strip()

    if unique_src_count is not None and unique_src_count > 1:
        return "множественные источники"

    if unique_src_count == 1:
        if source_ip and source_ip not in {"-", "—", "unknown", "не определён", "не определена"}:
            return source_ip
        return "1 уникальный источник, IP не извлечён"

    if "ddos" in str(verdict or "").lower():
        return "множественные источники"

    return "не определён"

def _atlas_build_message_v43(
    self,
    *,
    notification_type,
    session_id,
    alert,
    incident,
    window,
    rollups=None,
):
    verdict = str(
        incident.get("dominant_verdict")
        or incident.get("dominant_attack_class_for_mitre")
        or alert.get("final_file_verdict")
        or alert.get("attack_class_for_mitre")
        or "unknown"
    )

    severity_raw = str(incident.get("severity") or alert.get("severity") or "unknown")
    severity_ru = _atlas_ru_severity_v43(severity_raw)
    attack_ru = _atlas_ru_attack_v43(verdict)

    incident_id = str(incident.get("incident_id") or "")
    alert_id = str(alert.get("alert_id") or "")
    target_key = str(incident.get("target_key") or alert.get("target_key") or "")
    status_ru = _atlas_ru_status_v43(incident.get("status") or alert.get("status"))

    evidence = _atlas_safe_dict_v43(alert.get("evidence"))
    is_recon = _atlas_is_recon_v43(verdict, target_key, evidence)
    technique = _atlas_technique_text_v43(alert, incident, verdict)

    is_flood = _atlas_is_flood_v43(verdict, target_key, evidence)
    is_scan = (not is_flood) and _atlas_is_scan_v43(verdict, target_key, evidence)

    lines = [
        _atlas_header_v44(notification_type),
        "",
        f"Тип: {attack_ru}",
        f"Критичность: {severity_ru}",
    ]
    if status_ru:
        lines.append(f"Статус: {status_ru}")

    if is_flood:
        data = _atlas_extract_flood_data_v43(evidence, window)

        dst_ip = data.get("dst_ip")
        dst_port = data.get("dst_port")
        protocol = data.get("protocol")
        flow_count = data.get("flow_count")
        total_items = data.get("total_items")
        unique_src_ips = data.get("unique_src_ips")
        target_share = _atlas_pct_v43(data.get("target_share"))
        pattern_label = _atlas_flood_pattern_v43(unique_src_ips)
        source_ip = data.get("src_ip")
        proto_label = _atlas_proto_v43(protocol)
        target = ""

        if dst_ip and dst_port not in (None, "", "-"):
            target = f"{dst_ip}:{dst_port}/{proto_label}"
        elif dst_ip:
            target = str(dst_ip)

        source_label = _atlas_source_label_flood_v44(verdict, unique_src_ips, source_ip)

        lines.extend([
            "",
            f"Цель: {target or 'не определена'}",
            f"Источник: {source_label}",
        ])
        if technique:
            lines.append(f"MITRE: {technique}")

        facts = []

        if flow_count is not None and total_items is not None:
            facts.append(f"Flow-потоки в incident/window: {flow_count} из {total_items}.")
        elif flow_count is not None:
            facts.append(f"Flow-потоки в incident/window: {flow_count}.")

        if unique_src_ips is not None:
            facts.append(f"Уникальных source IP: {unique_src_ips}.")

        facts.append(f"Паттерн источников: {pattern_label}.")

        if target_share:
            facts.append(f"Доля цели в incident/window: {target_share}.")

        evidence_text = _atlas_flood_evidence_v43(data)
        facts.append(evidence_text)

    elif is_scan:
        data = _atlas_extract_scan_data_v43(evidence, window)
        source_label = str(data.get("src_ip") or "не определён")
        target_label = str(data.get("dst_ip") or _atlas_human_target_key_v43(target_key) or "не определена")
        proto = _atlas_proto_v43(data.get("protocol")) if data.get("protocol") not in (None, "", "-") else ""

        if source_label != "не определён" and target_label != "не определена":
            direction = f"{source_label} → {target_label}"
            if proto:
                direction = f"{direction} / {proto}"
            lines.extend(["", f"Направление: {direction}"])
        else:
            lines.extend([
                "",
                f"Цель: {target_label}{('/' + proto) if proto else ''}",
                f"Источник: {source_label}",
            ])

        if technique:
            lines.append(f"MITRE: {technique}")

        facts = []
        if data.get("unique_dst_ports") is not None:
            facts.append(f"Целевых портов: {data.get('unique_dst_ports')}.")
        if data.get("flow_count") is not None:
            facts.append(f"Flow-потоки: {data.get('flow_count')}.")

        evidence_text = _atlas_recon_evidence_v43(data) if is_recon else _atlas_scan_evidence_v43(data)
        facts.append(evidence_text)

    else:
        flow_count = window.get("model_ready_flow_count") or window.get("flow_count_extracted")
        target_label = _atlas_human_target_key_v43(target_key)
        lines.extend([
            "",
            f"Цель: {target_label or 'не определена'}",
            "Источник: не определён",
        ])
        if technique:
            lines.append(f"MITRE: {technique}")

        evidence_text = str(
            incident.get("summary")
            or alert.get("summary")
            or "Подозрительная активность зафиксирована в обработанном traffic window."
        )
        facts = []
        if flow_count is not None:
            facts.append(f"Flow-потоки: {flow_count}.")
        facts.append(evidence_text)

    action = _atlas_action_v43(verdict, is_flood, is_scan)
    if is_recon:
        action = "Проверить источник разведки, глубину сканирования, затронутые порты/сервисы и наличие последующих попыток эксплуатации."

    lines.extend(["", "Ключевые признаки:"])
    for fact in facts[:4]:
        if fact:
            lines.append(f"- {fact}")

    lines.extend(["", "Рекомендация:", action])

    _atlas_append_technical_binding_v44(
        lines,
        incident_id=incident_id,
        session_id=session_id,
        alert_id=alert_id,
    )

    return "\n".join(str(x) for x in lines if x is not None)


def _atlas_send_test_message_v43(self):
    message = "ATLAS-Gen test notification: Telegram SOC channel is configured."
    result = self.telegram.send_message(message)
    result["telegram_config"] = self.telegram.status()
    return result


LiveNotificationService._build_message = _atlas_build_message_v43
LiveNotificationService.send_test_message = _atlas_send_test_message_v43
# === SOC PHASE 4.3 FINAL TELEGRAM FORMATTER END ===


# === ATLAS-GEN AUTH TELEGRAM POLISH PATCH2 START ===
# Presentation-only patch:
# - does not change detection;
# - does not change retention;
# - does not change Telegram transport;
# - formats auth:ssh alerts/incidents in Russian SOC style.

_atlas_auth_p2_prev_target_label = LiveNotificationService._target_label
_atlas_auth_p2_prev_build_message = LiveNotificationService._build_message


def _atlas_auth_p2_safe_str(value, default="—"):
    text = str(value if value is not None else "").strip()
    return text if text else default


def _atlas_auth_p2_severity_ru(value):
    text = str(value or "").strip().lower()
    mapping = {
        "critical": "Критическая",
        "high": "Высокая",
        "medium": "Средняя",
        "low": "Низкая",
        "info": "Информационная",
        "критический": "Критическая",
        "высокий": "Высокая",
        "средний": "Средняя",
        "низкий": "Низкая",
        "критическая": "Критическая",
        "высокая": "Высокая",
        "средняя": "Средняя",
        "низкая": "Низкая",
    }
    return mapping.get(text, str(value or "не определена"))


def _atlas_auth_p2_parse_auth_target_key(target_key):
    text = str(target_key or "").strip()
    if not text.startswith("auth:ssh:"):
        return {}

    rest = text[len("auth:ssh:"):]
    # format: src->dst:port:proto
    try:
        src, right = rest.split("->", 1)
        parts = right.rsplit(":", 2)
        if len(parts) == 3:
            dst, port, proto = parts
        else:
            dst, port, proto = right, "22", "6"

        return {
            "service": "SSH",
            "src_ip": src.strip(),
            "dst_ip": dst.strip(),
            "dst_port": port.strip() or "22",
            "protocol": proto.strip() or "6",
        }
    except Exception:
        return {
            "service": "SSH",
            "raw": text,
        }


def _atlas_auth_p2_is_auth_event(alert, incident):
    alert = alert if isinstance(alert, dict) else {}
    incident = incident if isinstance(incident, dict) else {}

    target_key = str(incident.get("target_key") or alert.get("target_key") or "")
    if target_key.startswith("auth:ssh:"):
        return True

    values = [
        incident.get("dominant_verdict"),
        incident.get("dominant_attack_class_for_mitre"),
        alert.get("final_file_verdict"),
        alert.get("attack_class_for_mitre"),
        alert.get("title"),
        alert.get("summary"),
        incident.get("title"),
        incident.get("summary"),
        incident.get("current_technique_id"),
        alert.get("current_technique_id"),
    ]

    joined = " ".join(str(v or "") for v in values).lower()
    return (
        "t1110" in joined
        or "brute force" in joined
        or "bruteforce" in joined
        or "password" in joined
        or "password-guessing" in joined
        or "credential" in joined
    )


def _atlas_auth_p2_verdict(alert, incident):
    alert = alert if isinstance(alert, dict) else {}
    incident = incident if isinstance(incident, dict) else {}

    raw = str(
        incident.get("dominant_verdict")
        or incident.get("dominant_attack_class_for_mitre")
        or alert.get("final_file_verdict")
        or alert.get("attack_class_for_mitre")
        or ""
    ).strip()

    low = raw.lower()
    if "brute" in low:
        return "Brute Force SSH"

    if "password" in low:
        return "Подбор пароля SSH"

    title_summary = " ".join([
        str(alert.get("title") or ""),
        str(alert.get("summary") or ""),
        str(incident.get("title") or ""),
        str(incident.get("summary") or ""),
    ]).lower()

    if "brute" in title_summary:
        return "Brute Force SSH"

    if "password" in title_summary or "guessing" in title_summary:
        return "Подбор пароля SSH"

    return "Подбор учётных данных SSH"


def _atlas_auth_p2_extract_counts(alert, incident):
    import re

    text = " ".join([
        str(alert.get("summary") or ""),
        str(incident.get("summary") or ""),
    ])

    result = {}

    m = re.search(r"flows\s*=\s*(\d+)", text, flags=re.IGNORECASE)
    if m:
        result["flow_count"] = m.group(1)

    m = re.search(r"unique_src_ports\s*=\s*(\d+)", text, flags=re.IGNORECASE)
    if m:
        result["unique_src_ports"] = m.group(1)

    m = re.search(r"avg_duration_ms\s*=\s*([0-9.]+)", text, flags=re.IGNORECASE)
    if m:
        result["avg_duration_ms"] = m.group(1).rstrip(".")

    # Fallback from evidence dict if available.
    evidence = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
    details = (
        evidence.get("auth_attack_details")
        or evidence.get("attack_pattern_details")
        or {}
    )
    if isinstance(details, dict):
        result.setdefault("flow_count", details.get("flow_count"))
        result.setdefault("unique_src_ports", details.get("unique_src_ports"))
        result.setdefault("avg_duration_ms", details.get("avg_duration_ms"))

    return result


def _atlas_auth_p2_target_label(self, target_key):
    parsed = _atlas_auth_p2_parse_auth_target_key(target_key)
    if parsed:
        src = _atlas_auth_p2_safe_str(parsed.get("src_ip"))
        dst = _atlas_auth_p2_safe_str(parsed.get("dst_ip"))
        port = _atlas_auth_p2_safe_str(parsed.get("dst_port"), "22")
        return f"SSH-аутентификация: {src} → {dst}:{port}/TCP"

    return _atlas_auth_p2_prev_target_label(self, target_key)


def _atlas_auth_p2_build_message(
    self,
    *,
    notification_type,
    session_id,
    alert,
    incident,
    window,
    rollups=None,
):
    alert = alert if isinstance(alert, dict) else {}
    incident = incident if isinstance(incident, dict) else {}
    window = window if isinstance(window, dict) else {}

    if not _atlas_auth_p2_is_auth_event(alert, incident):
        return _atlas_auth_p2_prev_build_message(
            self,
            notification_type=notification_type,
            session_id=session_id,
            alert=alert,
            incident=incident,
            window=window,
            rollups=rollups or [],
        )

    incident_id = str(incident.get("incident_id") or "")
    alert_id = str(alert.get("alert_id") or "")
    target_key = str(incident.get("target_key") or alert.get("target_key") or "")
    severity = _atlas_auth_p2_severity_ru(incident.get("severity") or alert.get("severity"))

    parsed = _atlas_auth_p2_parse_auth_target_key(target_key)
    counts = _atlas_auth_p2_extract_counts(alert, incident)
    verdict_ru = _atlas_auth_p2_verdict(alert, incident)
    technique = _atlas_technique_text_v43(alert, incident, verdict_ru)
    status_ru = _atlas_ru_status_v43(incident.get("status") or alert.get("status"))

    src = _atlas_auth_p2_safe_str(parsed.get("src_ip"))
    dst = _atlas_auth_p2_safe_str(parsed.get("dst_ip"))
    port = _atlas_auth_p2_safe_str(parsed.get("dst_port"), "22")
    proto = "TCP"

    flow_count = counts.get("flow_count")
    unique_src_ports = counts.get("unique_src_ports")
    avg_duration = counts.get("avg_duration_ms")

    if "Brute Force" in verdict_ru:
        evidence_ru = (
            "Зафиксирована плотная серия коротких SSH-подключений от одного источника "
            "к одному сервису аутентификации. Паттерн соответствует перебору учётных данных."
        )
        action_ru = (
            "Проверить журналы SSH/OpenSSH на целевом хосте, количество неуспешных входов, "
            "целевую учётную запись по SSH/auth logs, источник подключения и при необходимости ограничить "
            "частоту входа или временно ограничить источник при подтверждении нелегитимности."
        )
    else:
        evidence_ru = (
            "Зафиксированы повторные короткие SSH-подключения к сервису аутентификации. "
            "Паттерн соответствует подбору пароля с меньшей интенсивностью."
        )
        action_ru = (
            "Сопоставить PCAP с журналами SSH/OpenSSH, проверить успешность входа, целевую учётную запись "
            "и источник попыток. При неподтверждённой легитимности усилить ограничения на вход."
        )

    lines = [
        _atlas_header_v44(notification_type),
        "",
        f"Тип: {verdict_ru}",
        f"Критичность: {severity}",
    ]
    if status_ru:
        lines.append(f"Статус: {status_ru}")
    lines.extend([
        "",
        f"Цель: {dst}:{port}/{proto}",
        f"Источник: {src}",
    ])
    if technique:
        lines.append(f"MITRE: {technique}")

    facts = [evidence_ru]

    if flow_count not in [None, "", "—"]:
        facts.append(f"SSH-попыток / flow-потоков: {flow_count}.")
    if unique_src_ports not in [None, "", "—"]:
        facts.append(f"Уникальных исходных портов: {unique_src_ports}.")
    if avg_duration not in [None, "", "—"]:
        facts.append(f"Средняя длительность flow: {avg_duration} мс.")

    lines.extend(["", "Ключевые признаки:"])
    for fact in facts[:4]:
        if fact:
            lines.append(f"- {fact}")

    lines.extend(["", "Рекомендация:", action_ru])

    _atlas_append_technical_binding_v44(
        lines,
        incident_id=incident_id,
        session_id=session_id,
        alert_id=alert_id,
    )

    return "\n".join(lines)


LiveNotificationService._target_label = _atlas_auth_p2_target_label
LiveNotificationService._build_message = _atlas_auth_p2_build_message


# === ATLAS-GEN BOT PHASE 1C TELEGRAM FORMATTER START ===
_atlas_bot_p1c_prev_target_label = LiveNotificationService._target_label
_atlas_bot_p1c_prev_build_message = LiveNotificationService._build_message


def _atlas_bot_p1c_safe_text(value, default="—"):
    text = str(value if value is not None else "").strip()
    return text if text else default


def _atlas_bot_p1c_ports(value):
    raw_values = value if isinstance(value, list) else [value]
    ports = set()
    for item in raw_values:
        try:
            port = int(float(item))
        except Exception:
            continue
        if 0 < port <= 65535:
            ports.add(port)
    return sorted(ports)


def _atlas_bot_p1c_evidence(alert, incident):
    alert = alert if isinstance(alert, dict) else {}
    incident = incident if isinstance(incident, dict) else {}

    evidence = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
    latest = {}
    incident_evidence = incident.get("evidence") if isinstance(incident.get("evidence"), dict) else {}
    if isinstance(incident_evidence.get("latest_evidence"), dict):
        latest = incident_evidence.get("latest_evidence") or {}

    if str(evidence.get("pattern_type") or "") == "confirmed_bot_like_beaconing":
        return evidence
    if str(latest.get("pattern_type") or "") == "confirmed_bot_like_beaconing":
        return latest
    return evidence


def _atlas_bot_p1c_parse_target_key(target_key):
    text = str(target_key or "").strip()
    match = __import__("re").match(
        r"^bot_like:(?P<src>[^-]+)->(?P<dst>[^:]+):tcp:(?P<ports>.+)$",
        text,
        __import__("re").IGNORECASE,
    )
    if not match:
        return {}
    return {
        "src_ip": match.group("src").strip(),
        "dst_ip": match.group("dst").strip(),
        "protocol": "TCP",
        "dst_ports": _atlas_bot_p1c_ports(match.group("ports").split(",")),
    }


def _atlas_bot_p1c_is_event(alert, incident):
    alert = alert if isinstance(alert, dict) else {}
    incident = incident if isinstance(incident, dict) else {}
    target_key = str(incident.get("target_key") or alert.get("target_key") or "")
    evidence = _atlas_bot_p1c_evidence(alert, incident)

    if target_key.startswith("bot_like:"):
        return True
    if (
        str(evidence.get("pattern_type") or "") == "confirmed_bot_like_beaconing"
        and str(evidence.get("detection_stage") or "").lower() == "confirmed"
    ):
        return True

    values = [
        alert.get("title"),
        alert.get("summary"),
        alert.get("final_file_verdict"),
        alert.get("attack_class_for_mitre"),
        incident.get("title"),
        incident.get("summary"),
        incident.get("dominant_verdict"),
        incident.get("dominant_attack_class_for_mitre"),
    ]
    joined = " ".join(str(v or "") for v in values).lower()
    return "bot-like / c2-like beaconing" in joined


def _atlas_bot_p1c_target_label(self, target_key):
    parsed = _atlas_bot_p1c_parse_target_key(target_key)
    if parsed:
        ports = ", ".join(str(port) for port in parsed.get("dst_ports") or []) or "—"
        return (
            f"Bot-like / C2-like beaconing: {parsed.get('src_ip')} -> "
            f"{parsed.get('dst_ip')} / TCP / ports {ports}"
        )
    return _atlas_bot_p1c_prev_target_label(self, target_key)


def _atlas_bot_p1c_status_label(value):
    raw = str(value or "").strip()
    low = raw.lower()
    if low in {"open", "new", "cooldown"}:
        return "Открыт"
    if low == "closed":
        return "Закрыт"
    if low == "investigating":
        return "В расследовании"
    return _atlas_ru_status_v43(value) or _atlas_bot_p1c_safe_text(value)


def _atlas_bot_p1c_severity_label(value):
    raw = str(value or "").strip().lower()
    if raw == "medium":
        return "Средняя"
    if raw == "high":
        return "Высокая"
    if raw == "low":
        return "Низкая"
    if raw == "critical":
        return "Критическая"
    return _atlas_ru_severity_v43(value)


def _atlas_bot_p1c_build_message(
    self,
    *,
    notification_type,
    session_id,
    alert,
    incident,
    window,
    rollups=None,
):
    alert = alert if isinstance(alert, dict) else {}
    incident = incident if isinstance(incident, dict) else {}
    window = window if isinstance(window, dict) else {}

    if not _atlas_bot_p1c_is_event(alert, incident):
        return _atlas_bot_p1c_prev_build_message(
            self,
            notification_type=notification_type,
            session_id=session_id,
            alert=alert,
            incident=incident,
            window=window,
            rollups=rollups or [],
        )

    incident_id = str(incident.get("incident_id") or "")
    alert_id = str(alert.get("alert_id") or "")
    target_key = str(incident.get("target_key") or alert.get("target_key") or "")
    evidence = _atlas_bot_p1c_evidence(alert, incident)
    parsed = _atlas_bot_p1c_parse_target_key(target_key)

    src_ip = evidence.get("src_ip") or parsed.get("src_ip")
    dst_ip = evidence.get("dst_ip") or parsed.get("dst_ip")
    ports = _atlas_bot_p1c_ports(evidence.get("dst_ports") or parsed.get("dst_ports"))
    ports_text = ", ".join(str(port) for port in ports) if ports else "—"
    direction = f"{_atlas_bot_p1c_safe_text(src_ip)} → {_atlas_bot_p1c_safe_text(dst_ip)} / TCP"

    candidate_windows = _atlas_bot_p1c_safe_text(evidence.get("candidate_windows"))
    total_candidate_flows = _atlas_bot_p1c_safe_text(evidence.get("total_candidate_flows"))
    median_interval = _atlas_bot_p1c_safe_text(evidence.get("median_interval_sec"))
    span_seconds = _atlas_bot_p1c_safe_text(evidence.get("span_seconds"))

    lines = [
        _atlas_header_v44(notification_type),
        "",
        "Тип: Bot-like / C2-like beaconing",
        f"Критичность: {_atlas_bot_p1c_severity_label(incident.get('severity') or alert.get('severity'))}",
        f"Статус: {_atlas_bot_p1c_status_label(incident.get('status') or alert.get('status'))}",
        "",
        f"Направление: {direction}",
        f"Порты: {ports_text}",
        "",
        "Ключевые признаки:",
        "- Повторяющиеся low-volume TCP-соединения между одним источником и одним узлом назначения.",
        f"- Окна-кандидаты: {candidate_windows}; flow-потоки: {total_candidate_flows}.",
        f"- Медианный интервал: {median_interval} сек.; период наблюдения: {span_seconds} сек.",
        "- Это network-flow evidence; оно не является доказательством компрометации хоста.",
        "",
        "Рекомендация:",
        (
            "Проверить процесс-источник, endpoint logs, firewall/proxy logs и легитимность соединения; "
            "изолировать источник только при подтверждении host evidence."
        ),
    ]

    _atlas_append_technical_binding_v44(
        lines,
        incident_id=incident_id,
        session_id=session_id,
        alert_id=alert_id,
    )

    return "\n".join(lines)


LiveNotificationService._target_label = _atlas_bot_p1c_target_label
LiveNotificationService._build_message = _atlas_bot_p1c_build_message
# === ATLAS-GEN BOT PHASE 1C TELEGRAM FORMATTER END ===
