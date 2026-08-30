from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .live_state_store import LiveStateStore


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()




def _atlas_recon_alert_payload_fix(alert_payload: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(alert_payload, dict):
        return alert_payload

    verdict = str(alert_payload.get("final_file_verdict") or "")
    attack_class = str(alert_payload.get("attack_class_for_mitre") or "")
    evidence = alert_payload.get("evidence") if isinstance(alert_payload.get("evidence"), dict) else {}

    patterns = evidence.get("attack_patterns_detected") if isinstance(evidence, dict) else []
    if not isinstance(patterns, list):
        patterns = []

    is_recon = (
        verdict == "Reconnaissance"
        or attack_class == "Reconnaissance"
        or str(evidence.get("scan_like_verdict") or "") == "Reconnaissance"
        or any(
            isinstance(p, dict)
            and (
                str(p.get("verdict") or "") == "Reconnaissance"
                or str(p.get("pattern_type") or "") == "aggressive_reconnaissance"
                or str((p.get("details") or {}).get("scan_depth") or "") == "aggressive_reconnaissance"
            )
            for p in patterns
        )
    )

    if not is_recon:
        return alert_payload

    fixed = dict(alert_payload)

    if not fixed.get("current_technique_id"):
        fixed["current_technique_id"] = "T1595"
    if not fixed.get("current_technique_name"):
        fixed["current_technique_name"] = "Active Scanning"

    if not fixed.get("attack_class_for_mitre"):
        fixed["attack_class_for_mitre"] = "Reconnaissance"

    target_key = str(fixed.get("target_key") or "no-target")
    incident_key = str(fixed.get("incident_key") or "")

    if not incident_key or incident_key.endswith("|no-technique"):
        fixed["incident_key"] = f"Reconnaissance|{target_key}|T1595"

    return fixed


class LiveIncidentService:
    """
    Коррелирует alert'ы в incidents.
    На этом этапе логика простая и deterministic:
    - один incident_key -> один активный incident
    - повторные alert'ы с тем же incident_key обновляют существующий incident
    """

    OPEN_STATUSES = {"open", "investigating", "contained"}

    def __init__(self, store: LiveStateStore) -> None:
        self.store = store

    def _safe_dict(self, value: Any) -> Dict[str, Any]:
        return value if isinstance(value, dict) else {}

    def _safe_list(self, value: Any) -> List[Any]:
        return value if isinstance(value, list) else []

    def _severity_rank(self, severity: str) -> int:
        ranks = {
            "info": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }
        return ranks.get(str(severity or "").lower(), 0)

    def _merge_severity(self, old_severity: str, new_severity: str) -> str:
        if self._severity_rank(new_severity) >= self._severity_rank(old_severity):
            return new_severity
        return old_severity

    def _find_open_incident_by_key(
        self,
        session_id: str,
        incident_key: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        if not incident_key:
            return None

        incidents = self.store.list_incidents(session_id, limit=1000)
        for incident in incidents:
            if not isinstance(incident, dict):
                continue
            if incident.get("status") not in self.OPEN_STATUSES:
                continue
            evidence = self._safe_dict(incident.get("evidence"))
            if evidence.get("incident_key") == incident_key:
                return incident
        return None

    def _build_incident_title(self, alert_payload: Dict[str, Any]) -> str:
        final_verdict = alert_payload.get("final_file_verdict")
        current_technique_name = alert_payload.get("current_technique_name")
        target_key = alert_payload.get("target_key")

        if final_verdict and current_technique_name:
            return f"{final_verdict} / {current_technique_name}"

        if final_verdict and target_key:
            return f"{final_verdict} on {target_key}"

        if final_verdict:
            return f"{final_verdict} incident"

        return str(alert_payload.get("title") or "Live incident")

    def _build_incident_summary(self, alert_payload: Dict[str, Any]) -> str:
        summary = str(alert_payload.get("summary") or "").strip()
        if summary:
            return summary
        verdict = alert_payload.get("final_file_verdict") or "Unknown"
        return f"Correlated live incident for verdict: {verdict}"

    def _build_incident_payload_from_alert(
        self,
        session_id: str,
        alert_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        now = _now_iso()
        alert_payload = _atlas_recon_alert_payload_fix(alert_payload)
        incident_key = alert_payload.get("incident_key")

        return {
            "session_id": session_id,
            "created_at": now,
            "updated_at": now,
            "first_seen_at": now,
            "last_seen_at": now,
            "status": "open",
            "severity": alert_payload.get("severity", "low"),
            "dominant_verdict": alert_payload.get("final_file_verdict"),
            "dominant_attack_class_for_mitre": alert_payload.get("attack_class_for_mitre"),
            "current_technique_id": alert_payload.get("current_technique_id"),
            "current_technique_name": alert_payload.get("current_technique_name"),
            "target_key": alert_payload.get("target_key"),
            "title": self._build_incident_title(alert_payload),
            "summary": self._build_incident_summary(alert_payload),
            "alert_ids": [alert_payload.get("alert_id")] if alert_payload.get("alert_id") else [],
            "window_ids": [alert_payload.get("window_id")] if alert_payload.get("window_id") else [],
            "evidence": {
                "incident_key": incident_key,
                "alerts_count": 1,
                "latest_alert_summary": alert_payload.get("summary"),
                "latest_evidence": alert_payload.get("evidence", {}),
            },
        }

    def _append_unique(self, items: List[Any], value: Any) -> List[Any]:
        if value is None:
            return items
        if value not in items:
            items.append(value)
        return items

    def _bot_like_confirmed_evidence(self, alert_like_payload: Dict[str, Any]) -> Dict[str, Any]:
        alert_like_payload = self._safe_dict(alert_like_payload)
        evidence = self._safe_dict(alert_like_payload.get("evidence"))
        if str(evidence.get("pattern_type") or "") != "confirmed_bot_like_beaconing":
            return {}
        if str(evidence.get("detection_stage") or "").lower() != "confirmed":
            return {}
        return evidence

    def _bot_like_protocol(self, value: Any) -> str:
        text = str(value or "").strip().lower()
        if text in {"tcp", "6", "6.0"}:
            return "tcp"
        try:
            protocol = int(float(text))
        except Exception:
            return ""
        return "tcp" if protocol == 6 else ""

    def _bot_like_ports(self, value: Any) -> List[int]:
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

    def _bot_like_parse_target_key(self, target_key: Any) -> Dict[str, Any]:
        text = str(target_key or "").strip()
        prefix = "bot_like:"
        marker = ":tcp:"
        if not text.lower().startswith(prefix) or marker not in text.lower():
            return {}
        try:
            body = text[len(prefix):]
            src_ip, rest = body.split("->", 1)
            dst_ip, ports_text = rest.rsplit(marker, 1)
        except ValueError:
            return {}
        return {
            "src_ip": src_ip.strip(),
            "dst_ip": dst_ip.strip(),
            "protocol": "tcp",
            "dst_ports": self._bot_like_ports(str(ports_text).split(",")),
        }

    def _bot_like_group_from_payload(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        payload = self._safe_dict(payload)
        evidence = self._safe_dict(payload.get("evidence"))
        latest = self._safe_dict(evidence.get("latest_evidence"))

        if str(latest.get("pattern_type") or "") == "confirmed_bot_like_beaconing":
            source = latest
        elif str(evidence.get("pattern_type") or "") == "confirmed_bot_like_beaconing":
            source = evidence
        else:
            source = {}

        parsed = self._bot_like_parse_target_key(
            payload.get("target_key")
            or source.get("target_key")
            or evidence.get("target_key")
        )
        pattern_type = str(source.get("pattern_type") or "").strip()
        detection_stage = str(source.get("detection_stage") or "").strip().lower()
        is_bot_like = bool(
            pattern_type == "confirmed_bot_like_beaconing"
            or str(payload.get("target_key") or "").startswith("bot_like:")
            or str(payload.get("dominant_attack_class_for_mitre") or "") == "Bot"
            or str(payload.get("attack_class_for_mitre") or "") == "Bot"
            or "bot-like / c2-like beaconing" in str(
                payload.get("dominant_verdict") or payload.get("title") or ""
            ).lower()
        )

        return {
            "is_bot_like": is_bot_like,
            "pattern_type": pattern_type,
            "detection_stage": detection_stage,
            "src_ip": str(source.get("src_ip") or payload.get("src_ip") or parsed.get("src_ip") or "").strip(),
            "dst_ip": str(source.get("dst_ip") or payload.get("dst_ip") or parsed.get("dst_ip") or "").strip(),
            "protocol": self._bot_like_protocol(
                source.get("protocol")
                or payload.get("protocol")
                or parsed.get("protocol")
            ),
            "dst_ports": self._bot_like_ports(
                source.get("dst_ports")
                or payload.get("dst_ports")
                or parsed.get("dst_ports")
            ),
        }

    def _bot_like_groups_match(self, expected: Dict[str, Any], incident: Dict[str, Any]) -> bool:
        current = self._bot_like_group_from_payload(incident)
        if not current.get("is_bot_like"):
            return False

        if current.get("pattern_type") and current.get("pattern_type") != "confirmed_bot_like_beaconing":
            return False
        if current.get("detection_stage") and current.get("detection_stage") != "confirmed":
            return False

        if not expected.get("src_ip") or not expected.get("dst_ip"):
            return False
        if expected.get("src_ip") != current.get("src_ip"):
            return False
        if expected.get("dst_ip") != current.get("dst_ip"):
            return False

        if expected.get("protocol") and current.get("protocol") and expected.get("protocol") != current.get("protocol"):
            return False

        expected_ports = set(expected.get("dst_ports") or [])
        current_ports = set(current.get("dst_ports") or [])
        if expected_ports and current_ports and not expected_ports.intersection(current_ports):
            return False

        return True

    def _find_open_bot_like_incident(
        self,
        session_id: str,
        alert_like_payload: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        expected = self._bot_like_group_from_payload(alert_like_payload)
        if not expected.get("src_ip") or not expected.get("dst_ip"):
            return None

        incident_key = alert_like_payload.get("incident_key")
        existing = self._find_open_incident_by_key(session_id, incident_key)
        if existing is not None and self._bot_like_groups_match(expected, existing):
            return existing

        incidents = self.store.list_incidents(session_id, limit=1000)
        for incident in incidents:
            if not isinstance(incident, dict):
                continue
            if incident.get("status") not in self.OPEN_STATUSES:
                continue
            if self._bot_like_groups_match(expected, incident):
                return incident
        return None

    def refresh_bot_like_incident_evidence(
        self,
        session_id: str,
        alert_like_payload: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Refresh an existing Bot-like incident from a later confirmed pattern.

        This is intentionally not an upsert: no incident, alert, notification, or
        Telegram side effect is created when no matching incident already exists.
        """
        alert_like_payload = self._safe_dict(alert_like_payload)
        evidence_update = self._bot_like_confirmed_evidence(alert_like_payload)
        if not evidence_update:
            return None

        existing = self._find_open_bot_like_incident(session_id, alert_like_payload)
        if existing is None:
            return None

        now = _now_iso()
        current_evidence = self._safe_dict(existing.get("evidence"))
        current_window_ids = list(existing.get("window_ids") or [])

        for window_id in self._safe_list(evidence_update.get("evidence_window_ids")):
            current_window_ids = self._append_unique(current_window_ids, window_id)
        current_window_ids = self._append_unique(current_window_ids, alert_like_payload.get("window_id"))

        detected_attack_types = list(existing.get("detected_attack_types") or [])
        detected_attack_types = self._append_unique(detected_attack_types, "Bot")

        merged_severity = self._merge_severity(
            str(existing.get("severity") or "low"),
            str(alert_like_payload.get("severity") or "medium"),
        )

        incident_key = current_evidence.get("incident_key") or alert_like_payload.get("incident_key")
        patch = {
            "updated_at": now,
            "last_seen_at": now,
            "severity": merged_severity,
            "dominant_verdict": alert_like_payload.get("final_file_verdict") or existing.get("dominant_verdict"),
            "dominant_attack_class_for_mitre": (
                alert_like_payload.get("attack_class_for_mitre")
                or existing.get("dominant_attack_class_for_mitre")
                or "Bot"
            ),
            "summary": alert_like_payload.get("summary") or existing.get("summary"),
            "window_ids": current_window_ids,
            "detected_attack_types": detected_attack_types,
            "evidence": {
                **current_evidence,
                "incident_key": incident_key,
                "latest_alert_summary": alert_like_payload.get("summary"),
                # Keep evidence_chunk_paths inside latest_evidence; ZIP inclusion is a later phase.
                "latest_evidence": dict(evidence_update),
                "bot_like_rollup_refreshed_at": now,
            },
        }

        self.store.update_incident(existing["incident_id"], patch)
        updated = self.store.get_incident(existing["incident_id"])
        return updated if updated is not None else existing

    def upsert_incident_from_alert(
        self,
        session_id: str,
        alert_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        alert_payload = _atlas_recon_alert_payload_fix(alert_payload)
        incident_key = alert_payload.get("incident_key")
        existing = self._find_open_incident_by_key(session_id, incident_key)

        if existing is None:
            incident_payload = self._build_incident_payload_from_alert(session_id, alert_payload)
            return self.store.add_incident(session_id, incident_payload)

        current_alert_ids = list(existing.get("alert_ids") or [])
        current_window_ids = list(existing.get("window_ids") or [])
        evidence = self._safe_dict(existing.get("evidence"))

        current_alert_ids = self._append_unique(current_alert_ids, alert_payload.get("alert_id"))
        current_window_ids = self._append_unique(current_window_ids, alert_payload.get("window_id"))

        old_severity = str(existing.get("severity") or "low")
        new_severity = str(alert_payload.get("severity") or "low")
        merged_severity = self._merge_severity(old_severity, new_severity)

        alerts_count = int(evidence.get("alerts_count", 1) or 1) + 1

        patch = {
            "updated_at": _now_iso(),
            "last_seen_at": _now_iso(),
            "severity": merged_severity,
            "dominant_verdict": alert_payload.get("final_file_verdict") or existing.get("dominant_verdict"),
            "dominant_attack_class_for_mitre": (
                alert_payload.get("attack_class_for_mitre")
                or existing.get("dominant_attack_class_for_mitre")
            ),
            "current_technique_id": (
                alert_payload.get("current_technique_id")
                or existing.get("current_technique_id")
            ),
            "current_technique_name": (
                alert_payload.get("current_technique_name")
                or existing.get("current_technique_name")
            ),
            "target_key": alert_payload.get("target_key") or existing.get("target_key"),
            "title": existing.get("title") or self._build_incident_title(alert_payload),
            "summary": alert_payload.get("summary") or existing.get("summary"),
            "alert_ids": current_alert_ids,
            "window_ids": current_window_ids,
            "evidence": {
                **evidence,
                "incident_key": incident_key,
                "alerts_count": alerts_count,
                "latest_alert_summary": alert_payload.get("summary"),
                "latest_evidence": alert_payload.get("evidence", {}),
            },
        }

        self.store.update_incident(existing["incident_id"], patch)
        updated = self.store.get_incident(existing["incident_id"])
        return updated if updated is not None else existing

    def set_incident_status(
        self,
        incident_id: str,
        status: str,
    ) -> Optional[Dict[str, Any]]:
        incident = self.store.get_incident(incident_id)
        if incident is None:
            return None

        self.store.update_incident_status(incident_id, status)
        return self.store.get_incident(incident_id)

    def summarize_open_incidents(
        self,
        session_id: str,
    ) -> Dict[str, Any]:
        incidents = self.store.list_incidents(session_id, limit=1000)

        open_items = [
            item for item in incidents
            if isinstance(item, dict) and item.get("status") in self.OPEN_STATUSES
        ]

        severity_distribution: Dict[str, int] = {}
        dominant_verdict_distribution: Dict[str, int] = {}

        for item in open_items:
            sev = str(item.get("severity") or "unknown")
            severity_distribution[sev] = severity_distribution.get(sev, 0) + 1

            verdict = str(item.get("dominant_verdict") or "unknown")
            dominant_verdict_distribution[verdict] = dominant_verdict_distribution.get(verdict, 0) + 1

        dominant_verdict = None
        if dominant_verdict_distribution:
            dominant_verdict = max(
                dominant_verdict_distribution.items(),
                key=lambda kv: kv[1],
            )[0]

        return {
            "open_incidents_total": len(open_items),
            "severity_distribution": severity_distribution,
            "dominant_verdict_distribution": dominant_verdict_distribution,
            "dominant_verdict": dominant_verdict,
        }
