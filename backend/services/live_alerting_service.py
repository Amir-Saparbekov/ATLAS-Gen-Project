from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class LiveAlertingService:
    """
    Превращает результат анализа одного live-окна в:
    - observation / no-alert
    - alert payload
    - incident key для дальнейшей корреляции

    На этом этапе логика rule-based и быстрая.
    Никакого LLM здесь быть не должно.
    """

    BENIGN_LIKE_VERDICTS = {
        "Benign",
        "Benign-dominant",
        "Benign-dominant with minor suspicious noise",
    }

    ATTACK_SEVERITY = {
        "DDoS": "high",
        "DoS": "high",
        "scanning": "medium",
        "Reconnaissance": "medium",
        "password": "medium",
        "Brute Force": "high",
        "Bot": "medium",
    }

    def _safe_dict(self, value: Any) -> Dict[str, Any]:
        return value if isinstance(value, dict) else {}

    def _safe_list(self, value: Any) -> List[Any]:
        return value if isinstance(value, list) else []
    


    def _extract_risk_level(self, window_payload: Dict[str, Any]) -> str:
        direct = window_payload.get("risk_level")
        if direct:
            return str(direct)

        risk_assessment = self._safe_dict(window_payload.get("risk_assessment"))
        risk = risk_assessment.get("risk_level")
        if risk:
            return str(risk)

        narrative_payload = self._safe_dict(window_payload.get("narrative_payload"))
        narrative_risk = self._safe_dict(narrative_payload.get("risk_assessment"))
        risk = narrative_risk.get("risk_level")
        if risk:
            return str(risk)

        return ""


    def _mixed_suspicious_ratio(self, window_payload: Dict[str, Any]) -> float:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))

        suspicious = int(postprocess.get("final_suspicious_count") or 0)
        total = int(postprocess.get("total_items") or 0)

        if total <= 0:
            return 0.0

        return suspicious / total


    def _has_whole_file_attack_signal(self, window_payload: Dict[str, Any]) -> bool:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))

        return bool(
            postprocess.get("flood_like_verdict")
            or postprocess.get("scan_like_verdict")
        )


    def _extract_target_key(self, window_payload: Dict[str, Any]) -> Optional[str]:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        flood_targets = self._safe_list(postprocess.get("flood_targets_preview"))
        scan_pairs = self._safe_list(postprocess.get("scan_pairs_preview"))
        mitre_context = self._safe_dict(window_payload.get("mitre_context"))
        observed_context = self._safe_dict(mitre_context.get("observed_context"))

        if flood_targets:
            top = self._safe_dict(flood_targets[0])
            dst_ip = top.get("dst_ip")
            dst_port = top.get("dst_port")
            protocol = top.get("protocol")
            return f"flood:{dst_ip}:{dst_port}:{protocol}"

        if scan_pairs:
            top = self._safe_dict(scan_pairs[0])
            src_ip = top.get("src_ip")
            dst_ip = top.get("dst_ip")
            protocol = top.get("protocol")
            return f"scan:{src_ip}:{dst_ip}:{protocol}"

        dst_ip = observed_context.get("dst_ip")
        dst_port = observed_context.get("dst_port")
        protocol = observed_context.get("protocol")
        if dst_ip or dst_port or protocol:
            return f"generic:{dst_ip}:{dst_port}:{protocol}"

        return None

    def _extract_current_technique(self, window_payload: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
        mitre_context = self._safe_dict(window_payload.get("mitre_context"))
        current = self._safe_dict(mitre_context.get("current_technique"))
        technique_id = current.get("short_id") or current.get("id")
        technique_name = current.get("name")
        return (
            str(technique_id) if technique_id else None,
            str(technique_name) if technique_name else None,
        )

    def _extract_top_evidence(self, window_payload: Dict[str, Any]) -> Dict[str, Any]:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        flood_targets = self._safe_list(postprocess.get("flood_targets_preview"))
        scan_pairs = self._safe_list(postprocess.get("scan_pairs_preview"))

        evidence: Dict[str, Any] = {
            "final_file_verdict": postprocess.get("final_file_verdict"),
            "final_file_reason": postprocess.get("final_file_reason"),
            "flood_like_verdict": postprocess.get("flood_like_verdict"),
            "scan_like_verdict": postprocess.get("scan_like_verdict"),
        }

        if flood_targets:
            evidence["top_flood_target"] = self._safe_dict(flood_targets[0])

        if scan_pairs:
            evidence["top_scan_pair"] = self._safe_dict(scan_pairs[0])

        return evidence

    def _derive_severity(self, window_payload: Dict[str, Any]) -> str:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        final_verdict = str(postprocess.get("final_file_verdict") or "")
        risk_level = self._extract_risk_level(window_payload)

        if final_verdict in self.BENIGN_LIKE_VERDICTS:
            return "info"

        if final_verdict in {"DDoS", "DoS"}:
            return "high"

        if final_verdict == "Mixed suspicious traffic":
            if risk_level == "Высокий":
                return "high"
            if risk_level == "Средний":
                return "medium"
            return "low"

        if final_verdict in {"scanning", "Reconnaissance"}:
            return "medium"

        if final_verdict in {"password", "Bot"}:
            return "medium"

        if final_verdict == "Brute Force":
            return "high"

        return self.ATTACK_SEVERITY.get(final_verdict, "low")


    def _derive_category(self, window_payload: Dict[str, Any]) -> str:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        verdict = str(postprocess.get("final_file_verdict") or "")

        if verdict in self.BENIGN_LIKE_VERDICTS:
            return "observation"
        
        if verdict == "Mixed suspicious traffic":
            risk_level = self._extract_risk_level(window_payload)
            if risk_level == "Низкий":
                return "observation"
            return "suspicious_activity"

        if verdict in {"DDoS", "DoS"}:
            return "availability"

        if verdict in {"scanning", "Reconnaissance"}:
            return "reconnaissance"

        if verdict in {"password", "Brute Force"}:
            return "credential_access"

        if verdict == "Bot":
            return "bot_activity"

        return "suspicious_activity"

    def _build_title(self, window_payload: Dict[str, Any], severity: str) -> str:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        verdict = str(postprocess.get("final_file_verdict") or "Unknown")

        if verdict in self.BENIGN_LIKE_VERDICTS:
            return "Residual suspicious noise observation"

        if verdict == "DDoS":
            return "Potential DDoS activity detected"

        if verdict == "DoS":
            return "Potential DoS activity detected"

        if verdict == "scanning":
            return "Potential port scanning detected"

        if verdict == "Reconnaissance":
            return "Potential reconnaissance activity detected"

        if verdict in {"password", "Brute Force"}:
            return "Potential credential attack activity detected"

        if verdict == "Bot":
            return "Potential bot-like activity detected"

        return f"Potential suspicious activity detected ({severity})"

    def _build_summary(self, window_payload: Dict[str, Any]) -> str:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        verdict = str(postprocess.get("final_file_verdict") or "Unknown")
        reason = str(postprocess.get("final_file_reason") or "").strip()

        if verdict in self.BENIGN_LIKE_VERDICTS:
            suspicious_count = postprocess.get("final_suspicious_count")
            total_items = postprocess.get("total_items")
            return (
                f"Окно классифицировано как benign-like. "
                f"Остаточный подозрительный шум: {suspicious_count}/{total_items}."
            )

        if reason:
            return f"{verdict}: {reason}"

        return f"Detected suspicious live window with verdict: {verdict}"

    def _build_incident_key(self, window_payload: Dict[str, Any]) -> str:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        verdict = str(postprocess.get("final_file_verdict") or "unknown")
        target_key = self._extract_target_key(window_payload) or "no-target"

        technique_id, _ = self._extract_current_technique(window_payload)
        technique_id = technique_id or "no-technique"

        return f"{verdict}|{target_key}|{technique_id}"

    def should_create_alert(self, window_payload: Dict[str, Any]) -> bool:
        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        verdict = str(postprocess.get("final_file_verdict") or "")

        if not verdict:
            return False

        if verdict in self.BENIGN_LIKE_VERDICTS:
            return False

        # Mixed suspicious traffic сам по себе еще не инцидент.
        # Если итоговый risk низкий и нет whole-file flood/scan сигнала,
        # это observation, а не alert.
        if verdict == "Mixed suspicious traffic":
            risk_level = self._extract_risk_level(window_payload)
            suspicious_ratio = self._mixed_suspicious_ratio(window_payload)
            has_whole_file_signal = self._has_whole_file_attack_signal(window_payload)

            if not has_whole_file_signal and risk_level == "Низкий":
                return False

            if not has_whole_file_signal and suspicious_ratio < 0.35:
                return False

        return True


    def build_alert_payload(
        self,
        session_id: str,
        window_payload: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        if not self.should_create_alert(window_payload):
            return None

        postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
        mitre_context = self._safe_dict(window_payload.get("mitre_context"))

        severity = self._derive_severity(window_payload)
        category = self._derive_category(window_payload)
        title = self._build_title(window_payload, severity)
        summary = self._build_summary(window_payload)
        target_key = self._extract_target_key(window_payload)
        technique_id, technique_name = self._extract_current_technique(window_payload)

        return {
            "session_id": session_id,
            "window_id": window_payload.get("window_id"),
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "status": "new",
            "severity": severity,
            "category": category,
            "title": title,
            "summary": summary,
            "final_file_verdict": postprocess.get("final_file_verdict"),
            "attack_class_for_mitre": mitre_context.get("attack_class_for_mitre"),
            "current_technique_id": technique_id,
            "current_technique_name": technique_name,
            "target_key": target_key,
            "evidence": self._extract_top_evidence(window_payload),
            "incident_key": self._build_incident_key(window_payload),
        }

    def summarize_recent_alerts(
        self,
        alerts: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        severity_counter = Counter()
        verdict_counter = Counter()

        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            severity_counter[str(alert.get("severity") or "unknown")] += 1
            verdict_counter[str(alert.get("final_file_verdict") or "unknown")] += 1

        dominant_verdict = None
        if verdict_counter:
            dominant_verdict = verdict_counter.most_common(1)[0][0]

        return {
            "alerts_total": len(alerts),
            "severity_distribution": dict(severity_counter),
            "verdict_distribution": dict(verdict_counter),
            "dominant_verdict": dominant_verdict,
        }

# ATLAS-GEN LIVE ALERTING PRODUCT FIX V3
# Method overrides to make alerting consistent with multi-attack windows.


def _live_fix_postprocess(self, window_payload):
    return self._safe_dict(window_payload.get("postprocess_summary"))


def _live_fix_detected_types(self, window_payload):
    postprocess = _live_fix_postprocess(self, window_payload)
    values = postprocess.get("detected_attack_types") or []
    return {str(x) for x in values if x}


def _live_fix_patterns(self, window_payload):
    postprocess = _live_fix_postprocess(self, window_payload)
    patterns = postprocess.get("attack_patterns_detected") or []
    return patterns if isinstance(patterns, list) else []


def _live_fix_extract_target_key(self, window_payload):
    patterns = _live_fix_patterns(self, window_payload)

    # Prefer explicit attack pattern evidence over old top_flood_target.
    for pattern in patterns:
        if not isinstance(pattern, dict):
            continue
        ptype = str(pattern.get("pattern_type") or "")
        details = self._safe_dict(pattern.get("details"))

        if ptype == "inbound_port_scan":
            return f"scan:{details.get('src_ip')}->{details.get('dst_ip')}:{details.get('protocol', 6)}"

        if ptype == "slowloris_like_dos":
            return f"dos:{details.get('dst_ip')}:{details.get('dst_port')}:slowloris"

        if ptype == "single_source_service_pressure":
            return f"dos:{details.get('dst_ip')}:{details.get('dst_port')}:service-pressure"

        if ptype in {"inbound_flood", "outbound_response_fanout"}:
            return f"flood:{details.get('dst_ip') or details.get('src_ip')}:{details.get('dst_port', 0)}:{details.get('protocol', 0)}"

    postprocess = _live_fix_postprocess(self, window_payload)
    scan_pairs = self._safe_list(postprocess.get("scan_pairs_preview"))
    flood_targets = self._safe_list(postprocess.get("flood_targets_preview"))

    verdict = str(postprocess.get("final_file_verdict") or "")
    if verdict in {"scanning", "Reconnaissance"} and scan_pairs:
        top = self._safe_dict(scan_pairs[0])
        return f"scan:{top.get('src_ip')}->{top.get('dst_ip')}:{top.get('protocol')}"

    if flood_targets:
        top = self._safe_dict(flood_targets[0])
        return f"flood:{top.get('dst_ip')}:{top.get('dst_port')}:{top.get('protocol')}"

    return None


def _live_fix_extract_top_evidence(self, window_payload):
    postprocess = _live_fix_postprocess(self, window_payload)
    flood_targets = self._safe_list(postprocess.get("flood_targets_preview"))
    scan_pairs = self._safe_list(postprocess.get("scan_pairs_preview"))

    evidence = {
        "final_file_verdict": postprocess.get("final_file_verdict"),
        "final_file_reason": postprocess.get("final_file_reason"),
        "flood_like_verdict": postprocess.get("flood_like_verdict"),
        "scan_like_verdict": postprocess.get("scan_like_verdict"),
        "primary_attack_verdict": postprocess.get("primary_attack_verdict"),
        "multi_attack_detected": bool(postprocess.get("multi_attack_detected") or False),
        "detected_attack_types": postprocess.get("detected_attack_types") or [],
        "attack_patterns_detected": postprocess.get("attack_patterns_detected") or [],
    }

    if flood_targets:
        evidence["top_flood_target"] = self._safe_dict(flood_targets[0])

    if scan_pairs:
        evidence["top_scan_pair"] = self._safe_dict(scan_pairs[0])

    return evidence


def _live_fix_derive_severity(self, window_payload):
    postprocess = _live_fix_postprocess(self, window_payload)
    verdict = str(postprocess.get("final_file_verdict") or "")
    detected_types = _live_fix_detected_types(self, window_payload)

    if bool(postprocess.get("multi_attack_detected") or False):
        return "high"
    if "DDoS" in detected_types or "DoS" in detected_types:
        return "high"
    if verdict in {"DDoS", "DoS", "Mixed attack-like traffic"}:
        return "high"
    if "scanning" in detected_types or "Reconnaissance" in detected_types:
        return "medium"
    if verdict in {"scanning", "Reconnaissance"}:
        return "medium"
    if verdict in self.BENIGN_LIKE_VERDICTS:
        return "info"
    return self.ATTACK_SEVERITY.get(verdict, "low")


def _live_fix_derive_category(self, window_payload):
    postprocess = _live_fix_postprocess(self, window_payload)
    verdict = str(postprocess.get("final_file_verdict") or "")
    detected_types = _live_fix_detected_types(self, window_payload)

    if bool(postprocess.get("multi_attack_detected") or False):
        return "multi_attack"
    if "DDoS" in detected_types or "DoS" in detected_types or verdict in {"DDoS", "DoS", "Mixed attack-like traffic"}:
        return "availability"
    if "scanning" in detected_types or "Reconnaissance" in detected_types or verdict in {"scanning", "Reconnaissance"}:
        return "reconnaissance"
    if verdict in self.BENIGN_LIKE_VERDICTS:
        return "observation"
    return "suspicious_activity"


def _live_fix_build_title(self, window_payload, severity):
    postprocess = _live_fix_postprocess(self, window_payload)
    verdict = str(postprocess.get("final_file_verdict") or "Unknown")
    detected_types = sorted(_live_fix_detected_types(self, window_payload))

    if bool(postprocess.get("multi_attack_detected") or False):
        return "Potential multi-attack activity detected"
    if verdict == "Mixed attack-like traffic":
        return "Potential mixed attack-like traffic detected"
    if "DDoS" in detected_types or verdict == "DDoS":
        return "Potential DDoS activity detected"
    if "DoS" in detected_types or verdict == "DoS":
        return "Potential DoS activity detected"
    if "scanning" in detected_types or verdict == "scanning":
        return "Potential port scanning detected"
    if verdict in self.BENIGN_LIKE_VERDICTS:
        return "Residual suspicious noise observation"
    return f"Potential suspicious activity detected ({severity})"


def _live_fix_should_create_alert(self, window_payload):
    postprocess = _live_fix_postprocess(self, window_payload)
    verdict = str(postprocess.get("final_file_verdict") or "")
    total = int(postprocess.get("total_items") or 0)
    detected_types = _live_fix_detected_types(self, window_payload)
    patterns = _live_fix_patterns(self, window_payload)

    if not verdict:
        return False
    if verdict in self.BENIGN_LIKE_VERDICTS and not patterns:
        return False

    # Low-volume windows are observations unless a whole-window attack pattern exists.
    if total < 20 and not patterns:
        return False

    if bool(postprocess.get("multi_attack_detected") or False):
        return True
    if detected_types.intersection({"DDoS", "DoS", "scanning", "Reconnaissance", "Brute Force"}):
        return True
    if patterns:
        return True

    if verdict == "Mixed suspicious traffic":
        risk_level = self._extract_risk_level(window_payload)
        suspicious_ratio = self._mixed_suspicious_ratio(window_payload)
        has_whole_file_signal = self._has_whole_file_attack_signal(window_payload)
        if not has_whole_file_signal and risk_level == "Низкий":
            return False
        if not has_whole_file_signal and suspicious_ratio < 0.35:
            return False

    return verdict not in self.BENIGN_LIKE_VERDICTS


LiveAlertingService._extract_target_key = _live_fix_extract_target_key
LiveAlertingService._extract_top_evidence = _live_fix_extract_top_evidence
LiveAlertingService._derive_severity = _live_fix_derive_severity
LiveAlertingService._derive_category = _live_fix_derive_category
LiveAlertingService._build_title = _live_fix_build_title
LiveAlertingService.should_create_alert = _live_fix_should_create_alert



# -------------------------------------------------------------------
# Product fix v2: attack-aware target_key generation
# -------------------------------------------------------------------

def _atlas_target_key_v2(self, window_payload):
    postprocess = self._safe_dict(window_payload.get("postprocess_summary"))

    verdict = str(postprocess.get("final_file_verdict") or "")
    primary = str(postprocess.get("primary_attack_verdict") or "")
    pattern_type = str(postprocess.get("attack_pattern_type") or "")

    detected_types = postprocess.get("detected_attack_types") or []
    if not isinstance(detected_types, list):
        detected_types = []

    flood_targets = self._safe_list(postprocess.get("flood_targets_preview"))
    scan_pairs = self._safe_list(postprocess.get("scan_pairs_preview"))

    verdict_l = verdict.lower()
    primary_l = primary.lower()
    pattern_l = pattern_type.lower()
    detected_l = {str(x).lower() for x in detected_types}

    is_scan = (
        "scanning" in detected_l
        or "reconnaissance" in detected_l
        or "scan" in verdict_l
        or "recon" in verdict_l
        or "scan" in primary_l
        or pattern_l == "inbound_port_scan"
    )

    is_dos = (
        "dos" in detected_l
        or verdict == "DoS"
        or primary == "DoS"
        or "slowloris" in pattern_l
        or "service_pressure" in pattern_l
        or "single_source_service_pressure" in pattern_l
    )

    is_ddos = (
        "ddos" in detected_l
        or verdict == "DDoS"
        or primary == "DDoS"
    )

    if is_scan and scan_pairs:
        top = self._safe_dict(scan_pairs[0])
        src_ip = top.get("src_ip") or "unknown-src"
        dst_ip = top.get("dst_ip") or "unknown-dst"
        protocol = top.get("protocol") or "unknown-proto"
        return f"scan:{src_ip}->{dst_ip}:{protocol}"

    if is_dos and flood_targets:
        top = self._safe_dict(flood_targets[0])
        dst_ip = top.get("dst_ip") or "unknown-dst"
        dst_port = top.get("dst_port") or "unknown-port"
        protocol = top.get("protocol") or "unknown-proto"
        return f"dos:{dst_ip}:{dst_port}:{protocol}"

    if is_ddos and flood_targets:
        top = self._safe_dict(flood_targets[0])
        dst_ip = top.get("dst_ip") or "unknown-dst"
        dst_port = top.get("dst_port") or "unknown-port"
        protocol = top.get("protocol") or "unknown-proto"
        return f"flood:{dst_ip}:{dst_port}:{protocol}"

    if scan_pairs:
        top = self._safe_dict(scan_pairs[0])
        src_ip = top.get("src_ip") or "unknown-src"
        dst_ip = top.get("dst_ip") or "unknown-dst"
        protocol = top.get("protocol") or "unknown-proto"
        return f"scan:{src_ip}->{dst_ip}:{protocol}"

    if flood_targets:
        top = self._safe_dict(flood_targets[0])
        dst_ip = top.get("dst_ip") or "unknown-dst"
        dst_port = top.get("dst_port") or "unknown-port"
        protocol = top.get("protocol") or "unknown-proto"
        return f"target:{dst_ip}:{dst_port}:{protocol}"

    mitre_context = self._safe_dict(window_payload.get("mitre_context"))
    observed = self._safe_dict(mitre_context.get("observed_context"))
    dst_ip = observed.get("dst_ip")
    dst_port = observed.get("dst_port")
    protocol = observed.get("protocol")

    if dst_ip or dst_port or protocol:
        return f"generic:{dst_ip or 'unknown-dst'}:{dst_port or 'unknown-port'}:{protocol or 'unknown-proto'}"

    return None


LiveAlertingService._extract_target_key = _atlas_target_key_v2


# === ATLAS-GEN LIVE ALERTING SSH AUTH PATCH1 START ===
# Auth-aware alert routing for SSH password / brute-force detections.
# Appended after existing monkey patches so it becomes the final override.

_atlas_auth_p1_prev_extract_target_key = LiveAlertingService._extract_target_key
_atlas_auth_p1_prev_derive_severity = LiveAlertingService._derive_severity
_atlas_auth_p1_prev_derive_category = LiveAlertingService._derive_category
_atlas_auth_p1_prev_build_title = LiveAlertingService._build_title
_atlas_auth_p1_prev_build_summary = LiveAlertingService._build_summary
_atlas_auth_p1_prev_should_create_alert = LiveAlertingService.should_create_alert


def _atlas_auth_p1_alert_postprocess(self, window_payload):
    return self._safe_dict(window_payload.get("postprocess_summary"))


def _atlas_auth_p1_alert_patterns(self, window_payload):
    postprocess = _atlas_auth_p1_alert_postprocess(self, window_payload)
    patterns = postprocess.get("attack_patterns_detected") or []
    return patterns if isinstance(patterns, list) else []


def _atlas_auth_p1_alert_details(self, window_payload):
    postprocess = _atlas_auth_p1_alert_postprocess(self, window_payload)

    details = self._safe_dict(postprocess.get("auth_attack_details"))
    if details:
        return details

    pattern_type = str(postprocess.get("attack_pattern_type") or "")
    if pattern_type in {"ssh_bruteforce", "ssh_password_guessing"}:
        details = self._safe_dict(postprocess.get("attack_pattern_details"))
        if details:
            return details

    for pattern in _atlas_auth_p1_alert_patterns(self, window_payload):
        pattern = self._safe_dict(pattern)
        if str(pattern.get("pattern_type") or "") in {"ssh_bruteforce", "ssh_password_guessing"}:
            details = self._safe_dict(pattern.get("details"))
            if details:
                return details

    return {}


def _atlas_auth_p1_alert_verdict(self, window_payload):
    postprocess = _atlas_auth_p1_alert_postprocess(self, window_payload)

    auth_verdict = str(postprocess.get("auth_attack_verdict") or "")
    if auth_verdict in {"Brute Force", "password"}:
        return auth_verdict

    verdict = str(postprocess.get("final_file_verdict") or "")
    if verdict in {"Brute Force", "password"}:
        return verdict

    primary = str(postprocess.get("primary_attack_verdict") or "")
    if primary in {"Brute Force", "password"}:
        return primary

    detected = postprocess.get("detected_attack_types") or []
    if isinstance(detected, list):
        if "Brute Force" in detected:
            return "Brute Force"
        if "password" in detected:
            return "password"

    return ""


def _atlas_auth_p1_is_auth(self, window_payload):
    if _atlas_auth_p1_alert_details(self, window_payload):
        return True

    return _atlas_auth_p1_alert_verdict(self, window_payload) in {"Brute Force", "password"}


def _atlas_auth_p1_extract_target_key(self, window_payload):
    details = _atlas_auth_p1_alert_details(self, window_payload)

    if details:
        src_ip = details.get("src_ip") or "unknown-src"
        dst_ip = details.get("dst_ip") or "unknown-dst"
        dst_port = details.get("dst_port") or 22
        protocol = details.get("protocol") or 6
        return f"auth:ssh:{src_ip}->{dst_ip}:{dst_port}:{protocol}"

    return _atlas_auth_p1_prev_extract_target_key(self, window_payload)


def _atlas_auth_p1_derive_severity(self, window_payload):
    verdict = _atlas_auth_p1_alert_verdict(self, window_payload)

    if verdict == "Brute Force":
        return "high"

    if verdict == "password":
        return "medium"

    return _atlas_auth_p1_prev_derive_severity(self, window_payload)


def _atlas_auth_p1_derive_category(self, window_payload):
    if _atlas_auth_p1_is_auth(self, window_payload):
        return "credential_access"

    return _atlas_auth_p1_prev_derive_category(self, window_payload)


def _atlas_auth_p1_build_title(self, window_payload, severity):
    verdict = _atlas_auth_p1_alert_verdict(self, window_payload)

    if verdict == "Brute Force":
        return "Potential SSH brute-force activity detected"

    if verdict == "password":
        return "Potential SSH password-guessing activity detected"

    return _atlas_auth_p1_prev_build_title(self, window_payload, severity)


def _atlas_auth_p1_build_summary(self, window_payload):
    details = _atlas_auth_p1_alert_details(self, window_payload)
    verdict = _atlas_auth_p1_alert_verdict(self, window_payload)

    if details and verdict in {"Brute Force", "password"}:
        src_ip = details.get("src_ip") or "unknown-src"
        dst_ip = details.get("dst_ip") or "unknown-dst"
        dst_port = details.get("dst_port") or 22
        protocol = details.get("protocol") or 6
        flow_count = details.get("flow_count") or "unknown"
        unique_src_ports = details.get("unique_src_ports") or "unknown"
        avg_duration_ms = details.get("avg_duration_ms")

        if verdict == "Brute Force":
            label = "Brute Force"
            desc = "high-frequency SSH authentication attempts"
        else:
            label = "password"
            desc = "low-rate SSH password-guessing attempts"

        return (
            f"{label}: {desc} detected from {src_ip} to "
            f"{dst_ip}:{dst_port}/TCP. "
            f"flows={flow_count}, unique_src_ports={unique_src_ports}, "
            f"avg_duration_ms={avg_duration_ms}."
        )

    return _atlas_auth_p1_prev_build_summary(self, window_payload)


def _atlas_auth_p1_should_create_alert(self, window_payload):
    if _atlas_auth_p1_is_auth(self, window_payload):
        return True

    return _atlas_auth_p1_prev_should_create_alert(self, window_payload)


LiveAlertingService._extract_target_key = _atlas_auth_p1_extract_target_key
LiveAlertingService._derive_severity = _atlas_auth_p1_derive_severity
LiveAlertingService._derive_category = _atlas_auth_p1_derive_category
LiveAlertingService._build_title = _atlas_auth_p1_build_title
LiveAlertingService._build_summary = _atlas_auth_p1_build_summary
LiveAlertingService.should_create_alert = _atlas_auth_p1_should_create_alert
# === ATLAS-GEN LIVE ALERTING SSH AUTH PATCH1 END ===


# === ATLAS-GEN BOT PHASE 1C ALERT BUILDER START ===
_ATLAS_BOT_P1C_PATTERN_TYPE = "confirmed_bot_like_beaconing"
_ATLAS_BOT_P1C_LABEL = "Bot-like / C2-like beaconing"
_ATLAS_BOT_P1C_CAVEAT = (
    "Network-flow evidence indicates Bot-like / C2-like beaconing; "
    "it does not prove endpoint compromise."
)
_ATLAS_BOT_P1C_RECOMMENDATION = (
    "Check the source process, endpoint logs, firewall/proxy logs and whether "
    "the connection is legitimate; isolate only when host evidence confirms compromise."
)


def _atlas_bot_p1c_safe_list(value):
    return value if isinstance(value, list) else []


def _atlas_bot_p1c_normalize_protocol(value):
    text = str(value or "").strip().lower()
    if text in {"tcp", "6", "6.0"}:
        return 6
    try:
        protocol = int(float(text))
    except Exception:
        return None
    return protocol if protocol == 6 else None


def _atlas_bot_p1c_normalize_ports(value):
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


def _atlas_bot_p1c_confirmed_patterns(self, window_payload):
    if not isinstance(window_payload, dict):
        return []

    postprocess = self._safe_dict(window_payload.get("postprocess_summary"))
    raw_patterns = []
    for value in (
        window_payload.get("bot_like_confirmed_patterns"),
        postprocess.get("bot_like_confirmed_patterns"),
    ):
        if isinstance(value, list):
            raw_patterns.extend(value)

    patterns = []
    seen = set()
    for item in raw_patterns:
        pattern = self._safe_dict(item)
        if not pattern:
            continue
        if str(pattern.get("pattern_type") or "") != _ATLAS_BOT_P1C_PATTERN_TYPE:
            continue
        if str(pattern.get("detection_stage") or "").lower() != "confirmed":
            continue

        src_ip = str(pattern.get("src_ip") or "").strip()
        dst_ip = str(pattern.get("dst_ip") or "").strip()
        protocol = _atlas_bot_p1c_normalize_protocol(pattern.get("protocol"))
        ports = _atlas_bot_p1c_normalize_ports(pattern.get("dst_ports"))
        if not ports:
            ports = _atlas_bot_p1c_normalize_ports([pattern.get("dst_port")])
        if not src_ip or not dst_ip or protocol != 6 or not ports:
            continue

        key = (src_ip, dst_ip, protocol, tuple(ports))
        if key in seen:
            continue
        seen.add(key)

        normalized = dict(pattern)
        normalized["src_ip"] = src_ip
        normalized["dst_ip"] = dst_ip
        normalized["protocol"] = protocol
        normalized["dst_ports"] = ports
        normalized["label"] = _ATLAS_BOT_P1C_LABEL
        normalized["internal_attack_class"] = "Bot"
        normalized["caveat"] = _ATLAS_BOT_P1C_CAVEAT
        patterns.append(normalized)

    return patterns


def _atlas_bot_p1c_target_key(pattern):
    src_ip = str(pattern.get("src_ip") or "unknown-src").strip()
    dst_ip = str(pattern.get("dst_ip") or "unknown-dst").strip()
    ports = _atlas_bot_p1c_normalize_ports(pattern.get("dst_ports"))
    port_text = ",".join(str(port) for port in ports) if ports else "unknown-port"
    return f"bot_like:{src_ip}->{dst_ip}:tcp:{port_text}"


def _atlas_bot_p1c_evidence(pattern, window_payload):
    window_id = window_payload.get("window_id")
    chunk_path = window_payload.get("chunk_path")

    evidence_window_ids = _atlas_bot_p1c_safe_list(pattern.get("evidence_window_ids"))
    if window_id and window_id not in evidence_window_ids:
        evidence_window_ids = [*evidence_window_ids, window_id]

    evidence_chunk_paths = _atlas_bot_p1c_safe_list(pattern.get("evidence_chunk_paths"))
    if chunk_path and chunk_path not in evidence_chunk_paths:
        evidence_chunk_paths = [*evidence_chunk_paths, chunk_path]

    evidence = {
        "final_file_verdict": _ATLAS_BOT_P1C_LABEL,
        "attack_class_for_mitre": "Bot",
        "pattern_type": _ATLAS_BOT_P1C_PATTERN_TYPE,
        "detection_stage": "confirmed",
        "label": _ATLAS_BOT_P1C_LABEL,
        "internal_attack_class": "Bot",
        "src_ip": pattern.get("src_ip"),
        "dst_ip": pattern.get("dst_ip"),
        "protocol": pattern.get("protocol"),
        "dst_ports": _atlas_bot_p1c_normalize_ports(pattern.get("dst_ports")),
        "candidate_windows": pattern.get("candidate_windows"),
        "total_candidate_flows": pattern.get("total_candidate_flows"),
        "span_seconds": pattern.get("span_seconds"),
        "median_interval_sec": pattern.get("median_interval_sec"),
        "interval_jitter_sec": pattern.get("interval_jitter_sec"),
        "total_bytes": pattern.get("total_bytes"),
        "total_pkts": pattern.get("total_pkts"),
        "evidence_window_ids": evidence_window_ids,
        "evidence_chunk_paths": evidence_chunk_paths,
        "caveat": _ATLAS_BOT_P1C_CAVEAT,
        "recommendation": _ATLAS_BOT_P1C_RECOMMENDATION,
        "attack_patterns_detected": [
            {
                "pattern_type": _ATLAS_BOT_P1C_PATTERN_TYPE,
                "detection_stage": "confirmed",
                "verdict": "Bot",
                "label": _ATLAS_BOT_P1C_LABEL,
                "details": {
                    "src_ip": pattern.get("src_ip"),
                    "dst_ip": pattern.get("dst_ip"),
                    "protocol": pattern.get("protocol"),
                    "dst_ports": _atlas_bot_p1c_normalize_ports(pattern.get("dst_ports")),
                    "candidate_windows": pattern.get("candidate_windows"),
                    "total_candidate_flows": pattern.get("total_candidate_flows"),
                    "span_seconds": pattern.get("span_seconds"),
                    "median_interval_sec": pattern.get("median_interval_sec"),
                    "interval_jitter_sec": pattern.get("interval_jitter_sec"),
                },
            }
        ],
        "detected_attack_types": ["Bot"],
    }

    return {k: v for k, v in evidence.items() if v not in [None, ""]}


def _atlas_bot_p1c_summary(pattern):
    ports = ", ".join(str(port) for port in _atlas_bot_p1c_normalize_ports(pattern.get("dst_ports"))) or "unknown"
    parts = [
        (
            f"{_ATLAS_BOT_P1C_LABEL}: repeated low-volume TCP communication "
            f"{pattern.get('src_ip')} -> {pattern.get('dst_ip')} over destination ports {ports}."
        )
    ]
    if pattern.get("candidate_windows") is not None:
        parts.append(f"candidate_windows={pattern.get('candidate_windows')}")
    if pattern.get("total_candidate_flows") is not None:
        parts.append(f"total_candidate_flows={pattern.get('total_candidate_flows')}")
    if pattern.get("median_interval_sec") is not None:
        parts.append(f"median_interval_sec={pattern.get('median_interval_sec')}")
    if pattern.get("span_seconds") is not None:
        parts.append(f"span_seconds={pattern.get('span_seconds')}")
    parts.append(_ATLAS_BOT_P1C_CAVEAT)
    return " ".join(str(part) for part in parts if part)


def _atlas_bot_p1c_build_alert_payloads(self, session_id, window_payload):
    patterns = _atlas_bot_p1c_confirmed_patterns(self, window_payload)
    if not patterns:
        return []

    alerts = []
    for pattern in patterns:
        target_key = _atlas_bot_p1c_target_key(pattern)
        now = _now_iso()
        evidence = _atlas_bot_p1c_evidence(pattern, window_payload)
        alerts.append(
            {
                "session_id": session_id,
                "window_id": window_payload.get("window_id"),
                "created_at": now,
                "updated_at": now,
                "status": "new",
                "severity": "medium",
                "category": "command_control",
                "title": _ATLAS_BOT_P1C_LABEL,
                "summary": _atlas_bot_p1c_summary(pattern),
                "final_file_verdict": _ATLAS_BOT_P1C_LABEL,
                "attack_class_for_mitre": "Bot",
                "current_technique_id": None,
                "current_technique_name": None,
                "target_key": target_key,
                "src_ip": pattern.get("src_ip"),
                "dst_ip": pattern.get("dst_ip"),
                "protocol": pattern.get("protocol"),
                "dst_ports": _atlas_bot_p1c_normalize_ports(pattern.get("dst_ports")),
                "evidence": evidence,
                "incident_key": f"Bot|{target_key}|{_ATLAS_BOT_P1C_PATTERN_TYPE}",
            }
        )

    return alerts


LiveAlertingService.build_bot_like_alert_payloads = _atlas_bot_p1c_build_alert_payloads
# === ATLAS-GEN BOT PHASE 1C ALERT BUILDER END ===

