from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

from .batch_llm_service import DEFAULT_OLLAMA_MODEL


class LiveLLMReportService:
    """
    Post-session LLM reporting for ATLAS-Gen live monitoring.

    Design rule:
    - ML/postprocess/session summary are the source of truth.
    - LLM is only an explanation layer.
    - The service avoids overclaims and keeps deterministic SOC fields even if LLM is noisy.
    """

    def __init__(self, *, live_service: Any, ollama_url: str = "http://localhost:11434") -> None:
        self.live_service = live_service
        self.ollama_url = ollama_url.rstrip("/")

    async def generate_report(
        self,
        session_id: str,
        *,
        model_name: str = DEFAULT_OLLAMA_MODEL,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        summary = self.live_service.summarize_session(session_id)

        if summary.get("status") == "not_found":
            return {
                "ok": False,
                "session_id": session_id,
                "error": f"Live session not found: {session_id}",
            }

        readiness_error = self._readiness_error(summary)
        if readiness_error:
            return {
                "ok": False,
                "session_id": session_id,
                "llm_used": False,
                "error": readiness_error,
                "session_summary": summary,
            }

        windows = (self.live_service.list_windows(session_id, limit=5000) or {}).get("items") or []
        alerts = (self.live_service.list_alerts(session_id, limit=5000) or {}).get("items") or []
        incidents = (self.live_service.list_incidents(session_id, limit=5000) or {}).get("items") or []

        payload = self._build_narrative_payload(
            session_id=session_id,
            summary=summary,
            windows=windows,
            alerts=alerts,
            incidents=incidents,
        )

        deterministic = self._deterministic_report(payload)

        llm_used = False
        llm_error: Optional[str] = None
        raw_text: Optional[str] = None
        parsed_json: Optional[Dict[str, Any]] = None
        llm_notes = ""

        try:
            llm_result = await asyncio.to_thread(
                self._generate_llm_notes,
                payload,
                model_name,
                min(max(int(timeout), 60), 300),
            )
            llm_used = bool(llm_result.get("llm_used"))
            raw_text = llm_result.get("raw_text")
            parsed_json = llm_result.get("parsed_json")
            llm_notes = str(llm_result.get("analyst_notes_ru") or "").strip()
        except Exception as exc:
            llm_error = str(exc)

        if llm_notes:
            # Keep LLM in a bounded, non-authoritative field.
            safe_notes = self._sanitize_text(llm_notes)
            deterministic["llm_additional_notes_ru"] = _atlas_llm_safe_notes_for_payload(safe_notes, payload)
        else:
            deterministic["llm_additional_notes_ru"] = ""

        return {
            "ok": True,
            "session_id": session_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "llm_used": llm_used,
            "model": model_name,
            "llm_error": llm_error,
            **deterministic,
            "source_payload": payload,
            "raw_text": raw_text,
            "parsed_json": parsed_json,
        }

    def _readiness_error(self, summary: Dict[str, Any]) -> Optional[str]:
        status = str(summary.get("status") or "").lower()
        pending = self._safe_int(summary.get("pcap_chunks_pending"), 0)
        valid_windows = self._safe_int(summary.get("valid_windows"), 0)

        if status != "stopped":
            return "Live session is not stopped. Stop capture before generating LLM report."
        if pending > 0:
            return "Session still has pending PCAP chunks. Finish pending processing before LLM report."
        if valid_windows <= 0:
            return "Session has no valid model-ready windows for LLM report."
        return None

    # ------------------------------------------------------------------
    # Payload building
    # ------------------------------------------------------------------

    def _build_narrative_payload(
        self,
        *,
        session_id: str,
        summary: Dict[str, Any],
        windows: List[Dict[str, Any]],
        alerts: List[Dict[str, Any]],
        incidents: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        valid_windows = [w for w in windows if self._safe_int(w.get("model_ready_flow_count"), 0) > 0]
        attack_windows = [w for w in valid_windows if self._is_attack_window(w)]
        attack_rows = [self._attack_window_row(w) for w in attack_windows]

        top_services = self._build_top_attacked_services(attack_windows)
        scan_targets = self._build_scan_targets(attack_windows)
        mitre_coverage = self._build_mitre_coverage(summary)
        detected_classes = self._build_detected_classes(summary)
        predicted_next_steps = self._build_predicted_next_steps(
            summary=summary,
            windows=attack_windows,
            mitre_coverage=mitre_coverage,
            detected_classes=detected_classes,
        )

        attack_flow_counts = summary.get("attack_flow_counts") or {}
        dominant = summary.get("dominant_attack")
        dominant_count = 0
        if dominant and isinstance(attack_flow_counts, dict):
            dominant_count = self._safe_int(attack_flow_counts.get(dominant), 0)

        bot_like_confirmed_patterns = self._collect_bot_like_confirmed_patterns(
            summary=summary,
            alerts=alerts,
            incidents=incidents,
        )
        bot_like_summary = self._bot_like_summary(bot_like_confirmed_patterns)

        payload = {
            "source": "pcap",
            "report_type": "live_session_soc_report_v2",
            "pcap_meta": {
                "filename": session_id,
                "session_id": session_id,
                "flow_count_extracted": sum(self._safe_int(w.get("flow_count_extracted"), 0) for w in valid_windows),
                "model_ready_flow_count": sum(self._safe_int(w.get("model_ready_flow_count"), 0) for w in valid_windows),
                "windows_total": summary.get("windows_total"),
                "valid_windows": summary.get("valid_windows"),
                "pcap_chunks_total": summary.get("pcap_chunks_total"),
                "pcap_chunks_processed": summary.get("pcap_chunks_processed"),
                "pcap_chunks_pending": summary.get("pcap_chunks_pending"),
            },
            "risk_assessment": {
                "risk_level": summary.get("session_risk_level"),
                "dominant_attack_class": dominant,
                "dominant_attack_count": dominant_count,
                "multi_attack_detected": bool(summary.get("multi_attack_detected") or False),
            },
            "pcap_verdict": {
                "final_file_verdict": summary.get("session_verdict"),
                "final_file_reason": summary.get("summary_text"),
                "detected_attack_types": summary.get("detected_attack_types") or [],
                "multi_attack_detected": bool(summary.get("multi_attack_detected") or False),
            },
            "suppression_effect": {
                "final_class_counts": attack_flow_counts,
                "final_suspicious_count": sum(self._safe_int(v, 0) for v in attack_flow_counts.values()) if isinstance(attack_flow_counts, dict) else 0,
            },
            "detected_attack_classes": detected_classes,
            "network_context_summary": {
                "top_attacked_services_by_flows": top_services,
                "scan_targets": scan_targets,
                "top_src_ips_observed": self._build_top_src_ips(attack_windows),
                "top_dst_ips_observed": self._build_top_dst_ips(attack_windows),
                "alerts_total": len(alerts),
                "incidents_total": len(incidents),
                "spoofing_note_ru": self._spoofing_note(top_services),
                "bot_like_confirmed_patterns": bot_like_confirmed_patterns,
                "bot_like_summary": bot_like_summary,
            },
            "mitre_coverage": mitre_coverage,
            "predicted_next_steps": predicted_next_steps,
            "representative_attack_rows": attack_rows[:12],
            "live_session_summary": summary,
            "bot_like_confirmed_patterns": bot_like_confirmed_patterns,
            "alerts_preview": [self._compact_alert(a) for a in alerts[:10]],
            "incidents_preview": [self._compact_incident(i) for i in incidents[:10]],
        }
        return payload

    def _is_confirmed_bot_like_evidence(self, value: Any) -> bool:
        if not isinstance(value, dict):
            return False
        return (
            str(value.get("pattern_type") or "").strip() == "confirmed_bot_like_beaconing"
            and str(value.get("detection_stage") or "").strip().lower() == "confirmed"
        )

    def _bot_like_as_list(self, value: Any) -> List[Any]:
        if isinstance(value, list):
            return value
        if isinstance(value, tuple):
            return list(value)
        if isinstance(value, set):
            return list(value)
        if value in (None, "", {}):
            return []
        return [value]

    def _bot_like_ports(self, value: Any) -> List[int]:
        raw_values: List[Any]
        if isinstance(value, str):
            raw_values = [item.strip() for item in re.split(r"[,;\s]+", value) if item.strip()]
        else:
            raw_values = self._bot_like_as_list(value)

        ports = set()
        for item in raw_values:
            try:
                port = int(float(str(item).strip()))
            except Exception:
                continue
            if 0 < port <= 65535:
                ports.add(port)
        return sorted(ports)

    def _bot_like_protocol(self, value: Any) -> str:
        raw = str(value or "").strip()
        low = raw.lower()
        if low in {"6", "tcp"}:
            return "TCP"
        if low in {"17", "udp"}:
            return "UDP"
        if low in {"1", "icmp"}:
            return "ICMP"
        return raw

    def _bot_like_parse_target_key(self, value: Any) -> Dict[str, Any]:
        text = str(value or "").strip()
        match = re.match(
            r"^bot_like:(?P<src>[^-]+)->(?P<dst>[^:]+):(?P<proto>[^:]+):(?P<ports>.+)$",
            text,
            re.IGNORECASE,
        )
        if not match:
            return {}
        return {
            "src_ip": match.group("src").strip(),
            "dst_ip": match.group("dst").strip(),
            "protocol": self._bot_like_protocol(match.group("proto")),
            "dst_ports": self._bot_like_ports(match.group("ports")),
        }

    def _compact_bot_like_evidence(
        self,
        value: Any,
        *,
        incident_id: Any = None,
        alert_id: Any = None,
        target_key: Any = None,
        severity: Any = None,
    ) -> Dict[str, Any]:
        if not self._is_confirmed_bot_like_evidence(value):
            return {}

        evidence = value if isinstance(value, dict) else {}
        parsed = self._bot_like_parse_target_key(
            evidence.get("target_key") or target_key
        )
        compact: Dict[str, Any] = {}

        for key in [
            "pattern_type",
            "detection_stage",
            "label",
            "src_ip",
            "dst_ip",
            "protocol",
            "dst_ports",
            "candidate_windows",
            "total_candidate_flows",
            "span_seconds",
            "median_interval_sec",
            "interval_jitter_sec",
            "total_bytes",
            "total_pkts",
            "evidence_window_ids",
            "evidence_chunk_paths",
            "caveat",
        ]:
            value_for_key = evidence.get(key)
            if value_for_key not in (None, "", [], {}):
                compact[key] = value_for_key

        for key in ["src_ip", "dst_ip", "protocol", "dst_ports"]:
            if compact.get(key) in (None, "", [], {}) and parsed.get(key) not in (None, "", [], {}):
                compact[key] = parsed.get(key)

        if compact.get("protocol") not in (None, ""):
            compact["protocol"] = self._bot_like_protocol(compact.get("protocol"))

        compact["dst_ports"] = self._bot_like_ports(compact.get("dst_ports"))

        if not compact.get("label"):
            compact["label"] = "Bot-like / C2-like beaconing"
        if not compact.get("caveat"):
            compact["caveat"] = "Network-flow evidence only; host compromise is not proven."

        for key, provided_value in [
            ("incident_id", incident_id or evidence.get("incident_id")),
            ("alert_id", alert_id or evidence.get("alert_id")),
            ("target_key", target_key or evidence.get("target_key")),
            ("severity", severity or evidence.get("severity")),
        ]:
            if provided_value not in (None, "", [], {}):
                compact[key] = provided_value

        return compact

    def _bot_like_pattern_key(self, value: Dict[str, Any]) -> Tuple[str, str, str, Tuple[int, ...]]:
        parsed = self._bot_like_parse_target_key(value.get("target_key") if isinstance(value, dict) else "")
        src_ip = str(value.get("src_ip") or parsed.get("src_ip") or "").strip().lower()
        dst_ip = str(value.get("dst_ip") or parsed.get("dst_ip") or "").strip().lower()
        protocol = self._bot_like_protocol(value.get("protocol") or parsed.get("protocol")).lower()
        ports = tuple(self._bot_like_ports(value.get("dst_ports") or parsed.get("dst_ports")))
        return (src_ip, dst_ip, protocol, ports)

    def _bot_like_richness(self, value: Dict[str, Any]) -> Tuple[int, int, float, int, int]:
        return (
            self._safe_int(value.get("candidate_windows"), 0),
            self._safe_int(value.get("total_candidate_flows"), 0),
            self._safe_float(value.get("span_seconds"), 0.0),
            len(self._bot_like_as_list(value.get("evidence_window_ids"))),
            len(self._bot_like_as_list(value.get("evidence_chunk_paths"))),
        )

    def _choose_richer_bot_like_pattern(
        self,
        existing: Dict[str, Any],
        candidate: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not existing:
            return candidate
        return candidate if self._bot_like_richness(candidate) > self._bot_like_richness(existing) else existing

    def _collect_bot_like_confirmed_patterns(
        self,
        *,
        summary: Dict[str, Any],
        alerts: List[Dict[str, Any]],
        incidents: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        collected: Dict[Tuple[str, str, str, Tuple[int, ...]], Dict[str, Any]] = {}

        def add_pattern(pattern: Dict[str, Any]) -> None:
            if not pattern:
                return
            key = self._bot_like_pattern_key(pattern)
            existing = collected.get(key)
            collected[key] = self._choose_richer_bot_like_pattern(existing or {}, pattern)

        for incident in incidents or []:
            if not isinstance(incident, dict):
                continue
            evidence = incident.get("evidence") if isinstance(incident.get("evidence"), dict) else {}
            latest = evidence.get("latest_evidence") if isinstance(evidence.get("latest_evidence"), dict) else {}
            for source in [latest, evidence]:
                compact = self._compact_bot_like_evidence(
                    source,
                    incident_id=incident.get("incident_id"),
                    target_key=incident.get("target_key"),
                    severity=incident.get("severity"),
                )
                add_pattern(compact)

        for alert in alerts or []:
            if not isinstance(alert, dict):
                continue
            evidence = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
            compact = self._compact_bot_like_evidence(
                evidence,
                alert_id=alert.get("alert_id"),
                target_key=alert.get("target_key"),
                severity=alert.get("severity"),
            )
            add_pattern(compact)

        for item in self._bot_like_as_list((summary or {}).get("bot_like_confirmed_patterns")):
            compact = self._compact_bot_like_evidence(item)
            add_pattern(compact)

        return list(collected.values())

    def _bot_like_summary(self, patterns: List[Dict[str, Any]]) -> Dict[str, Any]:
        sources = sorted({
            str(pattern.get("src_ip"))
            for pattern in patterns
            if pattern.get("src_ip") not in (None, "")
        })
        targets = sorted({
            str(pattern.get("dst_ip"))
            for pattern in patterns
            if pattern.get("dst_ip") not in (None, "")
        })
        ports = sorted({
            port
            for pattern in patterns
            for port in self._bot_like_ports(pattern.get("dst_ports"))
        })
        return {
            "confirmed_count": len(patterns),
            "sources": sources,
            "targets": targets,
            "ports": ports,
            "total_candidate_flows": sum(
                self._safe_int(pattern.get("total_candidate_flows"), 0)
                for pattern in patterns
            ),
            "max_candidate_windows": max(
                [self._safe_int(pattern.get("candidate_windows"), 0) for pattern in patterns] or [0]
            ),
        }

    def _build_top_attacked_services(self, attack_windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

        for w in attack_windows:
            flood = w.get("top_flood_target") if isinstance(w.get("top_flood_target"), dict) else None
            if not flood:
                continue

            dst_ip = str(flood.get("dst_ip") or "unknown-dst")
            dst_port = str(flood.get("dst_port") if flood.get("dst_port") is not None else "unknown-port")
            proto = str(flood.get("protocol") if flood.get("protocol") is not None else "unknown-proto")
            key = (dst_ip, dst_port, proto)

            flow_count = self._safe_int(flood.get("flow_count"), self._safe_int(w.get("flow_count_extracted"), 0))
            unique_src_ips = self._safe_int(flood.get("unique_src_ips"), 0)
            target_share = self._safe_float(flood.get("target_share"), 0.0)
            single_packet_ratio = self._safe_float(flood.get("single_packet_ratio"), 0.0)
            single_syn_ratio = self._safe_float(flood.get("single_syn_ratio"), 0.0)
            single_udp_ratio = self._safe_float(flood.get("single_udp_ratio"), 0.0)
            avg_duration_ms = self._safe_float(flood.get("avg_duration_ms"), 0.0)

            detected = set(w.get("detected_attack_types") or [])
            verdict = str(w.get("final_file_verdict") or "")
            primary = str(w.get("primary_attack_verdict") or "")
            attack_type = primary or verdict or ",".join(sorted(detected)) or "Unknown"

            slot = by_key.setdefault(
                key,
                {
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": proto,
                    "flow_count": 0,
                    "max_unique_src_ips": 0,
                    "max_target_share": 0.0,
                    "max_single_packet_ratio": 0.0,
                    "max_single_syn_ratio": 0.0,
                    "max_single_udp_ratio": 0.0,
                    "max_avg_duration_ms": 0.0,
                    "attack_types": set(),
                    "windows": 0,
                },
            )
            slot["flow_count"] += flow_count
            slot["max_unique_src_ips"] = max(slot["max_unique_src_ips"], unique_src_ips)
            slot["max_target_share"] = max(slot["max_target_share"], target_share)
            slot["max_single_packet_ratio"] = max(slot["max_single_packet_ratio"], single_packet_ratio)
            slot["max_single_syn_ratio"] = max(slot["max_single_syn_ratio"], single_syn_ratio)
            slot["max_single_udp_ratio"] = max(slot["max_single_udp_ratio"], single_udp_ratio)
            slot["max_avg_duration_ms"] = max(slot["max_avg_duration_ms"], avg_duration_ms)
            slot["windows"] += 1
            # Service-level aggregation must describe service pressure / flood evidence only.
            # Scanning/reconnaissance is reported separately in scan_targets, otherwise a service
            # such as 8080 may incorrectly appear as "types=DoS, scanning".
            service_level_types = {"DDoS", "DoS"}

            for item in detected or {attack_type}:
                item_str = str(item) if item else ""
                if item_str in service_level_types:
                    slot["attack_types"].add(item_str)

            if not slot["attack_types"]:
                attack_type_str = str(attack_type or "")
                if attack_type_str in service_level_types:
                    slot["attack_types"].add(attack_type_str)

        result: List[Dict[str, Any]] = []
        for slot in by_key.values():
            attack_types = sorted(slot.pop("attack_types"))
            slot["attack_types"] = attack_types
            slot["source_pattern"] = self._source_pattern(slot)
            result.append(slot)

        return sorted(result, key=lambda x: self._safe_int(x.get("flow_count"), 0), reverse=True)

    def _source_pattern(self, service: Dict[str, Any]) -> str:
        unique_src_ips = self._safe_int(service.get("max_unique_src_ips"), 0)
        flow_count = self._safe_int(service.get("flow_count"), 0)
        single_syn_ratio = self._safe_float(service.get("max_single_syn_ratio"), 0.0)
        single_udp_ratio = self._safe_float(service.get("max_single_udp_ratio"), 0.0)

        if unique_src_ips >= 1000 and (single_syn_ratio >= 0.7 or single_udp_ratio >= 0.7):
            return "many_source_or_spoofed_flood"
        if unique_src_ips <= 3 and flow_count >= 500:
            return "single_source_service_pressure"
        if unique_src_ips > 10:
            return "multi_source_activity"
        return "limited_source_activity"

    def _spoofing_note(self, services: List[Dict[str, Any]]) -> str:
        for svc in services:
            if svc.get("source_pattern") == "many_source_or_spoofed_flood":
                return (
                    "В DDoS-like окнах наблюдается большое число unique source IP. "
                    "В лабораторном hping3 --rand-source тесте это может отражать spoofed/random-source генерацию. "
                    "Не следует сводить DDoS-рекомендации к блокировке одного IP без проверки PCAP и сетевых логов."
                )
        return "Явных признаков spoofed/random-source flood по агрегированным service metrics не выделено."

    def _build_scan_targets(self, attack_windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        result = []
        for w in attack_windows:
            scan = w.get("top_scan_pair") if isinstance(w.get("top_scan_pair"), dict) else None
            if not scan:
                continue
            detected = set(w.get("detected_attack_types") or [])
            pattern = str(w.get("attack_pattern_type") or "")
            verdict = str(w.get("final_file_verdict") or "")
            if "scanning" not in detected and pattern != "inbound_port_scan" and verdict not in {"scanning", "Reconnaissance"}:
                continue
            result.append({
                "src_ip": scan.get("src_ip"),
                "dst_ip": scan.get("dst_ip"),
                "protocol": scan.get("protocol"),
                "flow_count": self._safe_int(scan.get("flow_count"), self._safe_int(w.get("flow_count_extracted"), 0)),
                "unique_dst_ports": self._safe_int(scan.get("unique_dst_ports"), 0),
                "sample_dst_ports": scan.get("sample_dst_ports") or [],
                "probe_like_ratio": self._safe_float(scan.get("probe_like_ratio"), 0.0),
            })
        return sorted(result, key=lambda x: self._safe_int(x.get("unique_dst_ports"), 0), reverse=True)

    def _build_top_src_ips(self, attack_windows: List[Dict[str, Any]]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for w in attack_windows:
            scan = w.get("top_scan_pair") if isinstance(w.get("top_scan_pair"), dict) else None
            if scan and scan.get("src_ip"):
                src = str(scan.get("src_ip"))
                counts[src] = counts.get(src, 0) + self._safe_int(scan.get("flow_count"), 0)
        return self._sort_counter_dict(counts)

    def _build_top_dst_ips(self, attack_windows: List[Dict[str, Any]]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for w in attack_windows:
            flood = w.get("top_flood_target") if isinstance(w.get("top_flood_target"), dict) else None
            if flood and flood.get("dst_ip"):
                dst = str(flood.get("dst_ip"))
                counts[dst] = counts.get(dst, 0) + self._safe_int(flood.get("flow_count"), 0)
        return self._sort_counter_dict(counts)

    def _attack_window_row(self, window: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "received_at": window.get("received_at"),
            "verdict": window.get("final_file_verdict"),
            "risk": window.get("risk_level"),
            "primary_attack": window.get("primary_attack_verdict"),
            "detected_types": window.get("detected_attack_types") or [],
            "attack_pattern": window.get("attack_pattern_type"),
            "flows": self._safe_int(window.get("flow_count_extracted"), 0),
            "model_ready": self._safe_int(window.get("model_ready_flow_count"), 0),
            "target_or_pair": self._target_or_pair_text(window),
            "evidence": str(window.get("final_file_reason") or "")[:600],
        }

    def _target_or_pair_text(self, window: Dict[str, Any]) -> str:
        scan = window.get("top_scan_pair") if isinstance(window.get("top_scan_pair"), dict) else None
        flood = window.get("top_flood_target") if isinstance(window.get("top_flood_target"), dict) else None
        detected = set(window.get("detected_attack_types") or [])
        pattern = str(window.get("attack_pattern_type") or "")
        verdict = str(window.get("final_file_verdict") or "")

        if scan and ("scanning" in detected or pattern == "inbound_port_scan" or verdict in {"scanning", "Reconnaissance"}):
            return (
                f"{scan.get('src_ip', '-')} -> {scan.get('dst_ip', '-')} "
                f"proto={scan.get('protocol', '-')} dst_ports={scan.get('unique_dst_ports', '-')}"
            )
        if flood:
            return (
                f"{flood.get('dst_ip', '-')}:{flood.get('dst_port', '-')} "
                f"proto={flood.get('protocol', '-')} flows={flood.get('flow_count', '-')}"
            )
        return "-"

    def _build_mitre_coverage(self, summary: Dict[str, Any]) -> List[Dict[str, Any]]:
        result = []
        for item in summary.get("techniques") or []:
            if not isinstance(item, dict):
                continue
            tid = item.get("short_id") or item.get("id") or item.get("technique_id")
            if not tid:
                continue
            result.append({
                "technique_id": str(tid),
                "technique_name": item.get("name") or item.get("technique_name") or "Unknown",
                "brief_ru": item.get("description") or "",
                "count": 1,
            })
        return result

    def _build_detected_classes(self, summary: Dict[str, Any]) -> List[Dict[str, Any]]:
        counts = summary.get("attack_flow_counts") or {}
        result = []
        for cls in summary.get("detected_attack_types") or []:
            result.append({
                "class_name": cls,
                "count": self._safe_int(counts.get(cls), 0) if isinstance(counts, dict) else 0,
                "brief_ru": "Класс выявлен в live session summary.",
            })
        return result

    def _compact_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "severity": alert.get("severity"),
            "category": alert.get("category"),
            "title": alert.get("title"),
            "target_key": alert.get("target_key"),
            "summary": str(alert.get("summary") or "")[:500],
        }

    def _compact_incident(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "severity": incident.get("severity"),
            "title": incident.get("title"),
            "target_key": incident.get("target_key"),
            "summary": str(incident.get("summary") or "")[:500],
        }

    def _get_technique_predictor(self) -> Any:
        deps = getattr(self.live_service, "pcap_deps", None)
        rag_service = getattr(deps, "rag_service", None)
        return getattr(rag_service, "predictor", None)

    def _attack_class_to_technique_id(self, attack_class: Any) -> Optional[str]:
        mapping = {
            "DDoS": "T1498",
            "DoS": "T1499",
            "scanning": "T1046",
            "Reconnaissance": "T1595",
            "password": "T1110",
            "Brute Force": "T1110",
            "Brute Force SSH": "T1110",
        }
        return mapping.get(str(attack_class or ""))

    def _attack_class_from_technique_id(self, technique_id: Any) -> Optional[str]:
        mapping = {
            "T1498": "DDoS",
            "T1499": "DoS",
            "T1046": "scanning",
            "T1595": "Reconnaissance",
            "T1110": "Brute Force",
        }
        return mapping.get(str(technique_id or "").split(".")[0])

    def _canonical_attack_class_for_next_steps(self, value: Any) -> Optional[str]:
        raw = str(value or "").strip()
        low = raw.lower()
        if not low:
            return None

        if raw in {"DDoS", "DoS", "scanning", "Reconnaissance", "password", "Brute Force", "Brute Force SSH"}:
            return raw

        technique_class = self._attack_class_from_technique_id(raw)
        if technique_class:
            return technique_class

        if "ddos" in low or "network denial of service" in low:
            return "DDoS"
        if low == "dos" or "endpoint denial of service" in low:
            return "DoS"
        if "scanning" in low or "network service discovery" in low or "скан" in low:
            return "scanning"
        if "reconnaissance" in low or "active scanning" in low or "развед" in low:
            return "Reconnaissance"
        if "brute force ssh" in low:
            return "Brute Force SSH"
        if "brute force" in low:
            return "Brute Force"
        if "password" in low or "парол" in low:
            return "password"
        return None

    def _session_attack_classes_for_next_steps(
        self,
        *,
        summary: Dict[str, Any],
        windows: List[Dict[str, Any]],
        mitre_coverage: List[Dict[str, Any]],
        detected_classes: List[Dict[str, Any]],
    ) -> List[str]:
        found: List[str] = []

        def add(value: Any) -> None:
            attack_class = self._canonical_attack_class_for_next_steps(value)
            if attack_class and attack_class not in found:
                found.append(attack_class)

        add(summary.get("dominant_attack"))
        for item in summary.get("detected_attack_types") or []:
            add(item)
        counts = summary.get("attack_flow_counts") or {}
        if isinstance(counts, dict):
            for item in counts.keys():
                add(item)

        for item in detected_classes or []:
            if isinstance(item, dict):
                add(item.get("class_name"))

        for item in mitre_coverage or []:
            if not isinstance(item, dict):
                continue
            add(item.get("technique_id") or item.get("short_id") or item.get("id"))
            add(item.get("technique_name") or item.get("name"))

        for window in windows or []:
            if not isinstance(window, dict):
                continue
            add(window.get("primary_attack_verdict"))
            add(window.get("final_file_verdict"))
            add(window.get("attack_class_for_mitre"))
            for item in window.get("detected_attack_types") or []:
                add(item)
            mitre_context = window.get("mitre_context") if isinstance(window.get("mitre_context"), dict) else {}
            add(mitre_context.get("attack_class_for_mitre"))
            current = window.get("current_technique")
            if not isinstance(current, dict):
                current = mitre_context.get("current_technique") if isinstance(mitre_context.get("current_technique"), dict) else {}
            add(current.get("short_id") or current.get("id"))
            add(current.get("name"))

        priority = ["DDoS", "DoS", "scanning", "Reconnaissance", "password", "Brute Force", "Brute Force SSH"]
        ordered = [item for item in priority if item in found]
        ordered.extend(item for item in found if item not in ordered)
        return ordered

    def _normalize_graph_next_step(
        self,
        step: Dict[str, Any],
        *,
        source_attack_class: str,
        source_technique_id: str,
    ) -> Optional[Dict[str, Any]]:
        step_id = step.get("technique_id") or step.get("short_id") or step.get("id") or step.get("step_id")
        if not step_id:
            return None

        technique_id = str(step_id).split(".")[0]
        name = str(step.get("name") or step.get("technique_name") or step.get("step_name") or technique_id)
        probability = step.get("probability")
        if probability is None:
            probability = step.get("score")

        score = None
        if probability is not None:
            try:
                score = float(probability)
            except Exception:
                score = None

        normalized = {
            "source_attack_class": source_attack_class,
            "source_technique_id": source_technique_id,
            "source_attack_classes": [source_attack_class],
            "source_technique_ids": [source_technique_id],
            "technique_id": technique_id,
            "short_id": technique_id,
            "name": name,
            "technique_name": name,
            "confidence": step.get("confidence"),
            "reason": step.get("reason") or step.get("rationale") or "graph_transition",
        }
        if score is not None:
            normalized["probability"] = score
            normalized["score"] = score
        return normalized

    def _merge_graph_next_step(self, target: Dict[str, Dict[str, Any]], item: Dict[str, Any]) -> None:
        technique_id = str(item.get("technique_id") or "")
        if not technique_id:
            return

        existing = target.get(technique_id)
        if existing is None:
            target[technique_id] = item
            return

        for key in ["source_attack_classes", "source_technique_ids"]:
            values = existing.setdefault(key, [])
            for value in item.get(key) or []:
                if value and value not in values:
                    values.append(value)

        old_score = self._safe_float(existing.get("score", existing.get("probability")), -1.0)
        new_score = self._safe_float(item.get("score", item.get("probability")), -1.0)
        if new_score > old_score:
            for key in ["name", "technique_name", "probability", "score", "confidence", "reason"]:
                if key in item:
                    existing[key] = item[key]

    def _build_predicted_next_steps(
        self,
        *,
        summary: Dict[str, Any],
        windows: List[Dict[str, Any]],
        mitre_coverage: List[Dict[str, Any]],
        detected_classes: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        predictor = self._get_technique_predictor()
        if predictor is None or not hasattr(predictor, "predict"):
            return []

        attack_classes = self._session_attack_classes_for_next_steps(
            summary=summary,
            windows=windows,
            mitre_coverage=mitre_coverage,
            detected_classes=detected_classes,
        )
        if not attack_classes:
            return []

        merged: Dict[str, Dict[str, Any]] = {}
        for source_attack_class in attack_classes:
            predictor_attack_class = "Brute Force" if source_attack_class == "Brute Force SSH" else source_attack_class
            source_technique_id = self._attack_class_to_technique_id(source_attack_class) or ""
            try:
                result = predictor.predict(predictor_attack_class, top_n=5) or {}
            except Exception:
                continue

            current = result.get("current_technique") if isinstance(result.get("current_technique"), dict) else {}
            current_id = str(current.get("short_id") or current.get("id") or source_technique_id or "")
            for step in result.get("predicted_next_steps") or []:
                if not isinstance(step, dict):
                    continue
                item = self._normalize_graph_next_step(
                    step,
                    source_attack_class=source_attack_class,
                    source_technique_id=current_id,
                )
                if item:
                    self._merge_graph_next_step(merged, item)

        steps = list(merged.values())
        steps.sort(
            key=lambda item: self._safe_float(item.get("score", item.get("probability")), 0.0),
            reverse=True,
        )
        return steps[:15]

    # ------------------------------------------------------------------
    # Deterministic SOC report
    # ------------------------------------------------------------------

    def _deterministic_report(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        meta = payload.get("pcap_meta") or {}
        risk = payload.get("risk_assessment") or {}
        verdict = payload.get("pcap_verdict") or {}
        net = payload.get("network_context_summary") or {}
        services = net.get("top_attacked_services_by_flows") or []
        scan_targets = net.get("scan_targets") or []
        rows = payload.get("representative_attack_rows") or []
        mitre = payload.get("mitre_coverage") or []
        detected = verdict.get("detected_attack_types") or []
        detected_groups = _atlas_llm_detected_groups(payload)
        if detected_groups:
            detected = detected_groups
        multi_attack = _atlas_llm_multi_attack_detected(payload) or len(detected_groups) > 1

        session_id = meta.get("session_id") or meta.get("filename") or "unknown-session"
        final_verdict = verdict.get("final_file_verdict") or "Unknown"
        risk_level = risk.get("risk_level") or "Не определён"
        dominant = risk.get("dominant_attack_class") or "не определён"
        total_flows = self._safe_int(meta.get("model_ready_flow_count"), 0)

        detected_text = ", ".join(str(x) for x in detected) if detected else "не выявлены"
        services_text = self._services_one_line(services)

        if multi_attack:
            executive = (
                f"Live-сессия {session_id} завершена с итоговым verdict: {final_verdict}. "
                f"Общий риск: {risk_level}. Это mixed/multi-attack сессия: подтверждённые группы активности: {detected_text}. "
                f"Доминирующий по flow/counts тип: {dominant}; он не отменяет остальные alerts/incidents/classes. "
                f"Обработано {total_flows} model-ready flow."
            )
        else:
            executive = (
                f"Live-сессия {session_id} завершена с итоговым verdict: {final_verdict}. "
                f"Общий риск: {risk_level}. Доминирующий тип активности: {dominant}. "
                f"Обнаруженные типы: {detected_text}. Обработано {total_flows} model-ready flow."
            )
        if services_text:
            executive += f" Основные затронутые сервисы по числу flow: {services_text}."

        confirmed = self._confirmed_findings_text(rows, services, scan_targets)
        plain = self._plain_language_text(final_verdict, risk_level, dominant, detected, net)
        classes_text = self._classes_text(payload)
        mitre_text = self._mitre_text(mitre)
        next_steps = self._next_steps_text(payload.get("predicted_next_steps") or [])
        manual = self._manual_validation_points(services, scan_targets, net)
        recommendations = self._recommendations_text(services, scan_targets, detected, net)

        return {
            "executive_summary_ru": executive,
            "confirmed_findings_ru": confirmed,
            "plain_language_interpretation_ru": plain,
            "detected_classes_explanation_ru": classes_text,
            "mitre_explanation_ru": mitre_text,
            "next_steps_explanation_ru": next_steps,
            "manual_validation_points_ru": manual,
            "recommendation_text_ru": recommendations,
            "limitations_ru": self._limitations_text(),
        }

    def _services_one_line(self, services: List[Dict[str, Any]]) -> str:
        parts = []
        for svc in services[:4]:
            parts.append(
                f"{svc.get('dst_ip')}:{svc.get('dst_port')}/proto {svc.get('protocol')} — {self._safe_int(svc.get('flow_count'), 0)} flow"
            )
        return "; ".join(parts)

    def _confirmed_findings_text(
        self,
        rows: List[Dict[str, Any]],
        services: List[Dict[str, Any]],
        scan_targets: List[Dict[str, Any]],
    ) -> str:
        lines = []
        if services:
            lines.append("Затронутые сервисы по агрегированным атакующим окнам:")
            for svc in services[:6]:
                share = self._safe_float(svc.get("max_target_share"), 0.0) * 100
                lines.append(
                    f"- {svc.get('dst_ip')}:{svc.get('dst_port')}/proto {svc.get('protocol')}: "
                    f"{self._safe_int(svc.get('flow_count'), 0)} flow, "
                    f"max target_share={share:.1f}%, "
                    f"max unique_src_ips={self._safe_int(svc.get('max_unique_src_ips'), 0)}, "
                    f"types={', '.join(svc.get('attack_types') or []) or '-'}, "
                    f"source_pattern={svc.get('source_pattern')}"
                )
        if scan_targets:
            lines.append("Сканирование / reconnaissance:")
            for scan in scan_targets[:4]:
                lines.append(
                    f"- {scan.get('src_ip')} -> {scan.get('dst_ip')}/proto {scan.get('protocol')}: "
                    f"{self._safe_int(scan.get('unique_dst_ports'), 0)} destination ports, "
                    f"{self._safe_int(scan.get('flow_count'), 0)} flow."
                )
        if rows:
            lines.append("Representative attack windows:")
            for row in rows[:6]:
                lines.append(
                    f"- {row.get('verdict')} / {row.get('risk')}: {row.get('target_or_pair')} "
                    f"flows={row.get('flows')} evidence={row.get('evidence')}"
                )
        return "\n".join(lines) if lines else "Атакующие окна в обработанных данных не выделены."

    def _plain_language_text(self, final_verdict: str, risk_level: str, dominant: str, detected: List[Any], net: Dict[str, Any]) -> str:
        detected_text = ", ".join(str(x) for x in detected) if detected else "не выявлены"
        spoofing_note = net.get("spoofing_note_ru") or ""
        if len(detected) > 1:
            return (
                f"Простыми словами: система видит mixed/multi-attack сессию с итоговым verdict {final_verdict}. "
                f"Уровень риска — {risk_level}; доминирующий по flow/counts тип — {dominant}, но он не скрывает остальные подтверждённые группы. "
                f"Выявленные типы активности: {detected_text}. "
                f"{spoofing_note}"
            ).strip()
        return (
            f"Простыми словами: система видит не одно изолированное событие, а сессию с итоговым verdict {final_verdict}. "
            f"Уровень риска — {risk_level}; доминирующий тип по агрегированным счетчикам — {dominant}. "
            f"Выявленные типы активности: {detected_text}. "
            f"{spoofing_note}"
        ).strip()

    def _classes_text(self, payload: Dict[str, Any]) -> str:
        items = payload.get("detected_attack_classes") or []
        if not items:
            return "Атакующие классы в live session summary не выделены."
        return " ".join(
            f"{item.get('class_name')} — {self._safe_int(item.get('count'), 0)} flow. {item.get('brief_ru') or ''}".strip()
            for item in items
            if isinstance(item, dict)
        )

    def _mitre_text(self, mitre: List[Dict[str, Any]]) -> str:
        if not mitre:
            return "MITRE-сопоставления для этой сессии не выделены."
        return " ".join(
            f"{m.get('technique_id')} ({m.get('technique_name')}): {m.get('brief_ru') or 'описание отсутствует'}"
            for m in mitre[:8]
            if isinstance(m, dict)
        )

    def _next_steps_text(self, steps: List[Dict[str, Any]]) -> str:
        if not steps:
            return "Graph next steps недоступны или не рассчитаны; detected techniques следует использовать как ориентир для ручной проверки, а не как доказательство развития атаки."

        parts = [
            "Возможные next techniques по Neo4j NEXT_TECHNIQUE graph; это гипотезы для ручной проверки, не подтверждённые действия."
        ]
        for step in steps[:8]:
            if not isinstance(step, dict):
                continue
            code = step.get("technique_id") or step.get("short_id") or "unknown"
            name = step.get("technique_name") or step.get("name") or "Unknown"
            sources = step.get("source_attack_classes") or [step.get("source_attack_class")]
            source_text = ", ".join(str(x) for x in sources if x) or "unknown"
            score = step.get("probability")
            if score is None:
                score = step.get("score")
            score_text = ""
            if score is not None:
                try:
                    score_text = f", score={float(score):.2f}"
                except Exception:
                    score_text = f", score={score}"
            parts.append(f"{code} ({name}) после {source_text}{score_text}.")
        return " ".join(parts)

    def _manual_validation_points(
        self,
        services: List[Dict[str, Any]],
        scan_targets: List[Dict[str, Any]],
        net: Dict[str, Any],
    ) -> List[str]:
        points = [
            "Сопоставить вывод ATLAS-Gen с исходным PCAP/Wireshark и логами целевого хоста.",
            "Проверить, что сессия остановлена и pcap_chunks_pending = 0; иначе LLM-отчёт может быть неполным.",
        ]
        for svc in services[:3]:
            points.append(
                f"Проверить доступность и журналы сервиса {svc.get('dst_ip')}:{svc.get('dst_port')}/proto {svc.get('protocol')}."
            )
        for scan in scan_targets[:2]:
            points.append(
                f"Проверить источник scanning {scan.get('src_ip')} и список портов на цели {scan.get('dst_ip')}."
            )
        if "spoofed/random-source" in str(net.get("spoofing_note_ru") or ""):
            points.append("Для DDoS-like окон не ограничиваться блокировкой одного IP; проверить признаки spoofed/random-source traffic.")
        return points

    def _recommendations_text(
        self,
        services: List[Dict[str, Any]],
        scan_targets: List[Dict[str, Any]],
        detected: List[Any],
        net: Dict[str, Any],
    ) -> str:
        lines = [
            "Ситуация: ATLAS-Gen обнаружил атакующую активность на уровне всей live-сессии после обработки всех PCAP chunks.",
            "",
            "Приоритетные действия:",
        ]
        step = 1

        if "DDoS" in set(detected):
            for svc in [s for s in services if "DDoS" in set(s.get("attack_types") or [])][:3]:
                lines.append(
                    f"{step}. Проверить защиту и доступность сервиса {svc.get('dst_ip')}:{svc.get('dst_port')}/proto {svc.get('protocol')}; "
                    "рассмотреть rate limiting, firewall/upstream filtering и контроль PPS/flow rate."
                )
                step += 1
        if "DoS" in set(detected):
            for svc in [s for s in services if "DoS" in set(s.get("attack_types") or [])][:2]:
                lines.append(
                    f"{step}. Для DoS/service-pressure на {svc.get('dst_ip')}:{svc.get('dst_port')} проверить количество соединений, логи сервиса и лимиты подключений."
                )
                step += 1
        if "scanning" in set(detected) or "Reconnaissance" in set(detected):
            for scan in scan_targets[:2]:
                lines.append(
                    f"{step}. Проверить источник сканирования {scan.get('src_ip')} -> {scan.get('dst_ip')}; при подтверждении несанкционированности ограничить доступ и проверить открытые сервисы."
                )
                step += 1

        lines.append(f"{step}. Сохранить session export и PCAP как evidence; сопоставить с firewall, web/DNS logs и журналами ОС.")
        step += 1
        lines.append(f"{step}. Не трактовать MITRE-сопоставления как доказательство успешной компрометации без внешней валидации.")

        return "\n".join(lines)

    def _limitations_text(self) -> str:
        return (
            "Отчёт основан на flow-признаках, ML-классификации, postprocess-детекторах и MITRE-сопоставлениях ATLAS-Gen. "
            "Он не доказывает успешную компрометацию, эксплуатацию уязвимости, фактический отказ сервиса или бизнес-критичность узла без проверки логов, PCAP и контекста инфраструктуры."
        )

    # ------------------------------------------------------------------
    # Bounded LLM notes
    # ------------------------------------------------------------------

    def _generate_llm_notes(self, payload: Dict[str, Any], model_name: str, timeout: int) -> Dict[str, Any]:
        compact = self._compact_for_llm(payload)
        prompt = self._build_strict_llm_prompt(compact)
        body = {
            "model": model_name,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Ты — строгий SOC-аналитик ATLAS-Gen. Используй только входной JSON. "
                        "Не добавляй факты, которых нет во входе. Верни только JSON. "
                        "Никаких emoji, декоративных символов, звездочек рейтинга или маркетинговых формулировок."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "temperature": 0.0,
            "top_p": 0.7,
            "repeat_penalty": 1.1,
            "options": {
                "num_predict": 700,
            },
        }
        response = requests.post(f"{self.ollama_url}/api/chat", json=body, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        raw_text = str(data.get("message", {}).get("content", "")).strip()
        parsed = self._extract_json_object(raw_text)
        notes = ""
        if isinstance(parsed, dict):
            notes = str(parsed.get("analyst_notes_ru") or "").strip()
        return {
            "llm_used": True,
            "raw_text": raw_text,
            "parsed_json": parsed if isinstance(parsed, dict) else None,
            "analyst_notes_ru": notes,
        }

    def _compact_for_llm(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        net = payload.get("network_context_summary") or {}
        return {
            "session": payload.get("live_session_summary") or {},
            "pcap_verdict": payload.get("pcap_verdict") or {},
            "risk_assessment": payload.get("risk_assessment") or {},
            "detected_attack_classes": payload.get("detected_attack_classes") or [],
            "alerts_preview": payload.get("alerts_preview") or [],
            "incidents_preview": payload.get("incidents_preview") or [],
            "top_attacked_services_by_flows": (net.get("top_attacked_services_by_flows") or [])[:5],
            "scan_targets": (net.get("scan_targets") or [])[:3],
            "network_context_summary": {
                "bot_like_confirmed_patterns": net.get("bot_like_confirmed_patterns") or [],
                "bot_like_summary": net.get("bot_like_summary") or {},
            },
            "bot_like_confirmed_patterns": payload.get("bot_like_confirmed_patterns") or [],
            "spoofing_note_ru": net.get("spoofing_note_ru"),
            "representative_attack_rows": (payload.get("representative_attack_rows") or [])[:5],
            "mitre_coverage": payload.get("mitre_coverage") or [],
            "predicted_next_steps": payload.get("predicted_next_steps") or [],
        }

    def _build_strict_llm_prompt(self, compact: Dict[str, Any]) -> str:
        payload_text = json.dumps(compact, ensure_ascii=False, indent=2)
        return f"""
Сформируй короткие дополнительные заметки SOC-аналитика на русском языке.

Верни строго JSON:
{{
  "analyst_notes_ru": "..."
}}

Правила:
- Не повторяй весь отчёт.
- Максимум 5 коротких предложений.
- Используй только данные JSON ниже.
- Не называй узел критически важным, если это прямо не указано в JSON.
- Не называй атаку APT, целевой, фокусированной кампанией или успешной компрометацией.
- Не утверждай, что порт 53 является production DNS-сервером; пиши только "порт 53/UDP".
- Если есть many_source_or_spoofed_flood, не рекомендуй блокировать только один source IP.
- Не используй emoji, markdown-таблицы, звездочки, декоративные символы.
- Не добавляй MITRE-техники вне JSON. Если упоминаешь MITRE-код, всегда пиши формат: T1498 (Network Denial of Service), T1499 (Endpoint Denial of Service), T1046 (Network Service Discovery). Не оставляй MITRE-коды без расшифровки.
- live_session_summary, pcap_verdict, alerts_preview и incidents_preview являются источником истины; заметки не должны им противоречить.
- Если multi_attack_detected=true, перечисли все detected_attack_types/groups и не своди отчёт к dominant_attack или SSH/T1110.
- Если во входе есть DDoS, DoS, scanning или Reconnaissance, не пиши, что это "не сканирование" или "не DoS/флуд".

JSON:
{payload_text}
""".strip()

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    def _is_attack_window(self, window: Dict[str, Any]) -> bool:
        verdict = str(window.get("final_file_verdict") or "")
        benign = {"Benign", "Benign-dominant", "Benign-dominant with minor suspicious noise"}
        return bool(
            window.get("detected_attack_types")
            or window.get("primary_attack_verdict")
            or window.get("attack_pattern_type")
            or (verdict and verdict not in benign)
        )

    def _safe_int(self, value: Any, default: int = 0) -> int:
        try:
            return int(value if value is not None else default)
        except Exception:
            return default

    def _safe_float(self, value: Any, default: float = 0.0) -> float:
        try:
            return float(value if value is not None else default)
        except Exception:
            return default

    def _sort_counter_dict(self, value: Dict[str, int]) -> Dict[str, int]:
        return dict(sorted(value.items(), key=lambda kv: kv[1], reverse=True))

    def _sanitize_text(self, text: str) -> str:
        text = text or ""
        # Remove emoji/decorative symbols and common overclaims.
        text = text.replace("целенаправленный сканирование", "сканирование")
        text = text.replace("целeнаправленное сканирование", "сканирование")
        text = text.replace("целенаправленное сканирование", "сканирование")
        text = text.replace("активный inbound port scan", "inbound port scan")
        text = text.replace("проверка на скрининг", "ручная проверка активности")
        text = text.replace("фокусированная атака", "несколько атакующих окон направлены на один целевой хост")
        text = text.replace("все техники задействованы", "сессия сопоставлена с MITRE-техниками")
        text = text.replace("Обнаружен сканирование", "Обнаружено сканирование")
        text = text.replace("это T1046", "событие сопоставлено с T1046 (Network Service Discovery)")
        text = text.replace("это T1498", "событие сопоставлено с T1498 (Network Denial of Service)")
        text = text.replace("это T1499", "событие сопоставлено с T1499 (Endpoint Denial of Service)")
        text = text.replace("Активны техники", "Сессия сопоставлена с MITRE-техниками")
        text = text.replace("активны техники", "сессия сопоставлена с MITRE-техниками")
        text = text.replace("T1046.", "T1046 (Network Service Discovery).")
        text = text.replace("T1498.", "T1498 (Network Denial of Service).")
        text = text.replace("T1499.", "T1499 (Endpoint Denial of Service).")

        text = re.sub(r"[\U0001F300-\U0001FAFF]", "", text)
        text = text.replace("APT-подоб", "сложн")
        replacements = {
            "критически важный сервер": "целевой узел",
            "критически важен": "требует проверки роли",
            "целенаправленная атака": "атакующая активность",
            "успешная компрометация": "возможная компрометация, требующая проверки",
            "точно": "по текущим данным",
            "обязательно": "рекомендуется",
        }
        for old, new in replacements.items():
            text = text.replace(old, new)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    def _extract_json_object(self, text: str) -> Optional[Dict[str, Any]]:
        text = (text or "").strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:].strip()
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            pass
        first = text.find("{")
        last = text.rfind("}")
        if first == -1 or last <= first:
            return None
        try:
            parsed = json.loads(text[first:last + 1])
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None



# ---------------------------------------------------------------------------
# Session report grounding helpers
# ---------------------------------------------------------------------------

def _atlas_llm_append_group(groups: List[str], group: Any) -> None:
    text = str(group or "").strip()
    if text and text not in groups:
        groups.append(text)


def _atlas_llm_groups_from_text(value: Any) -> List[str]:
    text = str(value or "")
    low = text.lower()
    groups: List[str] = []

    if re.search(r"\bddos\b", low) or "ддос" in low:
        _atlas_llm_append_group(groups, "DDoS")
    if (
        re.search(r"(?<!d)\bdos\b", low)
        or "service_pressure" in low
        or "single_source_service_pressure" in low
    ):
        _atlas_llm_append_group(groups, "DoS")
    if "scanning" in low or "port_scan" in low or re.search(r"\bscan\b", low) or "скан" in low:
        _atlas_llm_append_group(groups, "scanning")
    if "reconnaissance" in low or re.search(r"\brecon\b", low) or "развед" in low:
        _atlas_llm_append_group(groups, "Reconnaissance")
    if "brute force" in low or "bruteforce" in low or "brute_force" in low or "ssh_bruteforce" in low:
        _atlas_llm_append_group(groups, "Brute Force")
    if "password" in low or "ssh_password" in low or "подбор парол" in low:
        _atlas_llm_append_group(groups, "password")

    return groups


def _atlas_llm_add_detected_value(groups: List[str], value: Any, *, allow_raw: bool = True) -> None:
    if value is None:
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            _atlas_llm_add_detected_value(groups, item, allow_raw=allow_raw)
        return
    if isinstance(value, dict):
        for key in ["class_name", "attack_class", "verdict", "dominant_verdict", "primary_attack_verdict"]:
            if key in value:
                _atlas_llm_add_detected_value(groups, value.get(key), allow_raw=allow_raw)
        return

    text = str(value).strip()
    if not text or text in {"-", "—", "None", "null"}:
        return

    found = _atlas_llm_groups_from_text(text)
    if found:
        for group in found:
            _atlas_llm_append_group(groups, group)
        return

    if allow_raw and len(text) <= 80:
        _atlas_llm_append_group(groups, text)


def _atlas_llm_detected_groups(payload: Dict[str, Any]) -> List[str]:
    groups: List[str] = []
    if not isinstance(payload, dict):
        return groups

    verdict = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
    risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
    summary = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
    if not summary:
        summary = payload.get("session") if isinstance(payload.get("session"), dict) else {}

    for source in [
        verdict.get("detected_attack_types"),
        summary.get("detected_attack_types"),
        payload.get("detected_attack_classes"),
        risk.get("dominant_attack_class"),
        summary.get("dominant_attack"),
    ]:
        _atlas_llm_add_detected_value(groups, source)

    for key in ["alerts_preview", "incidents_preview"]:
        for item in payload.get(key) or []:
            if not isinstance(item, dict):
                continue
            joined = " ".join(
                str(item.get(k) or "")
                for k in ["title", "summary", "target_key", "category", "severity"]
            )
            _atlas_llm_add_detected_value(groups, joined, allow_raw=False)

    return groups


def _atlas_llm_multi_attack_detected(payload: Dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    verdict = payload.get("pcap_verdict") if isinstance(payload.get("pcap_verdict"), dict) else {}
    risk = payload.get("risk_assessment") if isinstance(payload.get("risk_assessment"), dict) else {}
    summary = payload.get("live_session_summary") if isinstance(payload.get("live_session_summary"), dict) else {}
    if not summary:
        summary = payload.get("session") if isinstance(payload.get("session"), dict) else {}
    return bool(
        verdict.get("multi_attack_detected")
        or risk.get("multi_attack_detected")
        or summary.get("multi_attack_detected")
    )


def _atlas_llm_group_is_auth(group: Any) -> bool:
    low = str(group or "").strip().lower()
    return low in {
        "brute force",
        "brute force ssh",
        "password",
        "подбор пароля",
        "подбор пароля ssh",
    }


def _atlas_llm_group_is_non_auth(group: Any) -> bool:
    low = str(group or "").strip().lower()
    return low in {"ddos", "dos", "scanning", "reconnaissance", "сканирование", "разведка"}


def _atlas_llm_has_auth_marker(payload: Dict[str, Any]) -> bool:
    for key in ["alerts_preview", "incidents_preview"]:
        for item in payload.get(key) or []:
            if not isinstance(item, dict):
                continue
            target_key = str(item.get("target_key") or "")
            joined = " ".join(str(item.get(k) or "") for k in ["title", "summary", "target_key"]).lower()
            if target_key.startswith("auth:ssh:"):
                return True
            if "ssh" in joined and ("brute force" in joined or "password" in joined or "credential" in joined):
                return True
    return False


def _atlas_llm_is_auth_only_payload(payload: Dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    if _atlas_llm_multi_attack_detected(payload):
        return False

    groups = _atlas_llm_detected_groups(payload)
    if any(_atlas_llm_group_is_non_auth(group) for group in groups):
        return False
    if groups and not all(_atlas_llm_group_is_auth(group) for group in groups):
        return False

    return any(_atlas_llm_group_is_auth(group) for group in groups) or _atlas_llm_has_auth_marker(payload)


def _atlas_llm_group_mentioned_in_text(group: Any, text: str) -> bool:
    low = str(text or "").lower()
    group_text = str(group or "").strip().lower()
    if not low or not group_text:
        return False

    if group_text == "ddos":
        return "ddos" in low or "t1498" in low
    if group_text == "dos":
        return bool(re.search(r"(^|[^a-z])dos([^a-z]|$)", low)) or "t1499" in low or "endpoint denial of service" in low
    if group_text == "scanning":
        return "scan" in low or "t1046" in low or "скан" in low
    if group_text == "reconnaissance":
        return "recon" in low or "t1595" in low or "развед" in low or "active scanning" in low
    if group_text in {"brute force", "brute force ssh"}:
        return "brute" in low or "t1110" in low
    if group_text == "password":
        return "password" in low or "парол" in low or "t1110" in low

    return group_text in low


def _atlas_llm_safe_notes_for_payload(text: str, payload: Dict[str, Any]) -> str:
    notes = str(text or "").strip()
    if not notes:
        return ""

    groups = _atlas_llm_detected_groups(payload)
    if not (_atlas_llm_multi_attack_detected(payload) or len(groups) > 1):
        return notes

    low = notes.lower()
    contradictory = (
        "только ssh" in low
        or "только t1110" in low
        or "не скан" in low
        or "не dos" in low
        or "не ddos" in low
        or "не флуд" in low
        or "not scan" in low
        or "not dos" in low
        or "not ddos" in low
        or "not flood" in low
    )
    missing_groups = [group for group in groups if not _atlas_llm_group_mentioned_in_text(group, notes)]
    if not contradictory and not missing_groups:
        return notes

    groups_text = ", ".join(groups) if groups else "несколько классов активности"
    prefix = "Дополнительная заметка"
    if missing_groups:
        prefix = f"Дополнительная заметка: LLM notes неполные и не упоминают группы: {', '.join(missing_groups)}"
    return (
        f"{prefix}. live_session_summary, alerts и incidents указывают на mixed/multi-attack сессию. "
        f"Подтверждённые группы активности: {groups_text}. "
        "dominant_attack отражает преобладающий класс по flow/counts и не отменяет остальные incidents/classes; "
        "каждую группу нужно проверять по PCAP evidence и связанным alerts/incidents."
    )


# === ATLAS-GEN LLM AUTH REPORT POLISH PATCH4 START ===
# Presentation/reporting-only patch:
# - does not change detection;
# - does not change postprocess;
# - does not change Telegram/frontend/retention/capture/evidence export;
# - makes live LLM report understand SSH Brute Force/password as T1110 credential-access activity.

def _atlas_llm_p4_proto(value):
    text = str(value if value is not None else "").strip()
    if text == "6":
        return "TCP"
    if text == "17":
        return "UDP"
    if text == "1":
        return "ICMP"
    return text or "—"


def _atlas_llm_p4_clean_text(value):
    import re

    text = str(value if value is not None else "")

    def _proto_repl(match):
        ip = match.group("ip")
        port = match.group("port")
        proto = _atlas_llm_p4_proto(match.group("proto"))
        return f"{ip}:{port}/{proto}"

    text = re.sub(
        r"(?P<ip>\d+\.\d+\.\d+\.\d+):(?P<port>\d+)/proto\s+(?P<proto>\d+)",
        _proto_repl,
        text,
    )

    text = text.replace("/proto 6", "/TCP")
    text = text.replace("/proto 17", "/UDP")
    text = text.replace("proto 6", "TCP")
    text = text.replace("proto 17", "UDP")

    text = text.replace("model-ready flow", "flow, готовых для модели")
    text = text.replace("model-ready", "готовых для модели")

    text = text.replace("Mixed attack-like traffic", "смешанная подозрительная активность")
    text = text.replace("high-frequency", "высокочастотные")
    text = text.replace("low-rate", "низкоинтенсивные")
    text = text.replace("password-guessing", "подбор пароля")
    text = text.replace("brute-force pattern", "паттерн перебора")
    text = text.replace("source_pattern", "паттерн источников")

    text = text.replace("Brute Force, password", "Brute Force SSH и подбор пароля")
    text = text.replace("password, Brute Force", "подбор пароля и Brute Force SSH")

    return text


def _atlas_llm_p4_parse_auth_key(target_key):
    text = str(target_key or "").strip()
    if not text.startswith("auth:ssh:"):
        return {}

    rest = text[len("auth:ssh:"):]
    try:
        src, right = rest.split("->", 1)
        parts = right.rsplit(":", 2)
        if len(parts) == 3:
            dst, port, proto = parts
        else:
            dst, port, proto = right, "22", "6"

        return {
            "src_ip": src.strip(),
            "dst_ip": dst.strip(),
            "dst_port": str(port).strip() or "22",
            "protocol": str(proto).strip() or "6",
            "protocol_label": _atlas_llm_p4_proto(proto),
            "service": "SSH",
        }
    except Exception:
        return {}


def _atlas_llm_p4_detected_set(payload):
    return set(_atlas_llm_detected_groups(payload))


def _atlas_llm_p4_is_auth_payload(payload):
    return _atlas_llm_is_auth_only_payload(payload)


def _atlas_llm_p4_auth_targets(payload):
    targets = {}
    net = payload.get("network_context_summary") or {}

    # First, prefer exact auth:ssh keys from alerts/incidents.
    for key in ["alerts_preview", "incidents_preview"]:
        for item in payload.get(key) or []:
            if not isinstance(item, dict):
                continue

            parsed = _atlas_llm_p4_parse_auth_key(item.get("target_key"))
            if not parsed:
                continue

            k = (
                parsed.get("src_ip"),
                parsed.get("dst_ip"),
                parsed.get("dst_port"),
                parsed.get("protocol"),
            )

            slot = targets.setdefault(k, dict(parsed))
            summary = str(item.get("summary") or "")

            import re
            m = re.search(r"flows\s*=\s*(\d+)", summary, flags=re.IGNORECASE)
            if m:
                slot["flow_count"] = max(int(slot.get("flow_count") or 0), int(m.group(1)))

            m = re.search(r"unique_src_ports\s*=\s*(\d+)", summary, flags=re.IGNORECASE)
            if m:
                slot["unique_src_ports"] = max(int(slot.get("unique_src_ports") or 0), int(m.group(1)))

    # Then enrich with aggregated service flow count, usually 192.168.100.10:22/proto 6.
    for svc in net.get("top_attacked_services_by_flows") or []:
        if not isinstance(svc, dict):
            continue

        port = str(svc.get("dst_port") or "")
        proto = str(svc.get("protocol") or "")

        if port != "22" or proto != "6":
            continue

        for k, slot in targets.items():
            if slot.get("dst_ip") == str(svc.get("dst_ip")):
                slot["flow_count"] = max(
                    int(slot.get("flow_count") or 0),
                    int(svc.get("flow_count") or 0),
                )

    # If alerts did not expose source, fallback to service-only auth target.
    if not targets:
        for svc in net.get("top_attacked_services_by_flows") or []:
            if not isinstance(svc, dict):
                continue

            port = str(svc.get("dst_port") or "")
            proto = str(svc.get("protocol") or "")

            if port == "22" and proto == "6":
                k = ("unknown-src", str(svc.get("dst_ip") or "unknown-dst"), "22", "6")
                targets[k] = {
                    "src_ip": "unknown-src",
                    "dst_ip": str(svc.get("dst_ip") or "unknown-dst"),
                    "dst_port": "22",
                    "protocol": "6",
                    "protocol_label": "TCP",
                    "service": "SSH",
                    "flow_count": int(svc.get("flow_count") or 0),
                }

    return list(targets.values())


def _atlas_llm_p4_counts(payload):
    counts = {}
    for item in payload.get("detected_attack_classes") or []:
        if not isinstance(item, dict):
            continue
        cls = str(item.get("class_name") or "")
        if cls:
            counts[cls] = int(item.get("count") or 0)

    verdict = payload.get("pcap_verdict") or {}
    detected = verdict.get("detected_attack_types") or []
    if isinstance(detected, list):
        for cls in detected:
            counts.setdefault(str(cls), 0)

    return counts


def _atlas_llm_p4_auth_report(self, payload, base_report):
    meta = payload.get("pcap_meta") or {}
    risk = payload.get("risk_assessment") or {}
    verdict = payload.get("pcap_verdict") or {}

    session_id = meta.get("session_id") or meta.get("filename") or "unknown-session"
    risk_level = risk.get("risk_level") or "Не определён"
    dominant = risk.get("dominant_attack_class") or "Brute Force"
    total_flows = int(meta.get("model_ready_flow_count") or 0)

    targets = _atlas_llm_p4_auth_targets(payload)
    counts = _atlas_llm_p4_counts(payload)

    bf_count = int(counts.get("Brute Force") or 0)
    pw_count = int(counts.get("password") or 0)

    target = targets[0] if targets else {}
    src = target.get("src_ip") or "не определён"
    dst = target.get("dst_ip") or "не определена"
    port = target.get("dst_port") or "22"
    proto = target.get("protocol_label") or _atlas_llm_p4_proto(target.get("protocol") or "6")
    target_flows = int(target.get("flow_count") or total_flows or 0)

    detected_parts = []
    if bf_count:
        detected_parts.append(f"Brute Force SSH — {bf_count} flow")
    elif "Brute Force" in _atlas_llm_p4_detected_set(payload):
        detected_parts.append("Brute Force SSH")

    if pw_count:
        detected_parts.append(f"подбор пароля SSH — {pw_count} flow")
    elif "password" in _atlas_llm_p4_detected_set(payload):
        detected_parts.append("подбор пароля SSH")

    detected_text = "; ".join(detected_parts) if detected_parts else "активность подбора учётных данных по SSH"

    executive = (
        f"Live-сессия {session_id} завершена. ATLAS-Gen выявил активность подбора учётных данных по SSH. "
        f"Общий риск: {risk_level}. Доминирующий тип: {dominant}. "
        f"Обнаруженные типы: {detected_text}. "
        f"Основное направление: {src} → {dst}:{port}/{proto}. "
        f"Обработано {total_flows} flow, готовых для модели."
    )

    confirmed_lines = [
        "Подтверждённые признаки:",
        f"- Основной сервис аутентификации: {dst}:{port}/{proto}.",
        f"- Источник: {src}.",
        f"- Суммарно по сервису: {target_flows} flow.",
    ]

    if bf_count:
        confirmed_lines.append(f"- Brute Force SSH: {bf_count} flow с плотной серией коротких SSH-подключений.")
    if pw_count:
        confirmed_lines.append(f"- Подбор пароля SSH: {pw_count} flow с менее интенсивными повторными подключениями.")

    confirmed_lines.append(
        "- По сетевым flow нельзя доказать успешность входа; успешность проверяется только по журналам SSH/OpenSSH целевого хоста."
    )

    plain = (
        "Простыми словами: система видит не сканирование портов и не DoS-флуд, а повторные SSH-подключения "
        "к сервису аутентификации. Такой паттерн соответствует попыткам подбора учётных данных. "
        "T1110 показывает технику Brute Force в MITRE ATT&CK, но не доказывает успешную компрометацию без проверки журналов входа."
    )

    classes_text = (
        "Brute Force SSH — интенсивные повторные SSH-подключения от одного источника к одному сервису аутентификации. "
        "Подбор пароля SSH — менее плотные повторные попытки входа. "
        "Оба класса относятся к поведению подбора учётных данных и требуют проверки логов целевого хоста."
    )

    mitre_text = (
        "T1110 (Brute Force): техника MITRE ATT&CK для попыток подбора или перебора учётных данных. "
        "В этой сессии она применена к SSH-аутентификации на порту 22/TCP. "
        "Это сопоставление является аналитическим индикатором, а не доказательством успешного входа."
    )

    next_steps = (
        "Вероятные следующие шаги нарушителя после успешного подбора пароля: интерактивный вход, закрепление доступа, "
        "сбор информации о системе и попытки повышения привилегий. В текущих данных эти шаги не доказаны; их нужно искать "
        "в журналах SSH/OpenSSH, Windows Event Log и последующих сетевых соединениях."
    )

    manual_points = [
        "Проверить журналы SSH/OpenSSH на целевом хосте: успешные и неуспешные попытки входа, имя пользователя, время событий.",
        f"Сопоставить PCAP evidence с направлением {src} → {dst}:{port}/{proto}.",
        "Проверить, был ли успешный вход после серии отказов; по зашифрованному SSH-трафику это напрямую не видно.",
        "Проверить, не является ли источник легитимным администратором или автоматизированным health-check.",
        "Сохранить evidence ZIP и использовать manifest.json как перечень PCAP/metadata доказательств.",
    ]

    recommendations = (
        "Ситуация: ATLAS-Gen обнаружил SSH-активность подбора учётных данных на уровне live-сессии.\n\n"
        "Приоритетные действия:\n"
        f"1. Проверить на целевом хосте журналы SSH/OpenSSH для {dst}:{port}/{proto}: неуспешные входы, успешные входы и пользователя AtlasUser.\n"
        f"2. Проверить источник {src}: легитимный администратор, тестовая Kali-машина или несанкционированный узел.\n"
        "3. При неподтверждённой легитимности временно ограничить источник на firewall и включить ограничения частоты входа.\n"
        "4. Усилить политику паролей, отключить парольный SSH-вход при возможности и использовать ключи/MFA.\n"
        "5. Сохранить evidence ZIP и не трактовать T1110 как доказательство успешной компрометации без host-логов."
    )

    patched = dict(base_report)
    patched.update({
        "executive_summary_ru": executive,
        "confirmed_findings_ru": "\n".join(confirmed_lines),
        "plain_language_interpretation_ru": plain,
        "detected_classes_explanation_ru": classes_text,
        "mitre_explanation_ru": mitre_text,
        "next_steps_explanation_ru": next_steps,
        "manual_validation_points_ru": manual_points,
        "recommendation_text_ru": recommendations,
    })

    return patched


_atlas_llm_p4_prev_build_narrative_payload = LiveLLMReportService._build_narrative_payload
_atlas_llm_p4_prev_deterministic_report = LiveLLMReportService._deterministic_report
_atlas_llm_p4_prev_build_strict_llm_prompt = LiveLLMReportService._build_strict_llm_prompt
_atlas_llm_p4_prev_sanitize_text = LiveLLMReportService._sanitize_text


def _atlas_llm_p4_build_narrative_payload(self, *args, **kwargs):
    payload = _atlas_llm_p4_prev_build_narrative_payload(self, *args, **kwargs)

    if _atlas_llm_p4_is_auth_payload(payload):
        net = payload.setdefault("network_context_summary", {})
        net["auth_targets"] = _atlas_llm_p4_auth_targets(payload)
        net["spoofing_note_ru"] = (
            "Для SSH Brute Force/password-сценария признаки spoofed/random-source flood не используются; "
            "проверка должна опираться на PCAP и журналы аутентификации."
        )

        for svc in net.get("top_attacked_services_by_flows") or []:
            if isinstance(svc, dict) and str(svc.get("dst_port")) == "22" and str(svc.get("protocol")) == "6":
                svc["protocol_label"] = "TCP"
                svc["source_pattern"] = "ssh_credential_attempts"

    return payload


def _atlas_llm_p4_deterministic_report(self, payload):
    base = _atlas_llm_p4_prev_deterministic_report(self, payload)

    if _atlas_llm_p4_is_auth_payload(payload):
        base = _atlas_llm_p4_auth_report(self, payload, base)

    # Clean remaining protocol/English artifacts from human-facing fields.
    for key, value in list(base.items()):
        if isinstance(value, str):
            base[key] = _atlas_llm_p4_clean_text(value)
        elif isinstance(value, list):
            base[key] = [
                _atlas_llm_p4_clean_text(x) if isinstance(x, str) else x
                for x in value
            ]

    return base


def _atlas_llm_p4_build_strict_llm_prompt(self, compact):
    prompt = _atlas_llm_p4_prev_build_strict_llm_prompt(self, compact)

    if not _atlas_llm_p4_is_auth_payload(compact):
        return prompt

    addition = """

Дополнительные правила для SSH credential-access:
- Если во входе есть Brute Force, password, auth_targets или T1110, описывай это как SSH-подбор учётных данных.
- Для T1110 всегда пиши: T1110 (Brute Force).
- Для T1595 всегда пиши: T1595 (Active Scanning).
- Для порта 22/proto 6 пиши только 22/TCP.
- Не называй SSH Brute Force DoS, DDoS, flood или scan.
- Не используй английские технические фразы high-frequency, password-guessing, brute-force pattern, source_pattern в русском отчёте.
""".strip()

    return prompt + "\n\n" + addition


def _atlas_llm_p4_sanitize_text(self, text):
    cleaned = _atlas_llm_p4_prev_sanitize_text(self, text)
    return _atlas_llm_p4_clean_text(cleaned)


LiveLLMReportService._build_narrative_payload = _atlas_llm_p4_build_narrative_payload
LiveLLMReportService._deterministic_report = _atlas_llm_p4_deterministic_report
LiveLLMReportService._build_strict_llm_prompt = _atlas_llm_p4_build_strict_llm_prompt
LiveLLMReportService._sanitize_text = _atlas_llm_p4_sanitize_text
# === ATLAS-GEN LLM AUTH REPORT POLISH PATCH4 END ===



# === ATLAS-GEN LLM AUTH REPORT PATCH4.1 START ===
# Reporting-only safety patch:
# - removes false T1498/T1499/DoS/flood mentions from auth/T1110 LLM report outputs;
# - does not change detection, alerts, incidents, Telegram, frontend, retention, capture, evidence ZIP, ML model or SQLite schema.

def _atlas_llm_p41_is_auth_report(report):
    if not isinstance(report, dict):
        return False

    source = report.get("source_payload") if isinstance(report.get("source_payload"), dict) else {}
    if source:
        return _atlas_llm_p4_is_auth_payload(source)

    joined = " ".join(str(report.get(k) or "") for k in [
        "executive_summary_ru",
        "confirmed_findings_ru",
        "plain_language_interpretation_ru",
        "detected_classes_explanation_ru",
        "mitre_explanation_ru",
        "next_steps_explanation_ru",
        "recommendation_text_ru",
        "llm_additional_notes_ru",
    ]).lower()

    if any(marker in joined for marker in ["ddos", " dos", "scanning", "reconnaissance", "скан", "развед"]):
        return False

    return (
        ("t1110" in joined and "ssh" in joined)
        or ("brute force" in joined and "ssh" in joined)
        or ("password" in joined and "ssh" in joined)
    )


def _atlas_llm_p41_clean_auth_text(value):
    text = str(value if value is not None else "")

    replacements = {
        "T1499 (Endpoint Denial of Service)": "",
        "T1498 (Network Denial of Service)": "",
        "T1499": "",
        "T1498": "",
        "Endpoint Denial of Service": "",
        "Network Denial of Service": "",
        "DoS-флуд": "перегрузка сервиса",
        "DoS": "перегрузка сервиса",
        "DDoS": "массовая перегрузка сервиса",
        "flood": "массовая перегрузка",
        "random-source": "массовая подмена источников",
        "source_pattern": "паттерн источника",
        "password-guessing": "подбор пароля",
        "brute-force pattern": "паттерн перебора",
        "high-frequency": "высокочастотные",
    }

    for old, new in replacements.items():
        text = text.replace(old, new)

    # Clean accidental double spaces/punctuation after removing technique names.
    while "  " in text:
        text = text.replace("  ", " ")

    text = text.replace("( )", "")
    text = text.replace("() ", "")
    text = text.replace(" ,", ",")
    text = text.replace(" .", ".")
    text = text.replace("— .", "—")
    return text.strip()


def _atlas_llm_p41_auth_additional_note(report):
    session_id = str(report.get("session_id") or "").strip() or "unknown-session"

    direction = "192.168.100.20 → 192.168.100.10:22/TCP"
    summary = str(report.get("executive_summary_ru") or "")

    import re
    m = re.search(r"Основное направление:\s*([^\.]+)", summary)
    if m:
        direction = m.group(1).strip()

    return (
        f"Дополнительная заметка по сессии {session_id}: обнаружена SSH-активность подбора учётных данных "
        f"по направлению {direction}. Основная техника MITRE ATT&CK: T1110 (Brute Force). "
        "Отчёт не доказывает успешный вход; успешность проверяется по журналам SSH/OpenSSH и host-логам. "
        "Рекомендуется сопоставить PCAP evidence, alert/incidents и журналы целевого хоста."
    )


def _atlas_llm_p41_scrub_obj(obj):
    if isinstance(obj, dict):
        return {k: _atlas_llm_p41_scrub_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_atlas_llm_p41_scrub_obj(v) for v in obj]
    if isinstance(obj, str):
        return _atlas_llm_p41_clean_auth_text(obj)
    return obj


_atlas_llm_p41_prev_generate_report = LiveLLMReportService.generate_report


async def _atlas_llm_p41_generate_report(self, *args, **kwargs):
    import json

    report = await _atlas_llm_p41_prev_generate_report(self, *args, **kwargs)

    if not _atlas_llm_p41_is_auth_report(report):
        return report

    # Clean human-facing fields.
    human_keys = [
        "executive_summary_ru",
        "confirmed_findings_ru",
        "plain_language_interpretation_ru",
        "detected_classes_explanation_ru",
        "mitre_explanation_ru",
        "next_steps_explanation_ru",
        "recommendation_text_ru",
        "limitations_ru",
    ]

    for key in human_keys:
        if key in report and isinstance(report.get(key), str):
            report[key] = _atlas_llm_p41_clean_auth_text(report.get(key))

    # Force MITRE explanation for auth sessions to T1110 only.
    report["mitre_explanation_ru"] = (
        "T1110 (Brute Force): техника MITRE ATT&CK для попыток подбора или перебора учётных данных. "
        "В этой сессии она применена к SSH-аутентификации на порту 22/TCP. "
        "Это аналитическое сопоставление, а не доказательство успешного входа."
    )

    safe_note = _atlas_llm_p41_auth_additional_note(report)
    report["llm_additional_notes_ru"] = safe_note
    report["parsed_json"] = {"analyst_notes_ru": safe_note}
    report["raw_text"] = json.dumps({"analyst_notes_ru": safe_note}, ensure_ascii=False, indent=2)

    # Clean debug source payload too, because frontend may scan report JSON for MITRE IDs.
    if isinstance(report.get("source_payload"), dict):
        report["source_payload"] = _atlas_llm_p41_scrub_obj(report.get("source_payload"))

        net = report["source_payload"].get("network_context_summary")
        if isinstance(net, dict):
            net["spoofing_note_ru"] = (
                "Для SSH Brute Force/password-сценария признаки массовой подмены источников не используются; "
                "проверка должна опираться на PCAP и журналы аутентификации."
            )

    return report


LiveLLMReportService.generate_report = _atlas_llm_p41_generate_report
# === ATLAS-GEN LLM AUTH REPORT PATCH4.1 END ===

