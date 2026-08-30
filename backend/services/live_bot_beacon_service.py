from __future__ import annotations

from datetime import datetime, timezone
from statistics import median
from typing import Any, Dict, List, Optional, Tuple


class LiveBotBeaconService:
    """Correlates Stage 1 Bot-like candidates across live windows."""

    MIN_CANDIDATE_WINDOWS = 3
    MIN_TOTAL_CANDIDATE_FLOWS = 6
    MIN_SPAN_SECONDS = 60.0
    MAX_UNIQUE_DST_PORTS = 3
    MIN_INTERVAL_SECONDS = 20.0
    MAX_INTERVAL_SECONDS = 60.0
    MAX_INTERVAL_JITTER_SECONDS = 15.0
    MISSING_TIME_MIN_WINDOWS = 4
    MISSING_TIME_MIN_FLOWS = 8

    LABEL = "Bot-like / C2-like beaconing"
    PATTERN_TYPE = "confirmed_bot_like_beaconing"
    CAVEAT = (
        "Network-flow evidence indicates Bot-like / C2-like beaconing; "
        "it does not prove malware infection."
    )

    def evaluate(
        self,
        session_id: str,
        current_window_payload: Dict[str, Any],
        previous_windows: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        current = self._safe_dict(current_window_payload)
        if not current:
            return {}

        windows: List[Dict[str, Any]] = []
        for window in previous_windows or []:
            if isinstance(window, dict):
                windows.append(window)
        windows.append(current)

        observations: List[Dict[str, Any]] = []
        current_group_keys = set()

        for index, window in enumerate(windows):
            is_current = window is current
            window_time = self._window_time(window)
            window_id = str(window.get("window_id") or f"{session_id}_window_{index}")
            chunk_path = str(window.get("chunk_path") or "")

            for candidate in self._extract_candidates(window):
                obs = self._normalize_candidate(
                    candidate=candidate,
                    window_id=window_id,
                    chunk_path=chunk_path,
                    window_time=window_time,
                )
                if not obs:
                    continue
                observations.append(obs)
                if is_current:
                    current_group_keys.add(obs["group_key"])

        if not current_group_keys:
            return {}

        groups: Dict[Tuple[str, str, int], List[Dict[str, Any]]] = {}
        for obs in observations:
            groups.setdefault(obs["group_key"], []).append(obs)

        confirmed_patterns: List[Dict[str, Any]] = []
        for group_key in sorted(current_group_keys):
            pattern = self._confirm_group(group_key, groups.get(group_key, []))
            if pattern:
                confirmed_patterns.append(pattern)

        if not confirmed_patterns:
            return {}

        return {
            "bot_detection_stage": "confirmed",
            "bot_like_confirmed_patterns": confirmed_patterns,
            "postprocess_summary": {
                "bot_detection_stage": "confirmed",
                "bot_like_confirmed_patterns": confirmed_patterns,
            },
        }

    def _extract_candidates(self, window: Dict[str, Any]) -> List[Dict[str, Any]]:
        postprocess = self._safe_dict(window.get("postprocess_summary"))
        candidates = window.get("bot_like_candidates")
        if not isinstance(candidates, list):
            candidates = postprocess.get("bot_like_candidates")
        if not isinstance(candidates, list):
            return []
        return [item for item in candidates if isinstance(item, dict)]

    def _normalize_candidate(
        self,
        *,
        candidate: Dict[str, Any],
        window_id: str,
        chunk_path: str,
        window_time: Tuple[Optional[datetime], Optional[str]],
    ) -> Optional[Dict[str, Any]]:
        src_ip = str(candidate.get("src_ip") or "").strip()
        dst_ip = str(candidate.get("dst_ip") or "").strip()
        protocol = self._normalize_protocol(candidate.get("protocol"))
        if not src_ip or not dst_ip or protocol != 6:
            return None

        dst_ports = self._normalize_ports(candidate.get("dst_ports"))
        if not dst_ports:
            dst_ports = self._normalize_ports([candidate.get("dst_port")])
        if not dst_ports:
            return None

        flow_count = self._to_int(candidate.get("flow_count"), default=1)
        if flow_count <= 0:
            flow_count = 1

        timestamp_dt, timestamp_iso = window_time
        return {
            "group_key": (src_ip, dst_ip, protocol),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "dst_ports": dst_ports,
            "flow_count": flow_count,
            "total_bytes": self._optional_int(candidate.get("total_bytes")),
            "total_pkts": self._optional_int(candidate.get("total_pkts")),
            "window_id": window_id,
            "chunk_path": chunk_path,
            "timestamp_dt": timestamp_dt,
            "timestamp_iso": timestamp_iso,
        }

    def _confirm_group(
        self,
        group_key: Tuple[str, str, int],
        observations: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        if not observations:
            return None

        src_ip, dst_ip, protocol = group_key
        ports = sorted({port for obs in observations for port in obs.get("dst_ports", [])})
        if len(ports) == 0 or len(ports) > self.MAX_UNIQUE_DST_PORTS:
            return None

        window_ids = self._unique([obs.get("window_id") for obs in observations])
        candidate_windows = len(window_ids)
        total_candidate_flows = sum(self._to_int(obs.get("flow_count"), default=0) for obs in observations)
        if any(self._to_int(obs.get("flow_count"), default=0) > 6 for obs in observations):
            return None

        if candidate_windows < self.MIN_CANDIDATE_WINDOWS:
            return None
        if total_candidate_flows < self.MIN_TOTAL_CANDIDATE_FLOWS:
            return None

        times = sorted(
            [obs["timestamp_dt"] for obs in observations if isinstance(obs.get("timestamp_dt"), datetime)]
        )
        span_seconds: Optional[float] = None
        median_interval_sec: Optional[float] = None
        interval_jitter_sec: Optional[float] = None

        if len(times) >= 2:
            span_seconds = (times[-1] - times[0]).total_seconds()
            if span_seconds < self.MIN_SPAN_SECONDS:
                return None

            intervals = [
                (times[i] - times[i - 1]).total_seconds()
                for i in range(1, len(times))
            ]
            if intervals:
                median_interval_sec = float(median(intervals))
                deviations = [abs(delta - median_interval_sec) for delta in intervals]
                interval_jitter_sec = float(median(deviations)) if deviations else 0.0

                if not (self.MIN_INTERVAL_SECONDS <= median_interval_sec <= self.MAX_INTERVAL_SECONDS):
                    return None
                if interval_jitter_sec > self.MAX_INTERVAL_JITTER_SECONDS:
                    return None
        else:
            if candidate_windows < self.MISSING_TIME_MIN_WINDOWS:
                return None
            if total_candidate_flows < self.MISSING_TIME_MIN_FLOWS:
                return None

        total_bytes = self._sum_optional(obs.get("total_bytes") for obs in observations)
        total_pkts = self._sum_optional(obs.get("total_pkts") for obs in observations)
        evidence_chunk_paths = self._unique([obs.get("chunk_path") for obs in observations if obs.get("chunk_path")])

        first_seen_at = times[0].isoformat() if times else self._first_iso(observations)
        last_seen_at = times[-1].isoformat() if times else self._last_iso(observations)

        pattern = {
            "pattern_type": self.PATTERN_TYPE,
            "detection_stage": "confirmed",
            "label": self.LABEL,
            "internal_attack_class": "Bot",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "dst_ports": ports,
            "candidate_windows": candidate_windows,
            "total_candidate_flows": total_candidate_flows,
            "first_seen_at": first_seen_at,
            "last_seen_at": last_seen_at,
            "span_seconds": self._round_optional(span_seconds),
            "median_interval_sec": self._round_optional(median_interval_sec),
            "interval_jitter_sec": self._round_optional(interval_jitter_sec),
            "evidence_window_ids": window_ids,
            "evidence_chunk_paths": evidence_chunk_paths,
            "reason": (
                "Repeated low-volume TCP communication from one source to one "
                "destination across multiple windows with a small stable "
                "destination-port set and approximately periodic timing."
            ),
            "caveat": self.CAVEAT,
        }
        if total_bytes is not None:
            pattern["total_bytes"] = total_bytes
        if total_pkts is not None:
            pattern["total_pkts"] = total_pkts
        return pattern

    def _window_time(self, window: Dict[str, Any]) -> Tuple[Optional[datetime], Optional[str]]:
        started = self._parse_datetime(window.get("started_at"))
        ended = self._parse_datetime(window.get("ended_at"))
        if started and ended:
            midpoint = started + (ended - started) / 2
            return midpoint, midpoint.isoformat()

        for key in ("ended_at", "started_at", "created_at", "timestamp", "received_at"):
            parsed = self._parse_datetime(window.get(key))
            if parsed:
                return parsed, parsed.isoformat()
        return None, None

    def _parse_datetime(self, value: Any) -> Optional[datetime]:
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, (int, float)):
            try:
                dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
            except Exception:
                return None
        elif isinstance(value, str) and value.strip():
            text = value.strip()
            if text.endswith("Z"):
                text = f"{text[:-1]}+00:00"
            try:
                dt = datetime.fromisoformat(text)
            except Exception:
                return None
        else:
            return None

        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _normalize_protocol(self, value: Any) -> Optional[int]:
        text = str(value or "").strip().lower()
        if text in {"tcp", "6", "6.0"}:
            return 6
        try:
            protocol = int(float(text))
        except Exception:
            return None
        return protocol if protocol == 6 else None

    def _normalize_ports(self, value: Any) -> List[int]:
        values = value if isinstance(value, list) else [value]
        ports = set()
        for item in values:
            port = self._optional_int(item)
            if port is not None and 0 < port <= 65535:
                ports.add(port)
        return sorted(ports)

    def _safe_dict(self, value: Any) -> Dict[str, Any]:
        return value if isinstance(value, dict) else {}

    def _to_int(self, value: Any, *, default: int = 0) -> int:
        try:
            return int(float(value))
        except Exception:
            return default

    def _optional_int(self, value: Any) -> Optional[int]:
        if value is None or value == "":
            return None
        try:
            return int(float(value))
        except Exception:
            return None

    def _sum_optional(self, values: Any) -> Optional[int]:
        total = 0
        seen = False
        for value in values:
            if value is None:
                continue
            try:
                total += int(value)
                seen = True
            except Exception:
                continue
        return total if seen else None

    def _unique(self, values: List[Any]) -> List[str]:
        seen = set()
        result: List[str] = []
        for value in values:
            text = str(value or "").strip()
            if not text or text in seen:
                continue
            seen.add(text)
            result.append(text)
        return result

    def _first_iso(self, observations: List[Dict[str, Any]]) -> Optional[str]:
        for obs in observations:
            if obs.get("timestamp_iso"):
                return str(obs.get("timestamp_iso"))
        return None

    def _last_iso(self, observations: List[Dict[str, Any]]) -> Optional[str]:
        for obs in reversed(observations):
            if obs.get("timestamp_iso"):
                return str(obs.get("timestamp_iso"))
        return None

    def _round_optional(self, value: Optional[float]) -> Optional[float]:
        if value is None:
            return None
        return round(float(value), 3)
