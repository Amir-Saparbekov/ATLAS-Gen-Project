from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..services.live_state_store import LiveStateStore


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, str):
        return value
    return str(value)


def _parse_iso_dt(value: Any) -> Optional[datetime]:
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


def _add_minutes_iso(base: Optional[datetime], minutes: int) -> str:
    dt = base or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt.astimezone(timezone.utc) + timedelta(minutes=int(minutes))).isoformat()


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return _to_iso(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _normalize_for_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _normalize_for_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_for_json(v) for v in value]
    if isinstance(value, tuple):
        return [_normalize_for_json(v) for v in value]
    if isinstance(value, datetime):
        return _to_iso(value)
    return value


class SQLiteLiveStateStore(LiveStateStore):
    def __init__(self, db_path: Optional[Path] = None) -> None:
        if db_path is None:
            base_dir = Path(__file__).resolve().parents[2]
            runtime_dir = base_dir / "runtime_data"
            runtime_dir.mkdir(parents=True, exist_ok=True)
            db_path = runtime_dir / "live_state.sqlite3"

        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS live_sessions (
                    session_id TEXT PRIMARY KEY,
                    session_name TEXT,
                    status TEXT NOT NULL,
                    interface_name TEXT NOT NULL,
                    window_sec INTEGER NOT NULL,
                    ring_count INTEGER NOT NULL,
                    snaplen INTEGER NOT NULL,
                    bpf_filter TEXT,
                    enable_llm INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    stopped_at TEXT,
                    last_error TEXT,
                    windows_processed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS live_windows (
                    window_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    chunk_path TEXT,
                    started_at TEXT,
                    ended_at TEXT,
                    received_at TEXT NOT NULL,
                    final_file_verdict TEXT,
                    attack_class_for_mitre TEXT,
                    risk_level TEXT,
                    flow_count_extracted INTEGER NOT NULL DEFAULT 0,
                    model_ready_flow_count INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES live_sessions(session_id)
                );

                CREATE TABLE IF NOT EXISTS live_alerts (
                    alert_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    window_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    target_key TEXT,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES live_sessions(session_id)
                );

                CREATE TABLE IF NOT EXISTS live_incidents (
                    incident_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    target_key TEXT,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES live_sessions(session_id)
                );


                CREATE TABLE IF NOT EXISTS pcap_chunks (
                    chunk_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    window_id TEXT,
                    chunk_path TEXT NOT NULL UNIQUE,
                    filename TEXT,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    file_mtime TEXT,
                    processed_at TEXT,
                    status TEXT NOT NULL DEFAULT 'seen',
                    retention_class TEXT NOT NULL DEFAULT 'unknown',
                    retention_reason TEXT,
                    final_file_verdict TEXT,
                    risk_level TEXT,
                    is_attack INTEGER NOT NULL DEFAULT 0,
                    is_linked_to_incident INTEGER NOT NULL DEFAULT 0,
                    incident_ids_json TEXT NOT NULL DEFAULT '[]',
                    alert_ids_json TEXT NOT NULL DEFAULT '[]',
                    delete_after TEXT,
                    deleted_at TEXT,
                    delete_error TEXT,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY(session_id) REFERENCES live_sessions(session_id)
                );

                CREATE INDEX IF NOT EXISTS idx_pcap_chunks_session_updated
                    ON pcap_chunks(session_id, updated_at DESC);

                CREATE INDEX IF NOT EXISTS idx_pcap_chunks_retention_delete
                    ON pcap_chunks(retention_class, delete_after);

                CREATE INDEX IF NOT EXISTS idx_pcap_chunks_status
                    ON pcap_chunks(status);



                CREATE TABLE IF NOT EXISTS incident_rollups (
                    rollup_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    target_key TEXT,
                    bucket_start TEXT NOT NULL,
                    bucket_end TEXT NOT NULL,
                    severity TEXT,
                    attack_type TEXT,
                    detected_types_json TEXT NOT NULL DEFAULT '[]',
                    window_count INTEGER NOT NULL DEFAULT 0,
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    chunk_count INTEGER NOT NULL DEFAULT 0,
                    flow_count_total INTEGER NOT NULL DEFAULT 0,
                    model_ready_total INTEGER NOT NULL DEFAULT 0,
                    max_target_share REAL,
                    max_unique_src_ips INTEGER,
                    top_target TEXT,
                    top_scan_pair TEXT,
                    window_ids_json TEXT NOT NULL DEFAULT '[]',
                    alert_ids_json TEXT NOT NULL DEFAULT '[]',
                    chunk_ids_json TEXT NOT NULL DEFAULT '[]',
                    chunk_paths_json TEXT NOT NULL DEFAULT '[]',
                    summary TEXT,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(incident_id) REFERENCES live_incidents(incident_id),
                    FOREIGN KEY(session_id) REFERENCES live_sessions(session_id)
                );

                CREATE INDEX IF NOT EXISTS idx_incident_rollups_incident_bucket
                    ON incident_rollups(incident_id, bucket_start);

                CREATE INDEX IF NOT EXISTS idx_incident_rollups_session_bucket
                    ON incident_rollups(session_id, bucket_start);




                CREATE TABLE IF NOT EXISTS live_notifications (
                    notification_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    incident_id TEXT,
                    alert_id TEXT,
                    window_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    notification_type TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    severity TEXT,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    target_key TEXT,
                    cooldown_key TEXT,
                    delivery_status TEXT NOT NULL DEFAULT 'created',
                    delivery_error TEXT,
                    delivered_at TEXT,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    response_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY(session_id) REFERENCES live_sessions(session_id)
                );

                CREATE INDEX IF NOT EXISTS idx_live_notifications_session_created
                    ON live_notifications(session_id, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_live_notifications_incident_created
                    ON live_notifications(incident_id, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_live_notifications_cooldown
                    ON live_notifications(cooldown_key, channel, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_live_sessions_status
                    ON live_sessions(status);

                CREATE INDEX IF NOT EXISTS idx_live_windows_session_received
                    ON live_windows(session_id, received_at DESC);

                CREATE INDEX IF NOT EXISTS idx_live_alerts_session_status
                    ON live_alerts(session_id, status);

                CREATE INDEX IF NOT EXISTS idx_live_alerts_session_updated
                    ON live_alerts(session_id, updated_at DESC);

                CREATE INDEX IF NOT EXISTS idx_live_incidents_session_status
                    ON live_incidents(session_id, status);

                CREATE INDEX IF NOT EXISTS idx_live_incidents_session_updated
                    ON live_incidents(session_id, updated_at DESC);
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _session_row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "session_id": row["session_id"],
            "session_name": row["session_name"],
            "status": row["status"],
            "interface_name": row["interface_name"],
            "window_sec": int(row["window_sec"]),
            "ring_count": int(row["ring_count"]),
            "snaplen": int(row["snaplen"]),
            "bpf_filter": row["bpf_filter"] or "",
            "enable_llm": bool(row["enable_llm"]),
            "started_at": row["started_at"],
            "updated_at": row["updated_at"],
            "stopped_at": row["stopped_at"],
            "last_error": row["last_error"],
            "windows_processed": int(row["windows_processed"] or 0),
        }


    # === ATLAS-GEN ALERT INCIDENT ENRICHMENT START ===
    def _atlas_lookup_incident_id_for_alert(self, alert_id, session_id, target_key):
        """
        Read-only API enrichment.

        live_alerts table does not have an incident_id column.
        The relation already exists in live_notifications:
            alert_id -> incident_id

        Fallback:
            session_id + target_key -> live_incidents.incident_id

        This method does not modify DB and does not affect capture/analyzer/cleanup.
        """
        alert_id = str(alert_id or "").strip()
        session_id = str(session_id or "").strip()
        target_key = str(target_key or "").strip()

        conn = self._connect()
        try:
            if alert_id:
                row = conn.execute(
                    """
                    SELECT incident_id
                    FROM live_notifications
                    WHERE alert_id = ?
                      AND incident_id IS NOT NULL
                      AND incident_id != ''
                    ORDER BY datetime(created_at) DESC, notification_id DESC
                    LIMIT 1
                    """,
                    (alert_id,),
                ).fetchone()

                if row and row["incident_id"]:
                    return str(row["incident_id"])

            if session_id and target_key:
                row = conn.execute(
                    """
                    SELECT incident_id
                    FROM live_incidents
                    WHERE session_id = ?
                      AND target_key = ?
                    ORDER BY datetime(updated_at) DESC, incident_id DESC
                    LIMIT 1
                    """,
                    (session_id, target_key),
                ).fetchone()

                if row and row["incident_id"]:
                    return str(row["incident_id"])

            return None
        finally:
            conn.close()
    # === ATLAS-GEN ALERT INCIDENT ENRICHMENT END ===

    def _payload_row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
        payload = payload if isinstance(payload, dict) else {}

        # sqlite3.Row supports keys(); use it so this helper remains safe
        # for windows, alerts, and incidents.
        row_keys = set(row.keys())

        # Only live_windows rows have these columns.
        is_window_row = {
            "flow_count_extracted",
            "model_ready_flow_count",
            "final_file_verdict",
        }.issubset(row_keys)

        if not is_window_row:
            # Alerts are stored in live_alerts without a physical incident_id column.
            # The relation exists through live_notifications and/or session_id + target_key.
            # Enrich only alert-like rows; leave incidents and other payload rows unchanged.
            is_alert_row = {
                "alert_id",
                "session_id",
                "window_id",
                "status",
                "severity",
                "category",
                "title",
                "summary",
                "target_key",
            }.issubset(row_keys)

            if is_alert_row:
                for key in [
                    "alert_id",
                    "session_id",
                    "window_id",
                    "created_at",
                    "updated_at",
                    "status",
                    "severity",
                    "category",
                    "title",
                    "summary",
                    "target_key",
                ]:
                    if key in row_keys and payload.get(key) in [None, ""]:
                        payload[key] = row[key]

                if not payload.get("incident_id"):
                    incident_id = self._atlas_lookup_incident_id_for_alert(
                        payload.get("alert_id"),
                        payload.get("session_id"),
                        payload.get("target_key"),
                    )
                    if incident_id:
                        payload["incident_id"] = incident_id
                        payload["incident_id_source"] = "live_notifications_or_target_key"

            return payload

        pcap_info = payload.get("pcap_info") or {}
        postprocess_summary = payload.get("postprocess_summary") or {}
        mitre_context = payload.get("mitre_context") or {}
        narrative_payload = payload.get("narrative_payload") or {}
        risk_assessment = payload.get("risk_assessment") or {}

        if not isinstance(pcap_info, dict):
            pcap_info = {}
        if not isinstance(postprocess_summary, dict):
            postprocess_summary = {}
        if not isinstance(mitre_context, dict):
            mitre_context = {}
        if not isinstance(narrative_payload, dict):
            narrative_payload = {}
        if not isinstance(risk_assessment, dict):
            risk_assessment = {}

        narrative_risk = narrative_payload.get("risk_assessment") or {}
        if not isinstance(narrative_risk, dict):
            narrative_risk = {}

        current_technique = mitre_context.get("current_technique")
        predicted_next_steps = mitre_context.get("predicted_next_steps") or []

        # Flatten window summary fields for /live/latest and /live/windows.
        # Prefer DB columns because they were extracted during insert,
        # then fallback to nested payload_json.
        payload["flow_count_extracted"] = int(
            row["flow_count_extracted"]
            if row["flow_count_extracted"] is not None
            else pcap_info.get("flow_count_extracted", 0)
        )

        payload["model_ready_flow_count"] = int(
            row["model_ready_flow_count"]
            if row["model_ready_flow_count"] is not None
            else pcap_info.get("model_ready_flow_count", 0)
        )

        payload["final_file_verdict"] = (
            row["final_file_verdict"]
            or postprocess_summary.get("final_file_verdict")
        )

        payload["final_file_reason"] = postprocess_summary.get("final_file_reason")

        payload["attack_class_for_mitre"] = (
            row["attack_class_for_mitre"]
            or mitre_context.get("attack_class_for_mitre")
        )

        payload["current_technique"] = current_technique
        payload["predicted_next_steps"] = predicted_next_steps

        payload["risk_level"] = (
            row["risk_level"]
            or risk_assessment.get("risk_level")
            or narrative_risk.get("risk_level")
        )

        # Flatten attack-pattern / multi-attack fields for /live/latest and /live/windows.
        # These fields are produced by postprocess_pcap_response.py and stored under
        # payload_json["postprocess_summary"].
        payload["primary_attack_verdict"] = postprocess_summary.get("primary_attack_verdict")
        payload["multi_attack_detected"] = bool(postprocess_summary.get("multi_attack_detected") or False)
        payload["detected_attack_types"] = postprocess_summary.get("detected_attack_types") or []
        payload["attack_patterns_detected"] = postprocess_summary.get("attack_patterns_detected") or []

        payload["attack_pattern_applied"] = bool(postprocess_summary.get("attack_pattern_applied") or False)
        payload["attack_pattern_type"] = postprocess_summary.get("attack_pattern_type")
        payload["attack_pattern_details"] = postprocess_summary.get("attack_pattern_details") or {}

        payload["original_class_counts"] = postprocess_summary.get("original_class_counts") or {}
        payload["final_class_counts"] = postprocess_summary.get("final_class_counts") or {}
        payload["original_suspicious_count"] = int(postprocess_summary.get("original_suspicious_count") or 0)
        payload["final_suspicious_count"] = int(postprocess_summary.get("final_suspicious_count") or 0)

        payload["bot_detection_stage"] = (
            payload.get("bot_detection_stage")
            or postprocess_summary.get("bot_detection_stage")
        )
        payload["bot_like_candidates"] = (
            payload.get("bot_like_candidates")
            if isinstance(payload.get("bot_like_candidates"), list)
            else postprocess_summary.get("bot_like_candidates") or []
        )
        payload["bot_like_confirmed_patterns"] = (
            payload.get("bot_like_confirmed_patterns")
            if isinstance(payload.get("bot_like_confirmed_patterns"), list)
            else postprocess_summary.get("bot_like_confirmed_patterns") or []
        )

        return payload

    def create_session(
        self,
        session_id: str,
        interface_name: str,
        window_sec: int,
        ring_count: int,
        snaplen: int,
        bpf_filter: str,
        enable_llm: bool,
        session_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = _now_iso()
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO live_sessions (
                    session_id, session_name, status, interface_name,
                    window_sec, ring_count, snaplen, bpf_filter,
                    enable_llm, started_at, updated_at, stopped_at, last_error, windows_processed
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    session_name,
                    "starting",
                    interface_name,
                    int(window_sec),
                    int(ring_count),
                    int(snaplen),
                    bpf_filter or "",
                    1 if enable_llm else 0,
                    now,
                    now,
                    None,
                    None,
                    0,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        session = self.get_session(session_id)
        if session is None:
            raise RuntimeError(f"Не удалось создать live session: {session_id}")
        return session

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM live_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            return self._session_row_to_dict(row) if row else None
        finally:
            conn.close()

    def list_sessions(self, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM live_sessions
                ORDER BY datetime(updated_at) DESC, session_id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [self._session_row_to_dict(row) for row in rows]
        finally:
            conn.close()

    def update_session_status(
        self,
        session_id: str,
        status: str,
        *,
        last_error: Optional[str] = None,
        stopped_at: Optional[datetime] = None,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE live_sessions
                SET status = ?,
                    updated_at = ?,
                    last_error = ?,
                    stopped_at = COALESCE(?, stopped_at)
                WHERE session_id = ?
                """,
                (
                    status,
                    _now_iso(),
                    last_error,
                    _to_iso(stopped_at),
                    session_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def increment_windows_processed(self, session_id: str, count: int = 1) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE live_sessions
                SET windows_processed = windows_processed + ?,
                    updated_at = ?
                WHERE session_id = ?
                """,
                (int(count), _now_iso(), session_id),
            )
            conn.commit()
        finally:
            conn.close()

    def add_window(self, session_id: str, window_payload: Dict[str, Any]) -> Dict[str, Any]:
        payload = dict(window_payload or {})
        payload["session_id"] = session_id

        if not payload.get("window_id"):
            payload["window_id"] = f"{session_id}_win_{uuid.uuid4().hex[:12]}"

        payload["started_at"] = _to_iso(payload.get("started_at")) or _now_iso()
        payload["ended_at"] = _to_iso(payload.get("ended_at")) or payload["started_at"]
        payload["received_at"] = _to_iso(payload.get("received_at")) or _now_iso()

        normalized_payload = _normalize_for_json(payload)

        pcap_info = normalized_payload.get("pcap_info", {}) or {}
        mitre_context = normalized_payload.get("mitre_context", {}) or {}
        postprocess_summary = normalized_payload.get("postprocess_summary", {}) or {}

        flow_count_extracted = int(pcap_info.get("flow_count_extracted", 0) or 0)
        model_ready_flow_count = int(pcap_info.get("model_ready_flow_count", 0) or 0)
        final_file_verdict = postprocess_summary.get("final_file_verdict")
        attack_class_for_mitre = mitre_context.get("attack_class_for_mitre")
        risk_level = (
            normalized_payload.get("risk_assessment", {}) or {}
        ).get("risk_level")

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO live_windows (
                    window_id, session_id, chunk_path, started_at, ended_at, received_at,
                    final_file_verdict, attack_class_for_mitre, risk_level,
                    flow_count_extracted, model_ready_flow_count, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_payload["window_id"],
                    session_id,
                    str(normalized_payload.get("chunk_path") or ""),
                    normalized_payload["started_at"],
                    normalized_payload["ended_at"],
                    normalized_payload["received_at"],
                    final_file_verdict,
                    attack_class_for_mitre,
                    risk_level,
                    flow_count_extracted,
                    model_ready_flow_count,
                    json.dumps(normalized_payload, ensure_ascii=False, default=_json_default),
                ),
            )
            conn.execute(
                """
                UPDATE live_sessions
                SET windows_processed = windows_processed + 1,
                    updated_at = ?
                WHERE session_id = ?
                """,
                (_now_iso(), session_id),
            )
            conn.commit()
        finally:
            conn.close()

        return normalized_payload

    def get_latest_window(self, session_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT *
                FROM live_windows
                WHERE session_id = ?
                ORDER BY datetime(received_at) DESC, window_id DESC
                LIMIT 1
                """,
                (session_id,),
            ).fetchone()
            return self._payload_row_to_dict(row) if row else None
        finally:
            conn.close()

    def list_windows(self, session_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 5000))
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM live_windows
                WHERE session_id = ?
                ORDER BY datetime(received_at) DESC, window_id DESC
                LIMIT ?
                """,
                (session_id, safe_limit),
            ).fetchall()
            return [self._payload_row_to_dict(row) for row in rows]
        finally:
            conn.close()

    def add_alert(self, session_id: str, alert_payload: Dict[str, Any]) -> Dict[str, Any]:
        payload = dict(alert_payload or {})
        payload["session_id"] = session_id

        if not payload.get("alert_id"):
            payload["alert_id"] = f"{session_id}_alert_{uuid.uuid4().hex[:12]}"

        payload["created_at"] = _to_iso(payload.get("created_at")) or _now_iso()
        payload["updated_at"] = _to_iso(payload.get("updated_at")) or payload["created_at"]

        normalized_payload = _normalize_for_json(payload)

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO live_alerts (
                    alert_id, session_id, window_id, created_at, updated_at,
                    status, severity, category, title, summary, target_key, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_payload["alert_id"],
                    session_id,
                    normalized_payload.get("window_id"),
                    normalized_payload["created_at"],
                    normalized_payload["updated_at"],
                    normalized_payload.get("status", "new"),
                    normalized_payload.get("severity", "low"),
                    normalized_payload.get("category", "generic"),
                    normalized_payload.get("title", "Live alert"),
                    normalized_payload.get("summary", ""),
                    normalized_payload.get("target_key"),
                    json.dumps(normalized_payload, ensure_ascii=False, default=_json_default),
                ),
            )
            conn.execute(
                """
                UPDATE live_sessions
                SET updated_at = ?
                WHERE session_id = ?
                """,
                (_now_iso(), session_id),
            )
            conn.commit()
        finally:
            conn.close()

        return normalized_payload

    def update_alert_status(self, alert_id: str, status: str) -> None:
        alert = self.get_alert(alert_id)
        if alert is None:
            return

        alert["status"] = status
        alert["updated_at"] = _now_iso()

        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE live_alerts
                SET status = ?, updated_at = ?, payload_json = ?
                WHERE alert_id = ?
                """,
                (
                    status,
                    alert["updated_at"],
                    json.dumps(_normalize_for_json(alert), ensure_ascii=False, default=_json_default),
                    alert_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM live_alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            return self._payload_row_to_dict(row) if row else None
        finally:
            conn.close()

    def list_alerts(
        self,
        session_id: str,
        *,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 5000))
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    """
                    SELECT *
                    FROM live_alerts
                    WHERE session_id = ? AND status = ?
                    ORDER BY datetime(updated_at) DESC, alert_id DESC
                    LIMIT ?
                    """,
                    (session_id, status, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT *
                    FROM live_alerts
                    WHERE session_id = ?
                    ORDER BY datetime(updated_at) DESC, alert_id DESC
                    LIMIT ?
                    """,
                    (session_id, safe_limit),
                ).fetchall()

            return [self._payload_row_to_dict(row) for row in rows]
        finally:
            conn.close()

    def count_open_alerts(self, session_id: str) -> int:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM live_alerts
                WHERE session_id = ? AND status IN ('new', 'open', 'acknowledged')
                """,
                (session_id,),
            ).fetchone()
            return int(row["cnt"] or 0) if row else 0
        finally:
            conn.close()

    def add_incident(self, session_id: str, incident_payload: Dict[str, Any]) -> Dict[str, Any]:
        payload = dict(incident_payload or {})
        payload["session_id"] = session_id

        if not payload.get("incident_id"):
            payload["incident_id"] = f"{session_id}_incident_{uuid.uuid4().hex[:12]}"

        now = _now_iso()
        payload["created_at"] = _to_iso(payload.get("created_at")) or now
        payload["updated_at"] = _to_iso(payload.get("updated_at")) or payload["created_at"]
        payload["first_seen_at"] = _to_iso(payload.get("first_seen_at")) or payload["created_at"]
        payload["last_seen_at"] = _to_iso(payload.get("last_seen_at")) or payload["updated_at"]

        normalized_payload = _normalize_for_json(payload)

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO live_incidents (
                    incident_id, session_id, created_at, updated_at,
                    first_seen_at, last_seen_at, status, severity,
                    title, summary, target_key, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_payload["incident_id"],
                    session_id,
                    normalized_payload["created_at"],
                    normalized_payload["updated_at"],
                    normalized_payload["first_seen_at"],
                    normalized_payload["last_seen_at"],
                    normalized_payload.get("status", "open"),
                    normalized_payload.get("severity", "low"),
                    normalized_payload.get("title", "Live incident"),
                    normalized_payload.get("summary", ""),
                    normalized_payload.get("target_key"),
                    json.dumps(normalized_payload, ensure_ascii=False, default=_json_default),
                ),
            )
            conn.execute(
                """
                UPDATE live_sessions
                SET updated_at = ?
                WHERE session_id = ?
                """,
                (_now_iso(), session_id),
            )
            conn.commit()
        finally:
            conn.close()

        return normalized_payload

    def update_incident(
        self,
        incident_id: str,
        patch: Dict[str, Any],
    ) -> None:
        current = self.get_incident(incident_id)
        if current is None:
            return

        current.update(_normalize_for_json(patch or {}))
        current["updated_at"] = _now_iso()
        if "last_seen_at" not in (patch or {}):
            current["last_seen_at"] = current["updated_at"]

        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE live_incidents
                SET updated_at = ?,
                    first_seen_at = ?,
                    last_seen_at = ?,
                    status = ?,
                    severity = ?,
                    title = ?,
                    summary = ?,
                    target_key = ?,
                    payload_json = ?
                WHERE incident_id = ?
                """,
                (
                    current.get("updated_at"),
                    current.get("first_seen_at"),
                    current.get("last_seen_at"),
                    current.get("status", "open"),
                    current.get("severity", "low"),
                    current.get("title", "Live incident"),
                    current.get("summary", ""),
                    current.get("target_key"),
                    json.dumps(current, ensure_ascii=False, default=_json_default),
                    incident_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def update_incident_status(self, incident_id: str, status: str) -> None:
        self.update_incident(
            incident_id,
            {
                "status": status,
                "updated_at": _now_iso(),
            },
        )

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM live_incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            return self._payload_row_to_dict(row) if row else None
        finally:
            conn.close()

    def list_incidents(
        self,
        session_id: str,
        *,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 5000))
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    """
                    SELECT *
                    FROM live_incidents
                    WHERE session_id = ? AND status = ?
                    ORDER BY datetime(updated_at) DESC, incident_id DESC
                    LIMIT ?
                    """,
                    (session_id, status, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT *
                    FROM live_incidents
                    WHERE session_id = ?
                    ORDER BY datetime(updated_at) DESC, incident_id DESC
                    LIMIT ?
                    """,
                    (session_id, safe_limit),
                ).fetchall()

            return [self._payload_row_to_dict(row) for row in rows]
        finally:
            conn.close()

    def count_open_incidents(self, session_id: str) -> int:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM live_incidents
                WHERE session_id = ? AND status IN ('open', 'investigating', 'contained')
                """,
                (session_id,),
            ).fetchone()
            return int(row["cnt"] or 0) if row else 0
        finally:
            conn.close()


    # === SOC PHASE 2.1 PCAP CHUNK REGISTRY START ===
    def _pcap_chunk_row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
        try:
            incident_ids = json.loads(row["incident_ids_json"] or "[]")
        except Exception:
            incident_ids = []
        try:
            alert_ids = json.loads(row["alert_ids_json"] or "[]")
        except Exception:
            alert_ids = []

        return {
            "chunk_id": row["chunk_id"],
            "session_id": row["session_id"],
            "window_id": row["window_id"],
            "chunk_path": row["chunk_path"],
            "path": row["chunk_path"],
            "file_path": row["chunk_path"],
            "pcap_path": row["chunk_path"],
            "filename": row["filename"],
            "size_bytes": int(row["size_bytes"] or 0),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "file_mtime": row["file_mtime"],
            "processed_at": row["processed_at"],
            "status": row["status"],
            "retention_class": row["retention_class"],
            "retention_reason": row["retention_reason"],
            "final_file_verdict": row["final_file_verdict"],
            "risk_level": row["risk_level"],
            "is_attack": bool(row["is_attack"]),
            "is_linked_to_incident": bool(row["is_linked_to_incident"]),
            "incident_ids": incident_ids if isinstance(incident_ids, list) else [],
            "alert_ids": alert_ids if isinstance(alert_ids, list) else [],
            "delete_after": row["delete_after"],
            "deleted_at": row["deleted_at"],
            "delete_error": row["delete_error"],
            "payload": payload if isinstance(payload, dict) else {},
        }

    def _classify_chunk_retention(
        self,
        window_payload: Dict[str, Any],
        alert_payload: Optional[Dict[str, Any]] = None,
        incident_payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        window_payload = window_payload if isinstance(window_payload, dict) else {}
        alert_payload = alert_payload if isinstance(alert_payload, dict) else None
        incident_payload = incident_payload if isinstance(incident_payload, dict) else None

        verdict = str(window_payload.get("final_file_verdict") or "")
        risk = str(window_payload.get("risk_level") or "").lower()
        patterns = window_payload.get("attack_patterns_detected") or []
        attack_pattern_applied = bool(window_payload.get("attack_pattern_applied") or False)
        has_pattern = bool(isinstance(patterns, list) and patterns)

        attack_verdicts = {"DDoS", "DoS", "scanning", "Reconnaissance", "password", "Brute Force", "Bot", "Mixed attack-like traffic"}
        benign_verdicts = {"", "None", "Benign", "No processed model-ready windows"}
        noise_verdicts = {"Mixed suspicious traffic", "Benign-dominant with minor suspicious noise"}

        linked = bool(alert_payload or incident_payload)
        confirmed_attack = bool(
            linked
            or attack_pattern_applied
            or has_pattern
            or (verdict in attack_verdicts and risk not in {"низкий", "low"})
        )

        if confirmed_attack:
            return {
                "retention_class": "attack",
                "retention_reason": "confirmed_attack_or_linked_incident",
                "is_attack": True,
                "delete_after": _add_minutes_iso(datetime.now(timezone.utc), 7 * 24 * 60),
            }

        if verdict in noise_verdicts:
            return {
                "retention_class": "noise",
                "retention_reason": "unconfirmed_suspicious_or_minor_noise",
                "is_attack": False,
                "delete_after": _add_minutes_iso(datetime.now(timezone.utc), 5),
            }

        if verdict in benign_verdicts or str(verdict).lower().startswith("benign"):
            return {
                "retention_class": "benign",
                "retention_reason": "benign_or_empty_window",
                "is_attack": False,
                "delete_after": _add_minutes_iso(datetime.now(timezone.utc), 5),
            }

        return {
            "retention_class": "noise",
            "retention_reason": "unconfirmed_non_benign_without_pattern",
            "is_attack": False,
            "delete_after": _add_minutes_iso(datetime.now(timezone.utc), 5),
        }


    # === ATLAS-GEN PRE-ATTACK CONTEXT RETENTION START ===
    def promote_pre_attack_context_chunks(
        self,
        *,
        session_id: str,
        attack_anchor_iso: str,
        incident_id: Optional[str] = None,
        alert_id: Optional[str] = None,
        attack_chunk_path: Optional[str] = None,
        context_seconds: int = 60,
        retention_days: int = 7,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """
        Promote benign/noise PCAP chunks immediately before a confirmed attack
        into incident-linked context evidence.

        This is storage-only logic:
        - does not affect dumpcap/live capture
        - does not affect ML/MITRE/LLM/Telegram
        - does not delete files
        - only updates pcap_chunks registry rows

        Policy:
        - ordinary benign/noise chunks: short TTL
        - benign/noise chunks within context_seconds before attack: keep 7 days
        """
        session_id = str(session_id or "").strip()
        incident_id = str(incident_id or "").strip()
        alert_id = str(alert_id or "").strip()
        attack_chunk_path = str(attack_chunk_path or "").strip()

        if not session_id or not incident_id:
            return {
                "status": "skipped",
                "reason": "missing_session_or_incident",
                "promoted": 0,
            }

        try:
            context_seconds = max(1, min(int(context_seconds or 60), 600))
        except Exception:
            context_seconds = 60

        try:
            retention_days = max(1, min(int(retention_days or 7), 30))
        except Exception:
            retention_days = 7

        try:
            safe_limit = max(1, min(int(limit or 20), 200))
        except Exception:
            safe_limit = 20

        def _parse_dt(value: Any) -> Optional[datetime]:
            if isinstance(value, datetime):
                dt = value
            else:
                s = str(value or "").strip()
                if not s:
                    return None
                s = s.replace("Z", "+00:00")
                try:
                    dt = datetime.fromisoformat(s)
                except Exception:
                    return None

            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)

            return dt.astimezone(timezone.utc)

        anchor_dt = _parse_dt(attack_anchor_iso)
        if anchor_dt is None:
            anchor_dt = datetime.now(timezone.utc)

        start_dt = anchor_dt - timedelta(seconds=context_seconds)
        start_iso = start_dt.isoformat()
        anchor_iso = anchor_dt.isoformat()
        now_iso = _now_iso()
        delete_after = _add_minutes_iso(datetime.now(timezone.utc), retention_days * 24 * 60)

        conn = self._connect()
        promoted: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []

        try:
            rows = conn.execute(
                """
                SELECT *
                FROM pcap_chunks
                WHERE session_id = ?
                  AND deleted_at IS NULL
                  AND retention_class IN ('benign', 'noise')
                  AND is_attack = 0
                  AND is_linked_to_incident = 0
                  AND chunk_path != ?
                  AND datetime(COALESCE(file_mtime, processed_at, updated_at, created_at)) >= datetime(?)
                  AND datetime(COALESCE(file_mtime, processed_at, updated_at, created_at)) <= datetime(?)
                ORDER BY datetime(COALESCE(file_mtime, processed_at, updated_at, created_at)) DESC
                LIMIT ?
                """,
                (session_id, attack_chunk_path, start_iso, anchor_iso, safe_limit),
            ).fetchall()

            for row in rows:
                item = self._pcap_chunk_row_to_dict(row)
                chunk_id = item.get("chunk_id")
                chunk_path = item.get("chunk_path")

                # Keep registry consistent: do not promote evidence whose file is already gone.
                if chunk_path and not Path(str(chunk_path)).exists():
                    skipped.append({
                        "chunk_id": chunk_id,
                        "chunk_path": chunk_path,
                        "reason": "file_missing",
                    })
                    continue

                incident_ids = list(item.get("incident_ids") or [])
                alert_ids = list(item.get("alert_ids") or [])

                if incident_id and incident_id not in incident_ids:
                    incident_ids.append(incident_id)

                if alert_id and alert_id not in alert_ids:
                    alert_ids.append(alert_id)

                payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
                payload = dict(payload)
                payload["retention"] = {
                    "retention_class": "pre_attack_context",
                    "retention_reason": "benign_or_noise_context_60s_before_confirmed_attack",
                    "is_attack": False,
                    "delete_after": delete_after,
                }
                payload["pre_attack_context"] = {
                    "incident_id": incident_id,
                    "alert_id": alert_id or None,
                    "attack_anchor_iso": anchor_iso,
                    "context_seconds": context_seconds,
                    "promoted_at": now_iso,
                    "source_retention_class": item.get("retention_class"),
                    "source_final_file_verdict": item.get("final_file_verdict"),
                }

                conn.execute(
                    """
                    UPDATE pcap_chunks
                    SET updated_at = ?,
                        retention_class = ?,
                        retention_reason = ?,
                        is_linked_to_incident = 1,
                        incident_ids_json = ?,
                        alert_ids_json = ?,
                        delete_after = ?,
                        delete_error = NULL,
                        payload_json = ?
                    WHERE chunk_id = ?
                    """,
                    (
                        now_iso,
                        "pre_attack_context",
                        "benign_or_noise_context_60s_before_confirmed_attack",
                        json.dumps(incident_ids, ensure_ascii=False),
                        json.dumps(alert_ids, ensure_ascii=False),
                        delete_after,
                        json.dumps(_normalize_for_json(payload), ensure_ascii=False, default=_json_default),
                        chunk_id,
                    ),
                )

                promoted.append({
                    "chunk_id": chunk_id,
                    "chunk_path": chunk_path,
                    "incident_ids": incident_ids,
                    "alert_ids": alert_ids,
                    "delete_after": delete_after,
                })

            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "session_id": session_id,
            "incident_id": incident_id,
            "alert_id": alert_id or None,
            "context_seconds": context_seconds,
            "retention_days": retention_days,
            "promoted": len(promoted),
            "skipped": skipped,
            "items": promoted,
        }
    # === ATLAS-GEN PRE-ATTACK CONTEXT RETENTION END ===

    def upsert_pcap_chunk_from_window(
        self,
        session_id: str,
        chunk_path: str,
        window_payload: Dict[str, Any],
        alert_payload: Optional[Dict[str, Any]] = None,
        incident_payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        path_obj = Path(str(chunk_path))
        now = _now_iso()

        stat = None
        if path_obj.exists():
            try:
                stat = path_obj.stat()
            except Exception:
                stat = None

        window_payload = window_payload if isinstance(window_payload, dict) else {}
        alert_payload = alert_payload if isinstance(alert_payload, dict) else None
        incident_payload = incident_payload if isinstance(incident_payload, dict) else None

        def _safe_dict(value: Any) -> Dict[str, Any]:
            return value if isinstance(value, dict) else {}

        def _safe_list(value: Any) -> List[Any]:
            return value if isinstance(value, list) else []

        def _first_present(*values: Any) -> Any:
            for value in values:
                if value is not None and value != "":
                    return value
            return None

        def _to_int_or_none(value: Any) -> Optional[int]:
            if value is None or value == "":
                return None
            try:
                return int(float(value))
            except Exception:
                return None

        pcap_info = _safe_dict(window_payload.get("pcap_info"))
        postprocess_summary = _safe_dict(window_payload.get("postprocess_summary"))
        mitre_context = _safe_dict(window_payload.get("mitre_context"))
        risk_assessment = _safe_dict(window_payload.get("risk_assessment"))
        narrative_payload = _safe_dict(window_payload.get("narrative_payload"))
        narrative_risk = _safe_dict(narrative_payload.get("risk_assessment"))

        final_file_verdict = _first_present(
            window_payload.get("final_file_verdict"),
            postprocess_summary.get("final_file_verdict"),
            alert_payload.get("final_file_verdict") if alert_payload else None,
        )

        risk_level = _first_present(
            window_payload.get("risk_level"),
            risk_assessment.get("risk_level"),
            narrative_risk.get("risk_level"),
        )

        flow_count_extracted = _to_int_or_none(
            _first_present(
                window_payload.get("flow_count_extracted"),
                pcap_info.get("flow_count_extracted"),
            )
        )

        model_ready_flow_count = _to_int_or_none(
            _first_present(
                window_payload.get("model_ready_flow_count"),
                pcap_info.get("model_ready_flow_count"),
            )
        )

        attack_pattern_applied = bool(
            _first_present(
                window_payload.get("attack_pattern_applied"),
                postprocess_summary.get("attack_pattern_applied"),
                False,
            )
        )

        attack_pattern_type = _first_present(
            window_payload.get("attack_pattern_type"),
            postprocess_summary.get("attack_pattern_type"),
        )

        attack_patterns_detected = _safe_list(
            _first_present(
                window_payload.get("attack_patterns_detected"),
                postprocess_summary.get("attack_patterns_detected"),
                [],
            )
        )

        final_file_reason = _first_present(
            window_payload.get("final_file_reason"),
            postprocess_summary.get("final_file_reason"),
        )

        attack_class_for_mitre = _first_present(
            window_payload.get("attack_class_for_mitre"),
            mitre_context.get("attack_class_for_mitre"),
            alert_payload.get("attack_class_for_mitre") if alert_payload else None,
        )

        current_technique = _first_present(
            window_payload.get("current_technique"),
            mitre_context.get("current_technique"),
        )

        target_key = _first_present(
            window_payload.get("target_key"),
            alert_payload.get("target_key") if alert_payload else None,
            incident_payload.get("target_key") if incident_payload else None,
        )

        # Build a flattened view before retention classification.
        # Without this, retention can see empty top-level fields even when
        # pcap_info/postprocess_summary contain the real verdict/counts.
        retention_payload = dict(window_payload)
        retention_payload["final_file_verdict"] = final_file_verdict
        retention_payload["risk_level"] = risk_level
        retention_payload["flow_count_extracted"] = flow_count_extracted
        retention_payload["model_ready_flow_count"] = model_ready_flow_count
        retention_payload["attack_pattern_applied"] = attack_pattern_applied
        retention_payload["attack_pattern_type"] = attack_pattern_type
        retention_payload["attack_patterns_detected"] = attack_patterns_detected

        retention = self._classify_chunk_retention(
            retention_payload,
            alert_payload,
            incident_payload,
        )

        # Preserve existing incident/alert links when backfill re-runs without
        # alert_payload/incident_payload. Otherwise backfill could erase evidence links.
        existing = self.get_pcap_chunk_by_path(str(path_obj))

        # Backfill must enrich metadata, not refresh retention TTL.
        # If a chunk already exists, keep its delete_after unless it is being
        # upgraded from non-attack evidence to confirmed attack evidence.
        if isinstance(existing, dict):
            old_delete_after = existing.get("delete_after")
            old_retention_class = str(existing.get("retention_class") or "")
            new_retention_class = str(retention.get("retention_class") or "")

            if old_delete_after:
                if new_retention_class != "attack":
                    retention["delete_after"] = old_delete_after
                elif old_retention_class == "attack":
                    retention["delete_after"] = old_delete_after

        incident_ids: List[str] = []
        if isinstance(existing, dict):
            incident_ids.extend(str(x) for x in _safe_list(existing.get("incident_ids")) if x)

        if incident_payload and incident_payload.get("incident_id"):
            incident_id = str(incident_payload.get("incident_id"))
            if incident_id not in incident_ids:
                incident_ids.append(incident_id)

        alert_ids: List[str] = []
        if isinstance(existing, dict):
            alert_ids.extend(str(x) for x in _safe_list(existing.get("alert_ids")) if x)

        if alert_payload and alert_payload.get("alert_id"):
            alert_id = str(alert_payload.get("alert_id"))
            if alert_id not in alert_ids:
                alert_ids.append(alert_id)

        chunk_id = f"{session_id}_chunk_{path_obj.stem}"

        payload = {
            "session_id": session_id,
            "window_id": window_payload.get("window_id"),
            "chunk_path": str(path_obj),
            "filename": path_obj.name,
            "final_file_verdict": final_file_verdict,
            "final_file_reason": final_file_reason,
            "risk_level": risk_level,
            "flow_count_extracted": flow_count_extracted,
            "model_ready_flow_count": model_ready_flow_count,
            "attack_class_for_mitre": attack_class_for_mitre,
            "current_technique": current_technique,
            "target_key": target_key,
            "attack_pattern_applied": attack_pattern_applied,
            "attack_pattern_type": attack_pattern_type,
            "attack_patterns_detected": attack_patterns_detected,
            "retention": retention,
        }

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO pcap_chunks (
                    chunk_id, session_id, window_id, chunk_path, filename, size_bytes,
                    created_at, updated_at, file_mtime, processed_at, status,
                    retention_class, retention_reason, final_file_verdict, risk_level,
                    is_attack, is_linked_to_incident, incident_ids_json, alert_ids_json,
                    delete_after, deleted_at, delete_error, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(chunk_path) DO UPDATE SET
                    window_id = excluded.window_id,
                    size_bytes = excluded.size_bytes,
                    updated_at = excluded.updated_at,
                    file_mtime = excluded.file_mtime,
                    processed_at = excluded.processed_at,
                    status = excluded.status,
                    retention_class = excluded.retention_class,
                    retention_reason = excluded.retention_reason,
                    final_file_verdict = excluded.final_file_verdict,
                    risk_level = excluded.risk_level,
                    is_attack = excluded.is_attack,
                    is_linked_to_incident = excluded.is_linked_to_incident,
                    incident_ids_json = excluded.incident_ids_json,
                    alert_ids_json = excluded.alert_ids_json,
                    delete_after = excluded.delete_after,
                    payload_json = excluded.payload_json
                """,
                (
                    chunk_id,
                    session_id,
                    window_payload.get("window_id"),
                    str(path_obj),
                    path_obj.name,
                    int(stat.st_size if stat else 0),
                    now,
                    now,
                    datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat() if stat else None,
                    now,
                    "processed",
                    retention["retention_class"],
                    retention["retention_reason"],
                    final_file_verdict,
                    risk_level,
                    1 if retention["is_attack"] else 0,
                    1 if incident_ids else 0,
                    json.dumps(incident_ids, ensure_ascii=False),
                    json.dumps(alert_ids, ensure_ascii=False),
                    retention["delete_after"],
                    None,
                    None,
                    json.dumps(_normalize_for_json(payload), ensure_ascii=False, default=_json_default),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        if retention.get("retention_class") == "attack" and incident_ids:
            try:
                attack_anchor_iso = (
                    datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                    if stat else now
                )
                self.promote_pre_attack_context_chunks(
                    session_id=session_id,
                    attack_anchor_iso=attack_anchor_iso,
                    incident_id=incident_ids[-1] if incident_ids else None,
                    alert_id=alert_ids[-1] if alert_ids else None,
                    attack_chunk_path=str(path_obj),
                    context_seconds=60,
                    retention_days=7,
                    limit=20,
                )
            except Exception:
                # Context promotion must never break continuous capture/analyzer loop.
                pass

        found = self.get_pcap_chunk_by_path(str(path_obj))
        return found or payload


    def get_pcap_chunk_by_path(self, chunk_path: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM pcap_chunks WHERE chunk_path = ?",
                (str(chunk_path),),
            ).fetchone()
            return self._pcap_chunk_row_to_dict(row) if row else None
        finally:
            conn.close()

    def list_pcap_chunks(
        self,
        *,
        session_id: Optional[str] = None,
        retention_class: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit or 100), 5000))
        clauses: List[str] = []
        params: List[Any] = []

        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if retention_class:
            clauses.append("retention_class = ?")
            params.append(retention_class)
        if status:
            clauses.append("status = ?")
            params.append(status)

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        conn = self._connect()
        try:
            rows = conn.execute(
                f"""
                SELECT *
                FROM pcap_chunks
                {where_sql}
                ORDER BY datetime(updated_at) DESC, chunk_id DESC
                LIMIT ?
                """,
                (*params, safe_limit),
            ).fetchall()
            return [self._pcap_chunk_row_to_dict(row) for row in rows]
        finally:
            conn.close()

    def backfill_pcap_chunks_from_windows(self, limit: int = 5000) -> Dict[str, Any]:
        safe_limit = max(1, min(int(limit or 5000), 50000))
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM live_windows
                WHERE chunk_path IS NOT NULL AND chunk_path != ''
                ORDER BY datetime(received_at) DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        finally:
            conn.close()

        scanned = 0
        inserted_or_updated = 0
        skipped = 0

        for row in rows:
            scanned += 1
            window = self._payload_row_to_dict(row)
            chunk_path = window.get("chunk_path")
            session_id = window.get("session_id")
            if not chunk_path or not session_id:
                skipped += 1
                continue
            try:
                self.upsert_pcap_chunk_from_window(
                    str(session_id),
                    str(chunk_path),
                    window,
                    None,
                    None,
                )
                inserted_or_updated += 1
            except Exception:
                skipped += 1

        return {
            "status": "ok",
            "scanned_windows": scanned,
            "inserted_or_updated": inserted_or_updated,
            "skipped": skipped,
        }

    def cleanup_pcap_chunks_dry_run(
        self,
        *,
        limit: int = 1000,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        safe_limit = max(1, min(int(limit or 1000), 10000))
        now_dt = now or datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM pcap_chunks
                WHERE deleted_at IS NULL
                  AND delete_after IS NOT NULL
                  AND datetime(delete_after) <= datetime(?)
                  AND retention_class IN ('benign', 'noise')
                  AND is_attack = 0
                  AND is_linked_to_incident = 0
                ORDER BY datetime(delete_after) ASC
                LIMIT ?
                """,
                (now_iso, safe_limit),
            ).fetchall()
            items = [self._pcap_chunk_row_to_dict(row) for row in rows]
        finally:
            conn.close()

        total_bytes = 0
        existing_items: List[Dict[str, Any]] = []
        missing_items: List[Dict[str, Any]] = []

        for item in items:
            path_obj = Path(item.get("chunk_path") or "")
            if path_obj.exists():
                try:
                    size = int(path_obj.stat().st_size)
                except Exception:
                    size = int(item.get("size_bytes") or 0)
                total_bytes += size
                existing_items.append({**item, "current_size_bytes": size})
            else:
                missing_items.append(item)

        return {
            "status": "dry_run",
            "now": now_iso,
            "candidates_total": len(items),
            "existing_files": len(existing_items),
            "missing_files": len(missing_items),
            "bytes_reclaimable": total_bytes,
            "items": existing_items,
            "missing_items": missing_items,
        }

    def execute_pcap_chunks_cleanup(
        self,
        *,
        limit: int = 1000,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        safe_limit = max(1, min(int(limit or 1000), 10000))
        now_dt = now or datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM pcap_chunks
                WHERE deleted_at IS NULL
                  AND delete_after IS NOT NULL
                  AND datetime(delete_after) <= datetime(?)
                  AND retention_class IN ('benign', 'noise')
                  AND is_attack = 0
                  AND is_linked_to_incident = 0
                ORDER BY datetime(delete_after) ASC
                LIMIT ?
                """,
                (now_iso, safe_limit),
            ).fetchall()

            items = [self._pcap_chunk_row_to_dict(row) for row in rows]

            deleted_files: List[Dict[str, Any]] = []
            missing_files: List[Dict[str, Any]] = []
            failed_files: List[Dict[str, Any]] = []
            skipped_items: List[Dict[str, Any]] = []

            bytes_deleted = 0

            for item in items:
                chunk_id = item.get("chunk_id")
                chunk_path = item.get("chunk_path")
                retention_class = item.get("retention_class")

                # Final safety guard. Never delete attack/evidence chunks even if
                # a bad row somehow passed the SQL filter.
                if item.get("is_attack") or item.get("is_linked_to_incident"):
                    skipped_items.append({
                        "chunk_id": chunk_id,
                        "chunk_path": chunk_path,
                        "reason": "safety_guard_attack_or_linked_incident",
                    })
                    continue

                if retention_class not in {"benign", "noise"}:
                    skipped_items.append({
                        "chunk_id": chunk_id,
                        "chunk_path": chunk_path,
                        "reason": "safety_guard_unsupported_retention_class",
                    })
                    continue

                path_obj = Path(str(chunk_path or ""))

                try:
                    if path_obj.exists():
                        try:
                            size_before = int(path_obj.stat().st_size)
                        except Exception:
                            size_before = int(item.get("size_bytes") or 0)

                        path_obj.unlink()
                        bytes_deleted += size_before

                        conn.execute(
                            """
                            UPDATE pcap_chunks
                            SET deleted_at = ?,
                                delete_error = NULL,
                                updated_at = ?
                            WHERE chunk_id = ?
                            """,
                            (now_iso, now_iso, chunk_id),
                        )

                        deleted_files.append({
                            "chunk_id": chunk_id,
                            "chunk_path": chunk_path,
                            "retention_class": retention_class,
                            "bytes_deleted": size_before,
                        })

                    else:
                        conn.execute(
                            """
                            UPDATE pcap_chunks
                            SET deleted_at = ?,
                                delete_error = NULL,
                                updated_at = ?
                            WHERE chunk_id = ?
                            """,
                            (now_iso, now_iso, chunk_id),
                        )

                        missing_files.append({
                            "chunk_id": chunk_id,
                            "chunk_path": chunk_path,
                            "retention_class": retention_class,
                            "reason": "file_already_missing",
                        })

                except Exception as exc:
                    error_text = str(exc)

                    conn.execute(
                        """
                        UPDATE pcap_chunks
                        SET delete_error = ?,
                            updated_at = ?
                        WHERE chunk_id = ?
                        """,
                        (error_text, now_iso, chunk_id),
                    )

                    failed_files.append({
                        "chunk_id": chunk_id,
                        "chunk_path": chunk_path,
                        "retention_class": retention_class,
                        "error": error_text,
                    })

            conn.commit()

        finally:
            conn.close()

        return {
            "status": "executed",
            "now": now_iso,
            "candidates_total": len(items),
            "deleted_files": len(deleted_files),
            "missing_files": len(missing_files),
            "failed_files": len(failed_files),
            "skipped_items": len(skipped_items),
            "bytes_deleted": bytes_deleted,
            "deleted_items": deleted_files,
            "missing_items": missing_files,
            "failed_items": failed_files,
            "skipped": skipped_items,
        }


    # === SOC PHASE 2.1 PCAP CHUNK REGISTRY END ===



    # === SOC PHASE 3.1 INCIDENT ROLLUPS START ===
    def _json_list_for_rollup(self, value: Any) -> List[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(x) for x in value if str(x)]
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return []
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed if str(x)]
            except Exception:
                return [text]
        return []

    def _rollup_row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
        return {
            "rollup_id": row["rollup_id"],
            "incident_id": row["incident_id"],
            "session_id": row["session_id"],
            "target_key": row["target_key"],
            "bucket_start": row["bucket_start"],
            "bucket_end": row["bucket_end"],
            "severity": row["severity"],
            "attack_type": row["attack_type"],
            "detected_types": self._json_list_for_rollup(row["detected_types_json"]),
            "window_count": int(row["window_count"] or 0),
            "alert_count": int(row["alert_count"] or 0),
            "chunk_count": int(row["chunk_count"] or 0),
            "flow_count_total": int(row["flow_count_total"] or 0),
            "model_ready_total": int(row["model_ready_total"] or 0),
            "max_target_share": row["max_target_share"],
            "max_unique_src_ips": row["max_unique_src_ips"],
            "top_target": row["top_target"],
            "top_scan_pair": row["top_scan_pair"],
            "window_ids": self._json_list_for_rollup(row["window_ids_json"]),
            "alert_ids": self._json_list_for_rollup(row["alert_ids_json"]),
            "chunk_ids": self._json_list_for_rollup(row["chunk_ids_json"]),
            "chunk_paths": self._json_list_for_rollup(row["chunk_paths_json"]),
            "summary": row["summary"],
            "payload": payload if isinstance(payload, dict) else {},
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _floor_minute_iso(self, value: Any) -> str:
        dt = _parse_iso_dt(value) or datetime.now(timezone.utc)
        dt = dt.replace(second=0, microsecond=0)
        return dt.isoformat()

    def _bucket_end_iso(self, bucket_start_iso: str, seconds: int = 60) -> str:
        dt = _parse_iso_dt(bucket_start_iso) or datetime.now(timezone.utc).replace(second=0, microsecond=0)
        return (dt + timedelta(seconds=int(seconds))).isoformat()

    def rebuild_incident_rollups(
        self,
        *,
        incident_id: Optional[str] = None,
        session_id: Optional[str] = None,
        bucket_seconds: int = 60,
        limit: int = 5000,
    ) -> Dict[str, Any]:
        safe_limit = max(1, min(int(limit or 5000), 50000))
        bucket_seconds = int(bucket_seconds or 60)
        if bucket_seconds <= 0:
            bucket_seconds = 60

        clauses = []
        params: List[Any] = []
        if incident_id:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        conn = self._connect()
        try:
            incidents = conn.execute(
                f"""
                SELECT *
                FROM live_incidents
                {where_sql}
                ORDER BY datetime(updated_at) DESC
                LIMIT ?
                """,
                (*params, safe_limit),
            ).fetchall()

            delete_clauses = []
            delete_params: List[Any] = []
            if incident_id:
                delete_clauses.append("incident_id = ?")
                delete_params.append(incident_id)
            if session_id:
                delete_clauses.append("session_id = ?")
                delete_params.append(session_id)
            delete_where = ("WHERE " + " AND ".join(delete_clauses)) if delete_clauses else ""
            conn.execute(f"DELETE FROM incident_rollups {delete_where}", tuple(delete_params))

            now = _now_iso()
            rollups: Dict[str, Dict[str, Any]] = {}
            incidents_scanned = 0
            windows_seen = 0
            chunks_attached = 0

            for inc_row in incidents:
                incidents_scanned += 1
                inc_payload = json.loads(inc_row["payload_json"]) if inc_row["payload_json"] else {}
                if not isinstance(inc_payload, dict):
                    inc_payload = {}

                inc_id = str(inc_row["incident_id"])
                sid = str(inc_row["session_id"])
                target_key = inc_row["target_key"]
                severity = inc_row["severity"]
                attack_type = (
                    inc_payload.get("dominant_verdict")
                    or inc_payload.get("attack_type")
                    or inc_payload.get("final_file_verdict")
                    or inc_row["title"]
                )
                detected_types = set(self._json_list_for_rollup(inc_payload.get("detected_attack_types")))

                # === SOC PHASE 3.1.1 ROLLUP NOISE FILTER START ===
                # Historical false-positive incidents such as "Mixed suspicious traffic"
                # must not become SOC timeline rollups. They remain in raw history,
                # but the analyst-facing rollup timeline should contain confirmed
                # attack-like incidents only.
                attack_type_lower = str(attack_type or "").strip().lower()
                confirmed_attack_types = {
                    "ddos",
                    "dos",
                    "scanning",
                    "reconnaissance",
                    "password",
                    "brute force",
                    "bot",
                    "mixed attack-like traffic",
                }

                if attack_type_lower == "mixed suspicious traffic":
                    continue

                if attack_type_lower not in confirmed_attack_types and not detected_types:
                    continue
                # === SOC PHASE 3.1.1 ROLLUP NOISE FILTER END ===

                window_ids = self._json_list_for_rollup(inc_payload.get("window_ids"))
                alert_ids = set(self._json_list_for_rollup(inc_payload.get("alert_ids")))

                for window_id in window_ids:
                    win_row = conn.execute(
                        "SELECT * FROM live_windows WHERE window_id = ?",
                        (window_id,),
                    ).fetchone()
                    if not win_row:
                        continue

                    windows_seen += 1
                    window = self._payload_row_to_dict(win_row)
                    received_at = window.get("received_at") or win_row["received_at"]
                    bucket_start = self._floor_minute_iso(received_at)
                    bucket_end = self._bucket_end_iso(bucket_start, bucket_seconds)
                    rollup_id = f"{inc_id}_rollup_{bucket_start.replace(':','').replace('-','').replace('+00:00','Z')}"

                    chunk_row = conn.execute(
                        "SELECT * FROM pcap_chunks WHERE window_id = ?",
                        (window_id,),
                    ).fetchone()

                    chunk_id = None
                    chunk_path = None
                    if chunk_row:
                        chunks_attached += 1
                        chunk_id = chunk_row["chunk_id"]
                        chunk_path = chunk_row["chunk_path"]

                    item = rollups.setdefault(
                        rollup_id,
                        {
                            "rollup_id": rollup_id,
                            "incident_id": inc_id,
                            "session_id": sid,
                            "target_key": target_key,
                            "bucket_start": bucket_start,
                            "bucket_end": bucket_end,
                            "severity": severity,
                            "attack_type": attack_type,
                            "detected_types": set(detected_types),
                            "window_ids": [],
                            "alert_ids": set(alert_ids),
                            "chunk_ids": [],
                            "chunk_paths": [],
                            "flow_count_total": 0,
                            "model_ready_total": 0,
                            "max_target_share": None,
                            "max_unique_src_ips": None,
                            "top_target": None,
                            "top_scan_pair": None,
                        },
                    )

                    item["window_ids"].append(str(window_id))
                    if chunk_id:
                        item["chunk_ids"].append(str(chunk_id))
                    if chunk_path:
                        item["chunk_paths"].append(str(chunk_path))

                    for dt in self._json_list_for_rollup(window.get("detected_attack_types")):
                        item["detected_types"].add(dt)

                    try:
                        item["flow_count_total"] += int(window.get("flow_count_extracted") or window.get("flow_count") or 0)
                    except Exception:
                        pass
                    try:
                        item["model_ready_total"] += int(window.get("model_ready_flow_count") or 0)
                    except Exception:
                        pass

            inserted = 0
            for item in rollups.values():
                detected_types_list = sorted(item["detected_types"])
                alert_ids_list = sorted(item["alert_ids"])
                chunk_ids_list = list(dict.fromkeys(item["chunk_ids"]))
                chunk_paths_list = list(dict.fromkeys(item["chunk_paths"]))
                window_ids_list = list(dict.fromkeys(item["window_ids"]))

                summary = (
                    f"{item['attack_type']}; target={item['target_key']}; "
                    f"windows={len(window_ids_list)}; flows={int(item['flow_count_total'] or 0)}"
                )

                payload = {
                    "detected_types": detected_types_list,
                    "window_ids": window_ids_list,
                    "alert_ids": alert_ids_list,
                    "chunk_ids": chunk_ids_list,
                    "chunk_paths": chunk_paths_list,
                    "bucket_seconds": bucket_seconds,
                }

                conn.execute(
                    """
                    INSERT INTO incident_rollups (
                        rollup_id, incident_id, session_id, target_key,
                        bucket_start, bucket_end, severity, attack_type,
                        detected_types_json, window_count, alert_count, chunk_count,
                        flow_count_total, model_ready_total, max_target_share,
                        max_unique_src_ips, top_target, top_scan_pair,
                        window_ids_json, alert_ids_json, chunk_ids_json, chunk_paths_json,
                        summary, payload_json, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["rollup_id"],
                        item["incident_id"],
                        item["session_id"],
                        item["target_key"],
                        item["bucket_start"],
                        item["bucket_end"],
                        item["severity"],
                        item["attack_type"],
                        json.dumps(detected_types_list, ensure_ascii=False),
                        len(window_ids_list),
                        len(alert_ids_list),
                        len(chunk_ids_list),
                        int(item["flow_count_total"] or 0),
                        int(item["model_ready_total"] or 0),
                        item["max_target_share"],
                        item["max_unique_src_ips"],
                        item["top_target"],
                        item["top_scan_pair"],
                        json.dumps(window_ids_list, ensure_ascii=False),
                        json.dumps(alert_ids_list, ensure_ascii=False),
                        json.dumps(chunk_ids_list, ensure_ascii=False),
                        json.dumps(chunk_paths_list, ensure_ascii=False),
                        summary,
                        json.dumps(_normalize_for_json(payload), ensure_ascii=False, default=_json_default),
                        now,
                        now,
                    ),
                )
                inserted += 1

            conn.commit()

            return {
                "status": "ok",
                "incidents_scanned": incidents_scanned,
                "windows_seen": windows_seen,
                "chunks_attached": chunks_attached,
                "rollups_inserted": inserted,
                "bucket_seconds": bucket_seconds,
            }
        finally:
            conn.close()

    def list_incident_rollups(
        self,
        *,
        incident_id: Optional[str] = None,
        session_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit or 200), 5000))
        clauses = []
        params: List[Any] = []
        if incident_id:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        conn = self._connect()
        try:
            rows = conn.execute(
                f"""
                SELECT *
                FROM incident_rollups
                {where_sql}
                ORDER BY datetime(bucket_start) ASC, rollup_id ASC
                LIMIT ?
                """,
                (*params, safe_limit),
            ).fetchall()
            return [self._rollup_row_to_dict(row) for row in rows]
        finally:
            conn.close()

    def incident_rollup_audit(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            total = conn.execute("SELECT COUNT(*) AS c FROM incident_rollups").fetchone()["c"]
            by_attack = conn.execute(
                """
                SELECT COALESCE(attack_type, 'unknown') AS attack_type, COUNT(*) AS c
                FROM incident_rollups
                GROUP BY COALESCE(attack_type, 'unknown')
                ORDER BY c DESC
                LIMIT 50
                """
            ).fetchall()
            latest = conn.execute(
                """
                SELECT *
                FROM incident_rollups
                ORDER BY datetime(updated_at) DESC
                LIMIT 20
                """
            ).fetchall()
            return {
                "status": "ok",
                "total": int(total or 0),
                "by_attack": [{"attack_type": r["attack_type"], "count": int(r["c"] or 0)} for r in by_attack],
                "latest": [self._rollup_row_to_dict(r) for r in latest],
            }
        finally:
            conn.close()
    # === SOC PHASE 3.1 INCIDENT ROLLUPS END ===


    def export_session_bundle(self, session_id: str) -> Dict[str, Any]:
        session = self.get_session(session_id)
        latest_window = self.get_latest_window(session_id)
        alerts = self.list_alerts(session_id, limit=5000)
        incidents = self.list_incidents(session_id, limit=5000)

        return {
            "session": session,
            "latest_window": latest_window,
            "alerts": alerts,
            "incidents": incidents,
            "alerts_total": len(alerts),
            "incidents_total": len(incidents),
        }

# === SOC PHASE 4 NOTIFICATION STORE METHODS START ===

def _notification_row_to_dict(self, row):
    payload = {}
    response_payload = {}
    try:
        payload = json.loads(row["payload_json"] or "{}")
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}
    try:
        response_payload = json.loads(row["response_json"] or "{}")
        if not isinstance(response_payload, dict):
            response_payload = {}
    except Exception:
        response_payload = {}

    item = dict(payload)
    item.update({
        "notification_id": row["notification_id"],
        "session_id": row["session_id"],
        "incident_id": row["incident_id"],
        "alert_id": row["alert_id"],
        "window_id": row["window_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "notification_type": row["notification_type"],
        "channel": row["channel"],
        "severity": row["severity"],
        "title": row["title"],
        "message": row["message"],
        "target_key": row["target_key"],
        "cooldown_key": row["cooldown_key"],
        "delivery_status": row["delivery_status"],
        "delivery_error": row["delivery_error"],
        "delivered_at": row["delivered_at"],
        "response": response_payload,
    })
    return item


def _add_notification(self, notification_payload):
    payload = dict(notification_payload or {})
    now = _now_iso()
    if not payload.get("notification_id"):
        payload["notification_id"] = f"notification_{uuid.uuid4().hex[:16]}"
    payload["created_at"] = _to_iso(payload.get("created_at")) or now
    payload["updated_at"] = _to_iso(payload.get("updated_at")) or payload["created_at"]
    payload.setdefault("notification_type", "new_incident")
    payload.setdefault("channel", "telegram")
    payload.setdefault("severity", "low")
    payload.setdefault("title", "ATLAS-Gen SOC Alert")
    payload.setdefault("message", "")
    payload.setdefault("delivery_status", "created")

    normalized = _normalize_for_json(payload)
    response_payload = normalized.pop("response", {}) if isinstance(normalized.get("response"), dict) else {}

    conn = self._connect()
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO live_notifications (
                notification_id, session_id, incident_id, alert_id, window_id,
                created_at, updated_at, notification_type, channel, severity,
                title, message, target_key, cooldown_key, delivery_status,
                delivery_error, delivered_at, payload_json, response_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                normalized["notification_id"],
                normalized.get("session_id"),
                normalized.get("incident_id"),
                normalized.get("alert_id"),
                normalized.get("window_id"),
                normalized["created_at"],
                normalized["updated_at"],
                normalized.get("notification_type", "new_incident"),
                normalized.get("channel", "telegram"),
                normalized.get("severity", "low"),
                normalized.get("title", "ATLAS-Gen SOC Alert"),
                normalized.get("message", ""),
                normalized.get("target_key"),
                normalized.get("cooldown_key"),
                normalized.get("delivery_status", "created"),
                normalized.get("delivery_error"),
                normalized.get("delivered_at"),
                json.dumps(normalized, ensure_ascii=False, default=_json_default),
                json.dumps(response_payload, ensure_ascii=False, default=_json_default),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return normalized


def _get_notification(self, notification_id):
    conn = self._connect()
    try:
        row = conn.execute(
            "SELECT * FROM live_notifications WHERE notification_id = ?",
            (notification_id,),
        ).fetchone()
        return self._notification_row_to_dict(row) if row else None
    finally:
        conn.close()


def _get_last_notification(self, *, cooldown_key, channel="telegram"):
    conn = self._connect()
    try:
        row = conn.execute(
            """
            SELECT *
            FROM live_notifications
            WHERE cooldown_key = ? AND channel = ?
            ORDER BY datetime(created_at) DESC, notification_id DESC
            LIMIT 1
            """,
            (cooldown_key, channel),
        ).fetchone()
        return self._notification_row_to_dict(row) if row else None
    finally:
        conn.close()


def _list_notifications(self, *, session_id=None, incident_id=None, delivery_status=None, channel=None, limit=100):
    safe_limit = max(1, min(int(limit or 100), 5000))
    clauses = []
    params = []
    if session_id:
        clauses.append("session_id = ?")
        params.append(session_id)
    if incident_id:
        clauses.append("incident_id = ?")
        params.append(incident_id)
    if delivery_status:
        clauses.append("delivery_status = ?")
        params.append(delivery_status)
    if channel:
        clauses.append("channel = ?")
        params.append(channel)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    conn = self._connect()
    try:
        rows = conn.execute(
            f"""
            SELECT *
            FROM live_notifications
            {where_sql}
            ORDER BY datetime(created_at) DESC, notification_id DESC
            LIMIT ?
            """,
            (*params, safe_limit),
        ).fetchall()
        return [self._notification_row_to_dict(row) for row in rows]
    finally:
        conn.close()


def _update_notification_delivery(self, *, notification_id, delivery_status, delivered_at=None, delivery_error=None, response_payload=None):
    current = self.get_notification(notification_id)
    if current is None:
        return None
    now = _now_iso()
    response_payload = response_payload if isinstance(response_payload, dict) else {}
    current["delivery_status"] = delivery_status
    current["delivery_error"] = delivery_error
    current["delivered_at"] = _to_iso(delivered_at) if delivered_at else None
    current["updated_at"] = now

    conn = self._connect()
    try:
        conn.execute(
            """
            UPDATE live_notifications
            SET updated_at = ?, delivery_status = ?, delivery_error = ?, delivered_at = ?,
                payload_json = ?, response_json = ?
            WHERE notification_id = ?
            """,
            (
                now,
                delivery_status,
                delivery_error,
                current.get("delivered_at"),
                json.dumps(_normalize_for_json(current), ensure_ascii=False, default=_json_default),
                json.dumps(_normalize_for_json(response_payload), ensure_ascii=False, default=_json_default),
                notification_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return self.get_notification(notification_id)


SQLiteLiveStateStore._notification_row_to_dict = _notification_row_to_dict
SQLiteLiveStateStore.add_notification = _add_notification
SQLiteLiveStateStore.get_notification = _get_notification
SQLiteLiveStateStore.get_last_notification = _get_last_notification
SQLiteLiveStateStore.list_notifications = _list_notifications
SQLiteLiveStateStore.update_notification_delivery = _update_notification_delivery
# === SOC PHASE 4 NOTIFICATION STORE METHODS END ===

