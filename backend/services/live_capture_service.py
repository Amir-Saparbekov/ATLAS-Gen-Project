from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ..services.live_alerting_service import LiveAlertingService
from ..services.live_capture_backend import LiveCaptureBackend
from ..services.live_incident_service import LiveIncidentService
from ..services.live_notification_service import LiveNotificationService
from ..services.live_state_store import LiveStateStore
from ..services.pcap_pipeline import PcapPipelineDeps, run_pcap_path
from ..storage.live_sqlite_store import SQLiteLiveStateStore
from .live_bot_beacon_service import LiveBotBeaconService
from .live_notification_service import LiveNotificationService


def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now_dt().isoformat()


_BOT_PHASE_1C_PATTERN_TYPE = "confirmed_bot_like_beaconing"
_BOT_PHASE_1C_LABEL = "Bot-like / C2-like beaconing"


class LiveCaptureService:
    """
    Высокоуровневый orchestrator live monitoring.

    Что делает:
    - старт/стоп сессии live capture
    - polling новых chunk-файлов
    - прогон chunk через run_pcap_path(...)
    - сохранение live windows
    - генерация alert'ов
    - корреляция в incidents

    Что НЕ делает:
    - не вызывает LLM в hot path
    - не рендерит UI
    """

    def __init__(
        self,
        *,
        store: Optional[LiveStateStore] = None,
        capture_backend: Optional[LiveCaptureBackend] = None,
        alerting_service: Optional[LiveAlertingService] = None,
        incident_service: Optional[LiveIncidentService] = None,
        notification_service: Optional[LiveNotificationService] = None,
        pcap_deps: Optional[PcapPipelineDeps] = None,
        base_capture_dir: Optional[Path] = None,
        poll_interval_sec: float = 1.0,
        chunk_pattern: str = "live_chunk",
    ) -> None:
        self.store: LiveStateStore = store or SQLiteLiveStateStore()
        self.capture_backend = capture_backend or LiveCaptureBackend()
        self.alerting_service = alerting_service or LiveAlertingService()
        self.incident_service = incident_service or LiveIncidentService(self.store)
        self.notification_service = notification_service or LiveNotificationService(self.store)
        self.bot_beacon_service = LiveBotBeaconService()

        self.pcap_deps = pcap_deps
        self.poll_interval_sec = max(0.5, float(poll_interval_sec))
        self.chunk_pattern = chunk_pattern

        if base_capture_dir is None:
            base_dir = Path(__file__).resolve().parents[2]
            runtime_dir = base_dir / "runtime_data" / "live_capture"
            runtime_dir.mkdir(parents=True, exist_ok=True)
            base_capture_dir = runtime_dir

        self.base_capture_dir = Path(base_capture_dir)
        self.base_capture_dir.mkdir(parents=True, exist_ok=True)

        self._tasks: Dict[str, asyncio.Task] = {}
        self._processed_chunks: Dict[str, Set[str]] = {}
        self._session_dirs: Dict[str, str] = {}

    def set_pcap_deps(self, deps: PcapPipelineDeps) -> None:
        self.pcap_deps = deps

    def _ensure_ready(self) -> None:
        if self.pcap_deps is None:
            raise RuntimeError("PcapPipelineDeps не заданы для LiveCaptureService")

        if self.pcap_deps.ml_model is None:
            raise RuntimeError("ML model не загружена для live mode")

        if not self.pcap_deps.feature_names:
            raise RuntimeError("feature_names не загружены для live mode")

    def _make_session_id(self) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return f"live_{ts}_{id(self) % 100000:05d}"

    def _get_session_dir(self, session_id: str) -> Path:
        if session_id in self._session_dirs:
            return Path(self._session_dirs[session_id])
        session_dir = self.base_capture_dir / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        self._session_dirs[session_id] = str(session_dir)
        return session_dir

    def _list_chunk_files(self, session_id: str) -> List[str]:
        files = self.capture_backend.get_chunk_files(session_id)
        if files:
            return files

        session_dir = self._get_session_dir(session_id)
        candidates: List[Path] = []
        candidates.extend(session_dir.glob(f"{self.chunk_pattern}*.pcap"))
        candidates.extend(session_dir.glob(f"{self.chunk_pattern}*.pcapng"))
        candidates = sorted(
            candidates,
            key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
        )
        return [str(p) for p in candidates if p.exists()]

    def list_interfaces(self) -> List[Dict[str, Any]]:
        return self.capture_backend.list_interfaces()

    async def start_session(
        self,
        *,
        interface_name: str,
        window_sec: int,
        ring_count: int,
        snaplen: int,
        bpf_filter: str = "",
        enable_llm: bool = False,
        session_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._ensure_ready()

        session_id = self._make_session_id()
        session_dir = self._get_session_dir(session_id)

        self.store.create_session(
            session_id=session_id,
            interface_name=interface_name,
            window_sec=window_sec,
            ring_count=ring_count,
            snaplen=snaplen,
            bpf_filter=bpf_filter,
            enable_llm=enable_llm,
            session_name=session_name,
        )

        try:
            self.capture_backend.start_capture(
                session_id=session_id,
                interface_name=interface_name,
                output_dir=str(session_dir),
                window_sec=window_sec,
                ring_count=ring_count,
                snaplen=snaplen,
                bpf_filter=bpf_filter,
                chunk_pattern=self.chunk_pattern,
            )
            self.store.update_session_status(session_id, "running")
            self._processed_chunks[session_id] = set()

            task = asyncio.create_task(self._run_session_loop(session_id))
            self._tasks[session_id] = task

            return self.get_status(session_id)

        except Exception as e:
            self.store.update_session_status(session_id, "error", last_error=str(e))
            raise


    async def stop_session(self, session_id: str) -> Dict[str, Any]:
        """
        Fast stop for live monitoring.

        Важно:
        - stop endpoint не должен ждать тяжёлую обработку всех оставшихся PCAP chunks;
        - иначе при DDoS/flood frontend получает Read timed out;
        - незавершённые chunks остаются на диске и могут быть проверены offline через debug_pcap_verdict.py.
        """
        task = self._tasks.pop(session_id, None)

        try:
            self.capture_backend.stop_capture(session_id)
        except Exception as e:
            self.store.update_session_status(
                session_id,
                "error",
                last_error=f"stop_capture failed: {e}",
            )
            raise

        if task is not None:
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=2.0)
            except asyncio.CancelledError:
                pass
            except asyncio.TimeoutError:
                # Если worker уже ушёл в тяжёлый pipeline, не блокируем stop endpoint.
                pass
            except Exception:
                pass

        self.store.update_session_status(
            session_id,
            "stopped",
            stopped_at=_now_dt(),
        )
        return self.get_status(session_id)

    async def _run_session_loop(self, session_id: str) -> None:
        try:
            while True:
                session = self.store.get_session(session_id)
                if session is None:
                    break

                status = str(session.get("status") or "")
                if status not in {"starting", "running"}:
                    break

                await self.process_pending_chunks_once(session_id, process_all=False)
                await asyncio.sleep(self.poll_interval_sec)

        except asyncio.CancelledError:
            raise
        except Exception as e:
            self.store.update_session_status(session_id, "error", last_error=str(e))
            raise

    def _should_skip_latest_while_running(self, session_id: str) -> bool:
        return self.capture_backend.is_running(session_id)

    def _build_window_payload(
        self,
        session_id: str,
        chunk_path: str,
        session: Dict[str, Any],
        pcap_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        path_obj = Path(chunk_path)
        stat = path_obj.stat()
        ended_at = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        window_sec = int(session.get("window_sec") or 10)
        started_at = ended_at.timestamp() - window_sec
        started_at_dt = datetime.fromtimestamp(started_at, tz=timezone.utc)

        window_id = f"{session_id}_win_{path_obj.stem}_{int(stat.st_mtime * 1000)}"

        risk_level = None
        narrative_payload = pcap_result.get("narrative_payload") or {}
        if isinstance(narrative_payload, dict):
            risk_level = (
                narrative_payload.get("risk_assessment", {}) or {}
            ).get("risk_level")

        postprocess_summary = pcap_result.get("postprocess_summary") or {}
        top_flood_target = None
        top_scan_pair = None
        if isinstance(postprocess_summary, dict):
            flood_targets = postprocess_summary.get("flood_targets_preview") or []
            scan_pairs = postprocess_summary.get("scan_pairs_preview") or []
            if flood_targets:
                top_flood_target = flood_targets[0]
            if scan_pairs:
                top_scan_pair = scan_pairs[0]

        return {
            "window_id": window_id,
            "session_id": session_id,
            "chunk_path": str(path_obj),
            "started_at": started_at_dt.isoformat(),
            "ended_at": ended_at.isoformat(),
            "received_at": _now_iso(),
            **pcap_result,
            "risk_assessment": {
                "risk_level": risk_level,
            },
            "top_flood_target": top_flood_target,
            "top_scan_pair": top_scan_pair,
        }

    def _is_bot_like_alert_payload(self, alert_payload: Dict[str, Any]) -> bool:
        if not isinstance(alert_payload, dict):
            return False
        evidence = alert_payload.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}
        return (
            str(evidence.get("pattern_type") or "") == _BOT_PHASE_1C_PATTERN_TYPE
            and str(evidence.get("detection_stage") or "").lower() == "confirmed"
        )

    def _bot_like_alert_exists(self, session_id: str, alert_payload: Dict[str, Any]) -> bool:
        if not self._is_bot_like_alert_payload(alert_payload):
            return False

        target_key = str(alert_payload.get("target_key") or "").strip()
        if not target_key:
            return False

        try:
            existing_alerts = self.store.list_alerts(session_id, limit=5000)
        except Exception:
            return False

        for item in existing_alerts:
            if not isinstance(item, dict):
                continue
            if str(item.get("target_key") or "").strip() != target_key:
                continue
            evidence = item.get("evidence")
            if not isinstance(evidence, dict):
                evidence = {}
            if (
                str(evidence.get("pattern_type") or "") == _BOT_PHASE_1C_PATTERN_TYPE
                and str(evidence.get("detection_stage") or "").lower() == "confirmed"
            ):
                return True

        return False

    def _bot_like_alert_already_queued(
        self,
        alert_payloads: List[Dict[str, Any]],
        candidate: Dict[str, Any],
    ) -> bool:
        if not self._is_bot_like_alert_payload(candidate):
            return False
        target_key = str(candidate.get("target_key") or "").strip()
        for item in alert_payloads:
            if not self._is_bot_like_alert_payload(item):
                continue
            if str(item.get("target_key") or "").strip() == target_key:
                return True
        return False

    def _refresh_duplicate_bot_like_incident(
        self,
        session_id: str,
        alert_like_payload: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        if not self._is_bot_like_alert_payload(alert_like_payload):
            return None
        refresher = getattr(self.incident_service, "refresh_bot_like_incident_evidence", None)
        if not callable(refresher):
            return None
        try:
            refreshed = refresher(session_id=session_id, alert_like_payload=alert_like_payload)
        except Exception:
            return None
        return refreshed if isinstance(refreshed, dict) else None

    async def _process_chunk_file(
        self,
        session_id: str,
        chunk_path: str,
    ) -> Dict[str, Any]:
        self._ensure_ready()

        session = self.store.get_session(session_id)
        if session is None:
            raise RuntimeError(f"Live session not found: {session_id}")

        def _run_pipeline_sync() -> Dict[str, Any]:
            return asyncio.run(
                run_pcap_path(
                    pcap_path=Path(chunk_path),
                    filename=Path(chunk_path).name,
                    deps=self.pcap_deps,
                    include_items=False,
                    include_report_context=True,
                )
            )

        # Heavy PCAP parsing / feature extraction / inference must not block FastAPI event loop.
        pcap_result = await asyncio.to_thread(_run_pipeline_sync)

        window_payload = self._build_window_payload(
            session_id=session_id,
            chunk_path=chunk_path,
            session=session,
            pcap_result=pcap_result,
        )

        try:
            previous_windows = self.store.list_windows(session_id, limit=200)
            bot_patch = self.bot_beacon_service.evaluate(
                session_id=session_id,
                current_window_payload=window_payload,
                previous_windows=previous_windows,
            )
            if bot_patch:
                if bot_patch.get("bot_detection_stage"):
                    window_payload["bot_detection_stage"] = bot_patch.get("bot_detection_stage")
                if isinstance(bot_patch.get("bot_like_confirmed_patterns"), list):
                    window_payload["bot_like_confirmed_patterns"] = bot_patch.get("bot_like_confirmed_patterns")

                postprocess_summary = window_payload.get("postprocess_summary")
                if not isinstance(postprocess_summary, dict):
                    postprocess_summary = {}
                    window_payload["postprocess_summary"] = postprocess_summary

                summary_patch = bot_patch.get("postprocess_summary")
                if isinstance(summary_patch, dict):
                    for key in ("bot_detection_stage", "bot_like_confirmed_patterns"):
                        if key in summary_patch:
                            postprocess_summary[key] = summary_patch[key]
        except Exception:
            # Phase 1B correlation metadata must never break the live hot path.
            pass

        stored_window = self.store.add_window(session_id, window_payload)

        stored_alert = None
        stored_incident = None
        stored_alerts: List[Dict[str, Any]] = []
        stored_incidents: List[Dict[str, Any]] = []

        if pcap_result.get("status") == "ok":
            alert_payloads: List[Dict[str, Any]] = []
            alert_payload = self.alerting_service.build_alert_payload(
                session_id=session_id,
                window_payload=stored_window,
            )
            if alert_payload:
                alert_payloads.append(alert_payload)

            bot_alert_builder = getattr(self.alerting_service, "build_bot_like_alert_payloads", None)
            if callable(bot_alert_builder):
                try:
                    bot_alert_payloads = bot_alert_builder(
                        session_id=session_id,
                        window_payload=stored_window,
                    )
                except Exception:
                    bot_alert_payloads = []

                for bot_alert_payload in bot_alert_payloads or []:
                    if not isinstance(bot_alert_payload, dict):
                        continue
                    if not self._is_bot_like_alert_payload(bot_alert_payload):
                        continue
                    if self._refresh_duplicate_bot_like_incident(session_id, bot_alert_payload):
                        continue
                    if self._bot_like_alert_exists(session_id, bot_alert_payload):
                        self._refresh_duplicate_bot_like_incident(session_id, bot_alert_payload)
                        continue
                    if self._bot_like_alert_already_queued(alert_payloads, bot_alert_payload):
                        continue
                    alert_payloads.append(bot_alert_payload)

            for alert_payload in alert_payloads:
                stored_alert = self.store.add_alert(session_id, alert_payload)
                stored_incident = self.incident_service.upsert_incident_from_alert(
                    session_id=session_id,
                    alert_payload=stored_alert,
                )
                if isinstance(stored_alert, dict):
                    stored_alerts.append(stored_alert)
                if isinstance(stored_incident, dict):
                    stored_incidents.append(stored_incident)

            if stored_alerts:
                stored_alert = stored_alerts[0]
            if stored_incidents:
                stored_incident = stored_incidents[0]

        stored_chunk = None
        try:
            if hasattr(self.store, "upsert_pcap_chunk_from_window"):
                stored_chunk = self.store.upsert_pcap_chunk_from_window(
                    session_id=session_id,
                    chunk_path=chunk_path,
                    window_payload=stored_window,
                    alert_payload=stored_alert,
                    incident_payload=stored_incident,
                )
        except Exception:
            # Chunk registry must never break live detection hot path.
            stored_chunk = None

        stored_rollups = []
        rollups_by_incident: Dict[str, List[Dict[str, Any]]] = {}
        try:
            # === SOC PHASE 3.2 AUTO INCIDENT ROLLUP UPDATE START ===
            # Keep the analyst-facing minute timeline fresh while live capture is running.
            # We rebuild only the affected incident, so this stays lightweight and does not
            # slow down the full live loop like a session-wide rebuild would.
            for incident_for_rollup in stored_incidents:
                if not incident_for_rollup or not hasattr(self.store, "rebuild_incident_rollups"):
                    continue
                incident_id_for_rollup = incident_for_rollup.get("incident_id")
                if incident_id_for_rollup:
                    self.store.rebuild_incident_rollups(
                        incident_id=str(incident_id_for_rollup),
                        bucket_seconds=60,
                        limit=1,
                    )
                    if hasattr(self.store, "list_incident_rollups"):
                        incident_rollups = self.store.list_incident_rollups(
                            incident_id=str(incident_id_for_rollup),
                            limit=500,
                        )
                        rollups_by_incident[str(incident_id_for_rollup)] = incident_rollups
                        if not stored_rollups:
                            stored_rollups = incident_rollups
            # === SOC PHASE 3.2 AUTO INCIDENT ROLLUP UPDATE END ===
        except Exception:
            # Rollups are SOC convenience metadata; they must never break live detection.
            stored_rollups = []
            rollups_by_incident = {}

        stored_notification = None
        stored_notifications: List[Dict[str, Any]] = []
        try:
            # === SOC PHASE 4 TELEGRAM NOTIFICATION START ===
            # Telegram notification is outside LLM and must not block/break live detection.
            # Policy/cooldown/deduplication lives in LiveNotificationService.
            if self.notification_service:
                for alert_for_notification, incident_for_notification in zip(stored_alerts, stored_incidents):
                    if not alert_for_notification or not incident_for_notification:
                        continue
                    incident_id_for_notification = str(incident_for_notification.get("incident_id") or "")
                    notification_rollups = rollups_by_incident.get(
                        incident_id_for_notification,
                        stored_rollups,
                    )
                    notification = await asyncio.to_thread(
                        self.notification_service.handle_attack_event,
                        session_id=session_id,
                        alert_payload=alert_for_notification,
                        incident_payload=incident_for_notification,
                        window_payload=stored_window,
                        rollups=notification_rollups,
                    )
                    if isinstance(notification, dict):
                        stored_notifications.append(notification)
                if stored_notifications:
                    stored_notification = stored_notifications[0]
            # === SOC PHASE 4 TELEGRAM NOTIFICATION END ===
        except Exception as e:
            stored_notification = {
                "status": "notification_error",
                "error": str(e),
            }

        return {
            "window": stored_window,
            "alert": stored_alert,
            "alerts": stored_alerts,
            "incident": stored_incident,
            "incidents": stored_incidents,
            "pcap_chunk": stored_chunk,
            "rollups_total": len(stored_rollups),
            "rollups": stored_rollups,
            "notification": stored_notification,
            "notifications": stored_notifications,
        }

    async def process_pending_chunks_once(
        self,
        session_id: str,
        *,
        process_all: bool = False,
    ) -> List[Dict[str, Any]]:
        session = self.store.get_session(session_id)
        if session is None:
            return []

        chunk_files = self._list_chunk_files(session_id)
        if not chunk_files:
            return []

        processed_set = self._processed_chunks.setdefault(session_id, set())
        processed_set.update(self._stored_processed_chunk_paths(session_id))
        pending = [path for path in chunk_files if path not in processed_set]

        if not pending:
            return []

        pending = sorted(
            pending,
            key=lambda p: Path(p).stat().st_mtime if Path(p).exists() else 0.0,
        )

        if not process_all and self._should_skip_latest_while_running(session_id):
            # Пока dumpcap пишет, самый свежий chunk может быть еще не закрыт.
            # Его нельзя обрабатывать, иначе в SQLite попадет неполный результат.
            if len(pending) <= 1:
                return []
            pending = pending[:-1]

        results: List[Dict[str, Any]] = []

        for chunk_path in pending:
            try:
                path_obj = Path(chunk_path)

                if not process_all:
                    age_sec = _now_dt().timestamp() - path_obj.stat().st_mtime
                    if age_sec < 2.0:
                        continue
                result = await self._process_chunk_file(session_id, chunk_path)
                processed_set.add(chunk_path)
                results.append(result)
            except Exception as e:
                self.store.update_session_status(session_id, "error", last_error=str(e))
                raise

        return results


    # ATLAS-GEN LIVE SERVICE PRODUCT FIX V3
    def _stored_processed_chunk_paths(self, session_id: str) -> Set[str]:
        """Return chunk paths that are already stored as live windows."""
        try:
            windows = self.store.list_windows(session_id, limit=5000)
        except Exception:
            return set()

        paths: Set[str] = set()
        for window in windows:
            if not isinstance(window, dict):
                continue
            chunk_path = str(window.get("chunk_path") or "")
            if chunk_path:
                paths.add(chunk_path)
        return paths

    async def process_pending_chunks(self, session_id: str) -> Dict[str, Any]:
        """
        Process PCAP chunks that were created by dumpcap but were not processed
        before fast-stop returned. Intended for post-stop completion.
        """
        session = self.store.get_session(session_id)
        if session is None:
            return {"session_id": session_id, "status": "not_found", "processed": 0, "skipped": 0, "pending_remaining": 0}

        chunk_files = self._list_chunk_files(session_id)
        already_before = self._stored_processed_chunk_paths(session_id)
        pending_before = [p for p in chunk_files if p not in already_before]

        results = await self.process_pending_chunks_once(session_id, process_all=True)

        already_after = self._stored_processed_chunk_paths(session_id)
        pending_after = [p for p in chunk_files if p not in already_after]

        return {
            "session_id": session_id,
            "status": "ok",
            "chunks_total": len(chunk_files),
            "already_processed_before": len(already_before),
            "pending_before": len(pending_before),
            "processed": len(results),
            "processed_window_ids": [
                ((r.get("window") or {}).get("window_id"))
                for r in results
                if isinstance(r, dict)
            ],
            "pending_remaining": len(pending_after),
            "windows_processed": self.get_status(session_id).get("windows_processed", 0),
            "alerts_open": self.store.count_open_alerts(session_id),
            "incidents_open": self.store.count_open_incidents(session_id),
        }

    def summarize_session(self, session_id: str) -> Dict[str, Any]:
        """
        Aggregate all processed live windows into one session-level verdict.

        Итог сессии строится только по подтвержденным attack-like сигналам:
        - postprocess attack patterns: flood / scan / service pressure / mixed attack-like;
        - alerts/incidents;
        - явный финальный verdict окна с не-низким risk.

        Сырые ML-классы из единичных flow в обычном Wi-Fi трафике не должны сами по себе
        превращать всю сессию в Password attack / Brute Force / Mixed attack-like traffic.
        Они остаются как noise/observation, пока нет подтвержденного паттерна или alert.
        """
        session = self.store.get_session(session_id)
        windows = self.store.list_windows(session_id, limit=5000)
        alerts = self.store.list_alerts(session_id, limit=5000)
        incidents = self.store.list_incidents(session_id, limit=5000)
        chunk_files = self._list_chunk_files(session_id)
        processed_chunk_paths = self._stored_processed_chunk_paths(session_id)
        pending_chunk_paths = [p for p in chunk_files if p not in processed_chunk_paths]

        valid_windows = [w for w in windows if int(w.get("model_ready_flow_count") or 0) > 0]

        def _safe_list(value: Any) -> List[Any]:
            return value if isinstance(value, list) else []

        def _safe_dict(value: Any) -> Dict[str, Any]:
            return value if isinstance(value, dict) else {}

        benign_like_verdicts = {
            "Benign",
            "Benign-dominant",
            "Benign-dominant with minor suspicious noise",
            "No processed model-ready windows",
        }
        weak_noise_verdicts = {
            "Mixed suspicious traffic",
            "Benign-dominant with minor suspicious noise",
        }
        attack_verdicts = {
            "DDoS",
            "DoS",
            "scanning",
            "Reconnaissance",
            "password",
            "Brute Force",
            "Bot",
            "Mixed attack-like traffic",
        }
        bot_like_display_label = "Bot-like / C2-like beaconing"

        def _is_low_risk(value: Any) -> bool:
            return str(value or "").strip().lower() in {"низкий", "low"}

        def _normalize_attack_type(value: Any) -> Optional[str]:
            text_value = str(value or "").strip()
            if not text_value:
                return None
            normalized_key = " ".join(
                text_value.lower().replace("_", " ").replace("-", " ").split()
            )
            bot_aliases = {
                "bot",
                "bot like",
                "bot like beaconing",
                "confirmed bot like beaconing",
                "bot like / c2 like beaconing",
            }
            if normalized_key in bot_aliases:
                return "Bot"
            aliases = {
                "Password attack": "password",
                "credential_attack": "password",
                "credential_access": "password",
                "port_scan": "scanning",
                "scan": "scanning",
                "recon": "Reconnaissance",
            }
            return aliases.get(text_value, text_value)

        def _window_has_confirmed_attack_signal(w: Dict[str, Any]) -> bool:
            verdict = str(w.get("final_file_verdict") or "")
            risk = w.get("risk_level")
            patterns_for_window = _safe_list(w.get("attack_patterns_detected"))

            if bool(w.get("attack_pattern_applied")):
                return True
            if patterns_for_window:
                return True
            if w.get("primary_attack_verdict"):
                return True

            # Mixed suspicious traffic — слабое наблюдение, не атака уровня сессии.
            if verdict in weak_noise_verdicts:
                return False
            if verdict in benign_like_verdicts:
                return False

            # Поддержка старых окон без attack_patterns_detected.
            if verdict in attack_verdicts and not _is_low_risk(risk):
                return True

            return False

        def _add_attack_type(target: Set[str], value: Any) -> None:
            normalized = _normalize_attack_type(value)
            if not normalized:
                return
            if normalized in benign_like_verdicts or normalized in weak_noise_verdicts:
                return
            target.add(normalized)

        def _add_counts(target: Dict[str, int], counts: Dict[str, Any], allowed_types: Optional[Set[str]] = None) -> None:
            if not isinstance(counts, dict):
                return
            for cls, count in counts.items():
                normalized = _normalize_attack_type(cls)
                if not normalized or normalized == "Benign":
                    continue
                if normalized in benign_like_verdicts or normalized in weak_noise_verdicts:
                    continue
                if allowed_types is not None and normalized not in allowed_types:
                    continue
                try:
                    target[normalized] = target.get(normalized, 0) + int(count or 0)
                except Exception:
                    continue

        detected_types: Set[str] = set()
        techniques: Dict[str, Dict[str, Any]] = {}
        verdict_counts: Dict[str, int] = {}
        attack_flow_counts: Dict[str, int] = {}
        noise_flow_counts: Dict[str, int] = {}
        patterns: List[Dict[str, Any]] = []
        bot_like_confirmed_patterns: List[Dict[str, Any]] = []
        bot_like_candidate_groups_map: Dict[str, Dict[str, Any]] = {}
        bot_like_seen_patterns: Set[str] = set()
        confirmed_attack_windows = 0
        noise_windows = 0
        no_confirmed_message_ru = "Подтверждённые атакующие паттерны не обнаружены"
        insufficient_data_message_ru = "Недостаточно данных для итоговой сводки"
        message_ru = ""
        summary_text_ru = ""

        def _bot_candidates_for_window(w: Dict[str, Any]) -> List[Dict[str, Any]]:
            postprocess = _safe_dict(w.get("postprocess_summary"))
            candidates = w.get("bot_like_candidates")
            if not isinstance(candidates, list):
                candidates = postprocess.get("bot_like_candidates")
            return [item for item in _safe_list(candidates) if isinstance(item, dict)]

        def _bot_confirmed_for_window(w: Dict[str, Any]) -> List[Dict[str, Any]]:
            postprocess = _safe_dict(w.get("postprocess_summary"))
            confirmed_patterns = w.get("bot_like_confirmed_patterns")
            if not isinstance(confirmed_patterns, list):
                confirmed_patterns = postprocess.get("bot_like_confirmed_patterns")
            return [item for item in _safe_list(confirmed_patterns) if isinstance(item, dict)]

        def _collect_bot_metadata(w: Dict[str, Any]) -> None:
            window_id = str(w.get("window_id") or "")
            for candidate in _bot_candidates_for_window(w):
                src_ip = str(candidate.get("src_ip") or "").strip()
                dst_ip = str(candidate.get("dst_ip") or "").strip()
                protocol = str(candidate.get("protocol") or "").strip()
                if not src_ip or not dst_ip or not protocol:
                    continue

                group_key = f"{src_ip}|{dst_ip}|{protocol}"
                group = bot_like_candidate_groups_map.setdefault(
                    group_key,
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": candidate.get("protocol"),
                        "dst_ports": [],
                        "candidate_windows": 0,
                        "total_candidate_flows": 0,
                        "evidence_window_ids": [],
                    },
                )

                ports = set(group.get("dst_ports") or [])
                for port in _safe_list(candidate.get("dst_ports")):
                    try:
                        ports.add(int(float(port)))
                    except Exception:
                        continue
                group["dst_ports"] = sorted(ports)

                try:
                    flow_count = int(float(candidate.get("flow_count") or 0))
                except Exception:
                    flow_count = 0
                group["total_candidate_flows"] = int(group.get("total_candidate_flows") or 0) + flow_count

                evidence_window_ids = group.setdefault("evidence_window_ids", [])
                if window_id and window_id not in evidence_window_ids:
                    evidence_window_ids.append(window_id)
                    group["candidate_windows"] = len(evidence_window_ids)

            for pattern in _bot_confirmed_for_window(w):
                pattern_key = "|".join(
                    [
                        str(pattern.get("pattern_type") or ""),
                        str(pattern.get("src_ip") or ""),
                        str(pattern.get("dst_ip") or ""),
                        str(pattern.get("protocol") or ""),
                        ",".join(str(p) for p in _safe_list(pattern.get("dst_ports"))),
                    ]
                )
                if pattern_key in bot_like_seen_patterns:
                    continue
                bot_like_seen_patterns.add(pattern_key)
                bot_like_confirmed_patterns.append(pattern)

        for w in valid_windows:
            _collect_bot_metadata(w)

            verdict = str(w.get("final_file_verdict") or "")
            if verdict:
                verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1

            final_counts = _safe_dict(w.get("final_class_counts"))
            confirmed = _window_has_confirmed_attack_signal(w)

            if not confirmed:
                if verdict and verdict not in benign_like_verdicts:
                    noise_windows += 1
                _add_counts(noise_flow_counts, final_counts, allowed_types=None)
                continue

            confirmed_attack_windows += 1

            window_types: Set[str] = set()
            _add_attack_type(window_types, w.get("primary_attack_verdict"))

            for t in _safe_list(w.get("detected_attack_types")):
                _add_attack_type(window_types, t)

            for p in _safe_list(w.get("attack_patterns_detected")):
                if isinstance(p, dict):
                    patterns.append(p)
                    _add_attack_type(window_types, p.get("verdict"))

            if verdict and verdict != "Mixed attack-like traffic":
                _add_attack_type(window_types, verdict)

            if not window_types and verdict in attack_verdicts:
                _add_attack_type(window_types, verdict)

            detected_types.update(window_types)
            _add_counts(attack_flow_counts, final_counts, allowed_types=window_types or None)

            current = _safe_dict(w.get("current_technique"))
            tid = current.get("short_id") or current.get("id")
            if tid:
                techniques[str(tid)] = current

        # Backward-compatible страховка для старых данных.
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            _add_attack_type(detected_types, alert.get("final_file_verdict"))
            evidence = _safe_dict(alert.get("evidence"))
            _add_attack_type(detected_types, evidence.get("final_file_verdict"))
            current_tid = alert.get("current_technique_id")
            current_name = alert.get("current_technique_name")
            if current_tid and current_tid not in techniques:
                techniques[str(current_tid)] = {"id": current_tid, "short_id": current_tid, "name": current_name}

        for incident in incidents:
            if not isinstance(incident, dict):
                continue
            _add_attack_type(detected_types, incident.get("dominant_attack_class_for_mitre"))

        has_confirmed_session_signal = bool(
            detected_types
            or patterns
            or techniques
            or confirmed_attack_windows > 0
        )

        attack_priority = ["DDoS", "DoS", "Brute Force", "password", "scanning", "Reconnaissance", "Bot"]
        dominant_attack = None
        if has_confirmed_session_signal:
            for cls in attack_priority:
                if cls in detected_types:
                    dominant_attack = cls
                    break
            if dominant_attack is None and attack_flow_counts:
                dominant_attack = max(attack_flow_counts.items(), key=lambda kv: kv[1])[0]

        multi_attack = bool(has_confirmed_session_signal and len(detected_types) > 1)
        bot_only_session = bool(has_confirmed_session_signal and detected_types == {"Bot"})
        if bot_only_session:
            dominant_attack = bot_like_display_label

        if not valid_windows:
            session_verdict = "No processed model-ready windows"
            risk_level = "Не определен"
            message_ru = insufficient_data_message_ru
            summary_text_ru = insufficient_data_message_ru
        elif not has_confirmed_session_signal:
            session_verdict = "No confirmed attack-like traffic"
            risk_level = "low"
            dominant_attack = None
            multi_attack = False
            detected_types = set()
            attack_flow_counts = {}
            techniques = {}
            message_ru = no_confirmed_message_ru
            summary_text_ru = no_confirmed_message_ru
        else:
            sorted_detected_types = sorted(detected_types)
            if multi_attack:
                session_verdict = "Mixed attack-like traffic"
            elif dominant_attack:
                session_verdict = dominant_attack
            elif sorted_detected_types:
                session_verdict = sorted_detected_types[0]
            else:
                session_verdict = "No confirmed attack-like traffic"
                risk_level = "low"
                dominant_attack = None
                multi_attack = False
                attack_flow_counts = {}
                techniques = {}
                message_ru = no_confirmed_message_ru
                summary_text_ru = no_confirmed_message_ru

            if session_verdict != "No confirmed attack-like traffic":
                has_high_alert = any(str(a.get("severity") or "").lower() == "high" for a in alerts if isinstance(a, dict))
                has_high_incident = any(str(i.get("severity") or "").lower() == "high" for i in incidents if isinstance(i, dict))

                if {"DDoS", "DoS", "Brute Force"}.intersection(detected_types) or has_high_alert or has_high_incident:
                    risk_level = "Высокий"
                elif multi_attack:
                    risk_level = "Высокий"
                elif {"scanning", "Reconnaissance", "password", "Bot"}.intersection(detected_types):
                    risk_level = "Средний"
                else:
                    risk_level = "Средний"

        detected_text = ", ".join(sorted(detected_types)) if detected_types else "none"
        summary_text = (
            f"Processed {len(valid_windows)} valid windows out of {len(windows)} stored windows. "
            f"Detected types: {detected_text}. "
            f"Pending PCAP chunks: {len(pending_chunk_paths)}."
        )
        if not summary_text_ru:
            summary_text_ru = summary_text

        bot_like_candidate_groups = list(bot_like_candidate_groups_map.values())

        return {
            "session_id": session_id,
            "status": (session or {}).get("status"),
            "session_verdict": session_verdict,
            "session_risk_level": risk_level,
            "message_ru": message_ru,
            "dominant_attack": dominant_attack,
            "multi_attack_detected": multi_attack,
            "detected_attack_types": sorted(detected_types),
            "techniques": list(techniques.values()),
            "attack_flow_counts": attack_flow_counts,
            "suspicious_noise_flow_counts": noise_flow_counts,
            "window_verdict_counts": verdict_counts,
            "attack_patterns_count": len(patterns),
            "confirmed_attack_windows": confirmed_attack_windows,
            "noise_windows": noise_windows,
            "windows_total": len(windows),
            "valid_windows": len(valid_windows),
            "pcap_chunks_total": len(chunk_files),
            "pcap_chunks_processed": len(processed_chunk_paths),
            "pcap_chunks_pending": len(pending_chunk_paths),
            "alerts_total": len(alerts),
            "incidents_total": len(incidents),
            "bot_like_confirmed_count": len(bot_like_confirmed_patterns),
            "bot_like_confirmed_patterns": bot_like_confirmed_patterns,
            "bot_like_candidate_groups": bot_like_candidate_groups,
            "summary_text": summary_text,
            "summary_text_ru": summary_text_ru,
            "needs_pending_processing": len(pending_chunk_paths) > 0,
        }


    # === SOC PHASE 1 INCIDENT INBOX METHODS START ===
    def _sort_time_key(self, item: Dict[str, Any]) -> str:
        if not isinstance(item, dict):
            return ""
        return str(
            item.get("updated_at")
            or item.get("last_seen_at")
            or item.get("created_at")
            or item.get("received_at")
            or ""
        )

    def _is_noise_soc_item(self, item: Dict[str, Any]) -> bool:
        # True = hide from default SOC inbox.
        # This does not delete historical records. Use include_noise=true to inspect them.
        if not isinstance(item, dict):
            return True

        verdict = str(
            item.get("dominant_verdict")
            or item.get("final_file_verdict")
            or item.get("title")
            or ""
        ).lower()

        category = str(item.get("category") or "").lower()
        technique_id = item.get("current_technique_id")
        severity = str(item.get("severity") or "").lower()

        evidence = item.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}

        latest = evidence.get("latest_evidence")
        if not isinstance(latest, dict):
            latest = evidence

        patterns = latest.get("attack_patterns_detected")
        has_patterns = isinstance(patterns, list) and len(patterns) > 0

        if technique_id or has_patterns:
            return False

        if category == "suspicious_activity":
            return True

        if "mixed suspicious traffic" in verdict:
            return True

        if "benign" in verdict or "normal traffic" in verdict or "нормальный" in verdict:
            return True

        if not technique_id and not has_patterns and severity not in {"high", "critical"}:
            return True

        return False


    def list_recent_incidents(
        self,
        *,
        status: Optional[str] = None,
        limit: int = 100,
        session_limit: int = 500,
        include_noise: bool = False,
    ) -> Dict[str, Any]:
        safe_limit = max(1, min(int(limit or 100), 5000))
        safe_session_limit = max(1, min(int(session_limit or 500), 5000))

        sessions = self.store.list_sessions(limit=safe_session_limit)
        all_items: List[Dict[str, Any]] = []

        for session in sessions:
            if not isinstance(session, dict):
                continue
            sid = session.get("session_id")
            if not sid:
                continue
            try:
                incidents = self.store.list_incidents(str(sid), status=status, limit=5000)
            except Exception:
                incidents = []

            for incident in incidents:
                if not isinstance(incident, dict):
                    continue
                item = dict(incident)
                item.setdefault("session_id", sid)
                item["session_status"] = session.get("status")
                item["session_started_at"] = session.get("started_at")
                if not include_noise and self._is_noise_soc_item(item):
                    continue
                all_items.append(item)

        all_items.sort(key=self._sort_time_key, reverse=True)
        return {
            "total": len(all_items),
            "returned": len(all_items[:safe_limit]),
            "items": all_items[:safe_limit],
        }

    def list_recent_alerts(
        self,
        *,
        status: Optional[str] = None,
        limit: int = 100,
        session_limit: int = 500,
        include_noise: bool = False,
    ) -> Dict[str, Any]:
        safe_limit = max(1, min(int(limit or 100), 5000))
        safe_session_limit = max(1, min(int(session_limit or 500), 5000))

        sessions = self.store.list_sessions(limit=safe_session_limit)
        all_items: List[Dict[str, Any]] = []

        for session in sessions:
            if not isinstance(session, dict):
                continue
            sid = session.get("session_id")
            if not sid:
                continue
            try:
                alerts = self.store.list_alerts(str(sid), status=status, limit=5000)
            except Exception:
                alerts = []

            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                item = dict(alert)
                item.setdefault("session_id", sid)
                item["session_status"] = session.get("status")
                item["session_started_at"] = session.get("started_at")
                if not include_noise and self._is_noise_soc_item(item):
                    continue
                all_items.append(item)

        all_items.sort(key=self._sort_time_key, reverse=True)
        return {
            "total": len(all_items),
            "returned": len(all_items[:safe_limit]),
            "items": all_items[:safe_limit],
        }

    def get_incident_detail(self, incident_id: str) -> Dict[str, Any]:
        incident = self.store.get_incident(incident_id)
        if incident is None:
            return {
                "status": "not_found",
                "incident_id": incident_id,
            }

        session_id = str(incident.get("session_id") or "")
        session = self.store.get_session(session_id) if session_id else None

        alert_ids = incident.get("alert_ids") or []
        if not isinstance(alert_ids, list):
            alert_ids = []

        window_ids = incident.get("window_ids") or []
        if not isinstance(window_ids, list):
            window_ids = []

        alerts: List[Dict[str, Any]] = []
        for alert_id in alert_ids:
            try:
                alert = self.store.get_alert(str(alert_id))
            except Exception:
                alert = None
            if isinstance(alert, dict):
                alerts.append(alert)

        windows: List[Dict[str, Any]] = []
        if session_id and window_ids:
            wanted = {str(x) for x in window_ids}
            try:
                all_windows = self.store.list_windows(session_id, limit=5000)
            except Exception:
                all_windows = []
            for window in all_windows:
                if not isinstance(window, dict):
                    continue
                if str(window.get("window_id")) in wanted:
                    windows.append(window)

        summary = None
        if session_id:
            try:
                summary = self.summarize_session(session_id)
            except Exception as exc:
                summary = {"error": str(exc), "session_id": session_id}

        return {
            "status": "ok",
            "incident_id": incident_id,
            "session_id": session_id,
            "incident": incident,
            "session": session,
            "alerts_total": len(alerts),
            "alerts": alerts,
            "windows_total": len(windows),
            "windows": windows,
            "summary": summary,
        }
    # === SOC PHASE 1 INCIDENT INBOX METHODS END ===



    # === SOC PHASE 2.1 PCAP CHUNK SERVICE METHODS START ===
    def list_pcap_chunks(
        self,
        *,
        session_id: Optional[str] = None,
        retention_class: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        if not hasattr(self.store, "list_pcap_chunks"):
            return {"total": 0, "items": [], "error": "pcap_chunks registry is not available"}
        items = self.store.list_pcap_chunks(
            session_id=session_id,
            retention_class=retention_class,
            status=status,
            limit=limit,
        )
        return {
            "total": len(items),
            "items": items,
        }

    def backfill_pcap_chunks(self, *, limit: int = 5000) -> Dict[str, Any]:
        if not hasattr(self.store, "backfill_pcap_chunks_from_windows"):
            return {"status": "error", "detail": "pcap_chunks registry is not available"}
        return self.store.backfill_pcap_chunks_from_windows(limit=limit)

    def cleanup_pcap_chunks_dry_run(self, *, limit: int = 1000) -> Dict[str, Any]:
        if not hasattr(self.store, "cleanup_pcap_chunks_dry_run"):
            return {"status": "error", "detail": "pcap_chunks registry is not available"}
        return self.store.cleanup_pcap_chunks_dry_run(limit=limit)

    def execute_pcap_chunks_cleanup(self, *, limit: int = 1000) -> Dict[str, Any]:
        if not hasattr(self.store, "execute_pcap_chunks_cleanup"):
            return {"status": "error", "detail": "pcap_chunks cleanup execute is not available"}
        return self.store.execute_pcap_chunks_cleanup(limit=limit)
    # === SOC PHASE 2.1 PCAP CHUNK SERVICE METHODS END ===


    # === SOC PHASE 3.1 INCIDENT ROLLUP SERVICE METHODS START ===
    def list_notifications(
        self,
        *,
        session_id: Optional[str] = None,
        incident_id: Optional[str] = None,
        delivery_status: Optional[str] = None,
        channel: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        if not hasattr(self.store, "list_notifications"):
            return {"status": "not_supported", "items": [], "total": 0}
        items = self.store.list_notifications(
            session_id=session_id,
            incident_id=incident_id,
            delivery_status=delivery_status,
            channel=channel,
            limit=limit,
        )
        return {
            "status": "ok",
            "items": items,
            "total": len(items),
        }

    def send_test_telegram_notification(self) -> Dict[str, Any]:
        if not self.notification_service:
            return {"ok": False, "delivery_status": "not_configured", "error": "notification_service is not configured"}
        return self.notification_service.send_test_message()

    def rebuild_incident_rollups(
        self,
        *,
        incident_id: Optional[str] = None,
        session_id: Optional[str] = None,
        bucket_seconds: int = 60,
        limit: int = 5000,
    ) -> Dict[str, Any]:
        if not hasattr(self.store, "rebuild_incident_rollups"):
            return {"status": "error", "detail": "incident rollups are not available"}
        return self.store.rebuild_incident_rollups(
            incident_id=incident_id,
            session_id=session_id,
            bucket_seconds=bucket_seconds,
            limit=limit,
        )

    def list_incident_rollups(
        self,
        *,
        incident_id: Optional[str] = None,
        session_id: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        if not hasattr(self.store, "list_incident_rollups"):
            return {"total": 0, "items": [], "error": "incident rollups are not available"}
        items = self.store.list_incident_rollups(
            incident_id=incident_id,
            session_id=session_id,
            limit=limit,
        )
        return {"total": len(items), "items": items}

    def incident_rollup_audit(self) -> Dict[str, Any]:
        if not hasattr(self.store, "incident_rollup_audit"):
            return {"status": "error", "detail": "incident rollup audit is not available"}
        return self.store.incident_rollup_audit()
    # === SOC PHASE 3.1 INCIDENT ROLLUP SERVICE METHODS END ===

    def get_status(self, session_id: str) -> Dict[str, Any]:
        session = self.store.get_session(session_id)
        if session is None:
            return {
                "session_id": session_id,
                "status": "not_found",
            }

        return {
            **session,
            "alerts_open": self.store.count_open_alerts(session_id),
            "incidents_open": self.store.count_open_incidents(session_id),
        }

    def get_latest(self, session_id: str) -> Dict[str, Any]:
        return {
            "session_id": session_id,
            "latest_window": self.store.get_latest_window(session_id),
        }

    def list_windows(self, session_id: str, limit: int = 100) -> Dict[str, Any]:
        items = self.store.list_windows(session_id, limit=limit)
        return {
            "session_id": session_id,
            "total": len(items),
            "items": items,
        }

    def list_alerts(
        self,
        session_id: str,
        *,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        items = self.store.list_alerts(session_id, status=status, limit=limit)
        return {
            "session_id": session_id,
            "total": len(items),
            "items": items,
        }

    def list_incidents(
        self,
        session_id: str,
        *,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        items = self.store.list_incidents(session_id, status=status, limit=limit)
        return {
            "session_id": session_id,
            "total": len(items),
            "items": items,
        }

    def update_incident_status(
        self,
        incident_id: str,
        status: str,
    ) -> Optional[Dict[str, Any]]:
        return self.incident_service.set_incident_status(incident_id, status)

    def export_session_bundle(self, session_id: str) -> Dict[str, Any]:
        session = self.store.get_session(session_id)
        latest_window = self.store.get_latest_window(session_id)
        alerts = self.store.list_alerts(session_id, limit=5000)
        incidents = self.store.list_incidents(session_id, limit=5000)

        return {
            "session_id": session_id,
            "exported_at": _now_iso(),
            "status": (session or {}).get("status"),
            "windows_processed": (session or {}).get("windows_processed", 0),
            "alerts_total": len(alerts),
            "incidents_total": len(incidents),
            "latest_window": latest_window,
            "session_summary": self.summarize_session(session_id),
            "alerts": alerts,
            "incidents": incidents,
        }


# === SOC PHASE 4 WIRING FIX: ensure LiveNotificationService exists ===========
# Runtime-safe fix: even if an older LiveCaptureService.__init__ did not create
# notification_service, the object will still have it after construction.
try:
    _atlas_original_live_capture_init
except NameError:
    _atlas_original_live_capture_init = LiveCaptureService.__init__


def _atlas_live_capture_init_with_notifications(self, *args, **kwargs):
    _atlas_original_live_capture_init(self, *args, **kwargs)

    if not hasattr(self, "notification_service") or self.notification_service is None:
        try:
            self.notification_service = LiveNotificationService(self.store)
        except Exception:
            # Notification layer must never break capture/analyze hot path.
            self.notification_service = None


LiveCaptureService.__init__ = _atlas_live_capture_init_with_notifications
# === /SOC PHASE 4 WIRING FIX =================================================

