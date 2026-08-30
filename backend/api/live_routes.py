from __future__ import annotations

import logging
from typing import Optional
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query

from ..api_live_models import (
    LiveAlertListResponse,
    LiveExportResponse,
    LiveIncident,
    LiveIncidentListResponse,
    LiveIncidentStatusUpdateRequest,
    LiveInterfaceInfo,
    LiveLatestResponse,
    LiveSessionStatusResponse,
    LiveStartRequest,
    LiveStartResponse,
    LiveStopResponse,
    LiveWindowListResponse,
)
from ..services.live_capture_service import LiveCaptureService
from ..services.live_llm_report_service import LiveLLMReportService
import os
from fastapi import Body
import requests
import json

live_router = APIRouter(prefix="/live", tags=["live"])
logger = logging.getLogger(__name__)

_live_service: Optional[LiveCaptureService] = None


def configure_live_service(service: LiveCaptureService) -> None:
    global _live_service
    _live_service = service


def get_live_service() -> LiveCaptureService:
    if _live_service is None:
        raise RuntimeError("LiveCaptureService is not configured")
    return _live_service


@live_router.get("/interfaces", response_model=list[LiveInterfaceInfo])
async def list_live_interfaces():
    try:
        service = get_live_service()
        items = service.list_interfaces()
        return [LiveInterfaceInfo(**item) for item in items]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.post("/start", response_model=LiveStartResponse)
async def start_live_session(request: LiveStartRequest):
    try:
        service = get_live_service()
        payload = await service.start_session(
            interface_name=request.interface_name,
            window_sec=request.window_sec,
            ring_count=request.ring_count,
            snaplen=request.snaplen,
            bpf_filter=request.bpf_filter,
            enable_llm=request.enable_llm,
            session_name=request.session_name,
        )
        return LiveStartResponse(**payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.post("/stop/{session_id}", response_model=LiveStopResponse)
async def stop_live_session(session_id: str):
    try:
        service = get_live_service()
        payload = await service.stop_session(session_id)
        return LiveStopResponse(
            ok=True,
            session_id=session_id,
            status=payload.get("status", "stopped"),
            stopped_at=payload.get("stopped_at"),
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/status/{session_id}", response_model=LiveSessionStatusResponse)
async def get_live_status(session_id: str):
    try:
        service = get_live_service()
        payload = service.get_status(session_id)
        if payload.get("status") == "not_found":
            raise HTTPException(status_code=404, detail=f"Live session not found: {session_id}")
        return LiveSessionStatusResponse(**payload)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# === ATLAS-GEN LIVE CAPTURE FRESHNESS START ===

def _atlas_parse_iso_dt(value):
    if not value:
        return None

    try:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _atlas_seconds_since(value, now_dt):
    dt = _atlas_parse_iso_dt(value)
    if not dt:
        return None
    try:
        return max(0.0, (now_dt - dt).total_seconds())
    except Exception:
        return None


def _atlas_pick_latest(items, keys):
    best_item = None
    best_dt = None

    for item in items or []:
        if not isinstance(item, dict):
            continue

        candidate_dt = None

        for key in keys:
            dt = _atlas_parse_iso_dt(item.get(key))
            if dt and (candidate_dt is None or dt > candidate_dt):
                candidate_dt = dt

        if candidate_dt and (best_dt is None or candidate_dt > best_dt):
            best_dt = candidate_dt
            best_item = item

    return best_item or {}, best_dt


@live_router.get("/freshness/{session_id}")
async def get_live_capture_freshness(
    session_id: str,
    window_limit: int = Query(default=20, ge=1, le=200),
):
    try:
        service = get_live_service()
        status_payload = service.get_status(session_id)

        if status_payload.get("status") == "not_found":
            raise HTTPException(status_code=404, detail=f"Live session not found: {session_id}")

        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        window_sec = int(status_payload.get("window_sec") or 15)
        stall_threshold_sec = max(window_sec * 4, 90)

        windows_payload = service.list_windows(session_id, limit=window_limit)
        windows = windows_payload.get("items", []) if isinstance(windows_payload, dict) else []

        latest_window, _ = _atlas_pick_latest(
            windows,
            ["ended_at", "received_at", "started_at"],
        )

        latest_window_received_at = latest_window.get("received_at")
        latest_window_ended_at = latest_window.get("ended_at")
        latest_window_started_at = latest_window.get("started_at")

        seconds_since_last_received = _atlas_seconds_since(latest_window_received_at, now_dt)
        seconds_since_last_ended = _atlas_seconds_since(latest_window_ended_at, now_dt)

        chunks = []
        latest_chunk = {}

        try:
            if hasattr(service, "list_pcap_chunks"):
                chunks_payload = service.list_pcap_chunks(
                    session_id=session_id,
                    limit=window_limit,
                )
                chunks = chunks_payload.get("items", []) if isinstance(chunks_payload, dict) else []
                latest_chunk, _ = _atlas_pick_latest(
                    chunks,
                    ["updated_at", "processed_at", "file_mtime", "created_at"],
                )
        except Exception:
            chunks = []
            latest_chunk = {}

        status_value = str(status_payload.get("status") or "").lower()
        is_running = status_value == "running"

        started_at = status_payload.get("started_at")
        seconds_since_started = _atlas_seconds_since(started_at, now_dt)

        has_windows = bool(windows)
        has_latest_capture_end = seconds_since_last_ended is not None
        has_latest_received = seconds_since_last_received is not None

        capture_stalled = False
        freshness_status = "unknown"
        explanation = ""

        # Важно:
        # - ended_at = время последнего реально захваченного PCAP window
        # - received_at = время, когда backend/analyzer обработал window
        #
        # Для SOC-continuity главным является ended_at. Иначе analyzer может поздно
        # обработать старый chunk и создать ложное ощущение, что live capture всё ещё fresh.

        if not is_running:
            freshness_status = "not_running"
            explanation = "Сессия не находится в статусе running; freshness используется только для активного live-захвата."

        elif has_latest_capture_end:
            capture_stalled = seconds_since_last_ended > stall_threshold_sec
            freshness_status = "stalled" if capture_stalled else "fresh"

            received_part = ""
            if seconds_since_last_received is not None:
                received_part = f" Последняя обработка backend/analyzer: {seconds_since_last_received:.1f} сек назад."

            if capture_stalled:
                explanation = (
                    f"Сессия running, но последний захваченный PCAP window закончился "
                    f"{seconds_since_last_ended:.1f} сек назад. "
                    f"Порог stall: {stall_threshold_sec} сек."
                    f"{received_part}"
                )
            else:
                explanation = (
                    f"Сессия running, последний захваченный PCAP window закончился "
                    f"{seconds_since_last_ended:.1f} сек назад. Захват выглядит активным."
                    f"{received_part}"
                )

        elif has_latest_received:
            capture_stalled = seconds_since_last_received > stall_threshold_sec
            freshness_status = "stalled_no_capture_end" if capture_stalled else "fresh_by_received_at_only"

            explanation = (
                f"У latest window нет ended_at; fallback по received_at: "
                f"{seconds_since_last_received:.1f} сек назад. "
                f"Порог stall: {stall_threshold_sec} сек."
            )

        elif is_running and seconds_since_started is not None and seconds_since_started > stall_threshold_sec:
            capture_stalled = True
            freshness_status = "no_windows_stalled"
            explanation = (
                f"Сессия running уже {seconds_since_started:.1f} сек, "
                f"но processed windows пока нет. Возможен сбой dumpcap/analyzer."
            )
        else:
            freshness_status = "warming_up"
            explanation = "Сессия недавно запущена, windows ещё могут не появиться."

        return {
            "session_id": session_id,
            "status": status_payload.get("status"),
            "now": now_iso,
            "window_sec": window_sec,
            "stall_threshold_sec": stall_threshold_sec,
            "capture_stalled": capture_stalled,
            "freshness_status": freshness_status,
            "explanation": explanation,

            "windows_checked": len(windows),
            "latest_window_id": latest_window.get("window_id"),
            "latest_window_started_at": latest_window_started_at,
            "latest_window_ended_at": latest_window_ended_at,
            "latest_window_received_at": latest_window_received_at,
            "seconds_since_last_window_received": seconds_since_last_received,
            "seconds_since_last_window_end": seconds_since_last_ended,
            "latest_window_flow_count": latest_window.get("flow_count_extracted"),
            "latest_window_model_ready_count": latest_window.get("model_ready_flow_count"),
            "latest_window_verdict": latest_window.get("final_file_verdict"),
            "latest_window_attack_pattern": latest_window.get("attack_pattern_type"),

            "chunks_checked": len(chunks),
            "latest_chunk_id": latest_chunk.get("chunk_id"),
            "latest_chunk_filename": latest_chunk.get("filename"),
            "latest_chunk_path": latest_chunk.get("chunk_path"),
            "latest_chunk_retention_class": latest_chunk.get("retention_class"),
            "latest_chunk_verdict": latest_chunk.get("final_file_verdict"),
            "latest_chunk_size_bytes": latest_chunk.get("size_bytes"),
            "latest_chunk_deleted_at": latest_chunk.get("deleted_at"),
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
# === ATLAS-GEN LIVE CAPTURE FRESHNESS END ===


@live_router.get("/latest/{session_id}", response_model=LiveLatestResponse)
async def get_live_latest(session_id: str):
    try:
        service = get_live_service()
        payload = service.get_latest(session_id)
        return LiveLatestResponse(**payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/windows/{session_id}", response_model=LiveWindowListResponse)
async def list_live_windows(
    session_id: str,
    limit: int = Query(default=100, ge=1, le=5000),
):
    try:
        service = get_live_service()
        payload = service.list_windows(session_id, limit=limit)
        return LiveWindowListResponse(**payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))




# === SOC PHASE 1 INCIDENT INBOX ROUTES START ===
@live_router.get("/alerts/recent")
async def list_recent_live_alerts(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
    session_limit: int = Query(default=500, ge=1, le=5000),
    include_noise: bool = Query(default=False),
):
    try:
        service = get_live_service()
        return service.list_recent_alerts(
            status=status,
            limit=limit,
            session_limit=session_limit,
            include_noise=include_noise,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/alerts/{session_id}", response_model=LiveAlertListResponse)
async def list_live_alerts(
    session_id: str,
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    try:
        service = get_live_service()
        payload = service.list_alerts(session_id, status=status, limit=limit)
        return LiveAlertListResponse(**payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))



@live_router.get("/incidents/recent")
async def list_recent_live_incidents(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
    session_limit: int = Query(default=500, ge=1, le=5000),
    include_noise: bool = Query(default=False),
):
    try:
        service = get_live_service()
        payload = service.list_recent_incidents(
            status=status,
            limit=limit,
            session_limit=session_limit,
            include_noise=include_noise,
        )

        try:
            payload = _atlas_enrich_recent_incidents_with_pcap_counts(service, payload)
        except Exception:
            # Evidence count is a UI convenience field.
            # Do not break the incident inbox if pcap_chunks registry is unavailable.
            pass

        return payload
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/incident/{incident_id}")
async def get_live_incident_detail(incident_id: str):
    try:
        service = get_live_service()
        payload = service.get_incident_detail(incident_id)
        if payload.get("status") == "not_found":
            raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")

        try:
            payload = _atlas_enrich_incident_detail_graph_context(payload)
        except Exception:
            # MITRE graph enrichment is an additive UI/LLM convenience field.
            # Do not break Incident Review if older payloads have unexpected shapes.
            pass

        return payload
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/incidents/{session_id}", response_model=LiveIncidentListResponse)
async def list_live_incidents(
    session_id: str,
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    try:
        service = get_live_service()
        payload = service.list_incidents(session_id, status=status, limit=limit)
        return LiveIncidentListResponse(**payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.post("/incidents/{incident_id}/status", response_model=LiveIncident)
async def update_live_incident_status(
    incident_id: str,
    request: LiveIncidentStatusUpdateRequest,
):
    try:
        service = get_live_service()
        payload = service.update_incident_status(incident_id, request.status)
        if payload is None:
            raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
        return LiveIncident(**payload)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))




@live_router.post("/process_pending/{session_id}")
async def process_pending_live_chunks(session_id: str):
    try:
        service = get_live_service()
        payload = await service.process_pending_chunks(session_id)
        return payload
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))





# === SOC PHASE 4 NOTIFICATION ROUTES START ===
@live_router.get("/notifications/recent")
async def list_recent_live_notifications(
    incident_id: Optional[str] = Query(default=None),
    delivery_status: Optional[str] = Query(default=None),
    channel: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    try:
        service = get_live_service()
        return service.list_notifications(
            incident_id=incident_id,
            delivery_status=delivery_status,
            channel=channel,
            limit=limit,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/notifications/{session_id}")
async def list_live_notifications_for_session(
    session_id: str,
    incident_id: Optional[str] = Query(default=None),
    delivery_status: Optional[str] = Query(default=None),
    channel: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    try:
        service = get_live_service()
        return service.list_notifications(
            session_id=session_id,
            incident_id=incident_id,
            delivery_status=delivery_status,
            channel=channel,
            limit=limit,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.post("/notifications/test_telegram")
async def test_live_telegram_notification():
    try:
        service = get_live_service()
        return service.send_test_telegram_notification()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
# === SOC PHASE 4 NOTIFICATION ROUTES END ===


# === SOC PHASE 2.1 PCAP CHUNK ROUTES START ===

# === SOC PHASE 3.1 INCIDENT ROLLUP ROUTES START ===
@live_router.post("/incident_rollups/rebuild")
async def rebuild_live_incident_rollups(
    incident_id: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    bucket_seconds: int = Query(default=60, ge=15, le=3600),
    limit: int = Query(default=5000, ge=1, le=50000),
):
    try:
        service = get_live_service()
        return service.rebuild_incident_rollups(
            incident_id=incident_id,
            session_id=session_id,
            bucket_seconds=bucket_seconds,
            limit=limit,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/incident_rollups")
async def list_live_incident_rollups(
    incident_id: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=5000),
):
    try:
        service = get_live_service()
        return service.list_incident_rollups(
            incident_id=incident_id,
            session_id=session_id,
            limit=limit,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/incident_rollups/audit")
async def audit_live_incident_rollups():
    try:
        service = get_live_service()
        return service.incident_rollup_audit()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
# === SOC PHASE 3.1 INCIDENT ROLLUP ROUTES END ===


@live_router.get("/pcap_chunks")
async def list_live_pcap_chunks(
    session_id: Optional[str] = Query(default=None),
    retention_class: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    try:
        service = get_live_service()
        return service.list_pcap_chunks(
            session_id=session_id,
            retention_class=retention_class,
            status=status,
            limit=limit,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.post("/pcap_chunks/backfill")
async def backfill_live_pcap_chunks(
    limit: int = Query(default=5000, ge=1, le=50000),
):
    try:
        service = get_live_service()
        return service.backfill_pcap_chunks(limit=limit)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/pcap_chunks/cleanup_dry_run")
async def cleanup_live_pcap_chunks_dry_run(
    limit: int = Query(default=1000, ge=1, le=10000),
):
    try:
        service = get_live_service()
        return service.cleanup_pcap_chunks_dry_run(limit=limit)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.post("/pcap_chunks/cleanup_execute")
async def execute_live_pcap_chunks_cleanup(
    limit: int = Query(default=1000, ge=1, le=10000),
):
    try:
        service = get_live_service()
        return service.execute_pcap_chunks_cleanup(limit=limit)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
# === SOC PHASE 2.1 PCAP CHUNK ROUTES END ===


@live_router.get("/summary/{session_id}")
async def get_live_session_summary(session_id: str):
    try:
        service = get_live_service()
        payload = service.summarize_session(session_id)
        if payload.get("status") == "not_found":
            raise HTTPException(status_code=404, detail=f"Live session not found: {session_id}")
        return payload
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to build live session summary for session_id=%s", session_id)
        return {
            "session_id": session_id,
            "status": "summary_unavailable",
            "session_verdict": "No confirmed attack-like traffic",
            "session_risk_level": "low",
            "message_ru": "Итоговая сводка пока недоступна",
            "dominant_attack": None,
            "multi_attack_detected": False,
            "detected_attack_types": [],
            "techniques": [],
            "attack_flow_counts": {},
            "suspicious_noise_flow_counts": {},
            "window_verdict_counts": {},
            "attack_patterns_count": 0,
            "confirmed_attack_windows": 0,
            "noise_windows": 0,
            "windows_total": 0,
            "valid_windows": 0,
            "pcap_chunks_total": 0,
            "pcap_chunks_processed": 0,
            "pcap_chunks_pending": 0,
            "alerts_total": 0,
            "incidents_total": 0,
            "summary_text": "Session summary is temporarily unavailable.",
            "summary_text_ru": "Недостаточно данных для итоговой сводки или backend ещё обрабатывает live-окна.",
            "needs_pending_processing": False,
        }



@live_router.post("/llm_report/{session_id}")
async def generate_live_llm_report(session_id: str, request: dict | None = None):
    try:
        service = get_live_service()
        request = request or {}
        model_name = request.get("model_name") or "t-tech/T-lite-it-2.1:q5_0"
        timeout = int(request.get("timeout") or 300)

        report_service = LiveLLMReportService(live_service=service)
        payload = await report_service.generate_report(
            session_id=session_id,
            model_name=model_name,
            timeout=timeout,
        )
        return payload
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@live_router.get("/export/{session_id}", response_model=LiveExportResponse)
async def export_live_session(session_id: str):
    try:
        service = get_live_service()
        payload = service.export_session_bundle(session_id)
        return LiveExportResponse(**payload)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# === ATLAS-Gen Phase 4: unique Telegram runtime config ======================
# Важно: путь /telegram/runtime_config не конфликтует с /notifications/{session_id}.
# Token/chat_id хранятся только в памяти текущего backend-процесса через os.environ.

def _atlas_mask_secret(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) <= 10:
        return "***"
    return f"{value[:6]}...{value[-4:]}"



def _atlas_telegram_config_path() -> "Path":
    from pathlib import Path
    return Path(__file__).resolve().parents[2] / "runtime_data" / "config" / "telegram_runtime_config.json"


def _atlas_load_telegram_config_file_into_env() -> dict:
    import json
    import os

    path = _atlas_telegram_config_path()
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


def _atlas_save_telegram_config_file_from_env() -> dict:
    import json
    import os

    path = _atlas_telegram_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    try:
        cooldown_seconds = int(os.environ.get("ATLAS_TELEGRAM_COOLDOWN_SECONDS", "300"))
    except Exception:
        cooldown_seconds = 300

    cooldown_seconds = max(30, min(cooldown_seconds, 86400))

    data = {
        "enabled": os.environ.get("ATLAS_TELEGRAM_ENABLED", "0") == "1",
        "bot_token": os.environ.get("ATLAS_TELEGRAM_BOT_TOKEN", "").strip(),
        "chat_id": os.environ.get("ATLAS_TELEGRAM_CHAT_ID", "").strip(),
        "cooldown_seconds": cooldown_seconds,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"saved": True, "path": str(path)}


def _atlas_delete_telegram_config_file() -> dict:
    path = _atlas_telegram_config_path()
    if path.exists():
        path.unlink()
        return {"deleted": True, "path": str(path)}
    return {"deleted": False, "path": str(path)}


def _atlas_get_telegram_runtime_config() -> dict:
    token = os.environ.get("ATLAS_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("ATLAS_TELEGRAM_CHAT_ID", "").strip()
    enabled = os.environ.get("ATLAS_TELEGRAM_ENABLED", "0").strip() == "1"

    try:
        cooldown_seconds = int(os.environ.get("ATLAS_TELEGRAM_COOLDOWN_SECONDS", "300"))
    except Exception:
        cooldown_seconds = 300

    return {
        "ok": True,
        "enabled": enabled,
        "configured": enabled and bool(token) and bool(chat_id),
        "bot_token_set": bool(token),
        "bot_token_masked": _atlas_mask_secret(token),
        "chat_id_set": bool(chat_id),
        "chat_id_masked": _atlas_mask_secret(chat_id),
        "cooldown_seconds": cooldown_seconds,
    }


def _atlas_send_telegram_runtime_message(text: str) -> dict:
    cfg = _atlas_get_telegram_runtime_config()

    if not cfg.get("enabled"):
        return {
            "ok": False,
            "delivery_status": "disabled",
            "error": "ATLAS_TELEGRAM_ENABLED is not enabled",
            "telegram_config": cfg,
        }

    token = os.environ.get("ATLAS_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("ATLAS_TELEGRAM_CHAT_ID", "").strip()

    if not token or not chat_id:
        return {
            "ok": False,
            "delivery_status": "not_configured",
            "error": "Telegram bot token or chat_id is missing",
            "telegram_config": cfg,
        }

    url = f"https://api.telegram.org/bot{token}/sendMessage"

    try:
        response = requests.post(
            url,
            data={
                "chat_id": chat_id,
                "text": text,
                "disable_web_page_preview": "true",
            },
            timeout=10,
        )

        try:
            payload = response.json()
        except Exception:
            payload = {"raw": response.text}

        if response.ok and payload.get("ok") is True:
            return {
                "ok": True,
                "delivery_status": "sent",
                "telegram_response": {"ok": True},
                "telegram_config": cfg,
            }

        return {
            "ok": False,
            "delivery_status": "telegram_error",
            "http_status": response.status_code,
            "telegram_response": {"ok": payload.get("ok", False), "description": payload.get("description")},
            "telegram_config": cfg,
        }

    except Exception as exc:
        return {
            "ok": False,
            "delivery_status": "exception",
            "error": str(exc),
            "telegram_config": cfg,
        }


@live_router.get("/telegram/runtime_config")
def get_telegram_runtime_config_unique():
    return _atlas_get_telegram_runtime_config()


@live_router.post("/telegram/runtime_config")
def set_telegram_runtime_config_unique(payload: dict = Body(...)):
    bot_token = str(payload.get("bot_token") or "").strip()
    chat_id = str(payload.get("chat_id") or "").strip()
    enabled = bool(payload.get("enabled", True))

    try:
        cooldown_seconds = int(payload.get("cooldown_seconds", 300))
    except Exception:
        cooldown_seconds = 300

    cooldown_seconds = max(30, min(cooldown_seconds, 86400))

    if bot_token:
        os.environ["ATLAS_TELEGRAM_BOT_TOKEN"] = bot_token

    if chat_id:
        os.environ["ATLAS_TELEGRAM_CHAT_ID"] = chat_id

    os.environ["ATLAS_TELEGRAM_ENABLED"] = "1" if enabled else "0"
    os.environ["ATLAS_TELEGRAM_COOLDOWN_SECONDS"] = str(cooldown_seconds)

    save_result = _atlas_save_telegram_config_file_from_env()

    result = _atlas_get_telegram_runtime_config()
    result["config_file"] = save_result
    result["message"] = "Telegram runtime config updated and saved persistently."
    return result


@live_router.delete("/telegram/runtime_config")
def clear_telegram_runtime_config_unique():
    os.environ["ATLAS_TELEGRAM_ENABLED"] = "0"
    os.environ.pop("ATLAS_TELEGRAM_BOT_TOKEN", None)
    os.environ.pop("ATLAS_TELEGRAM_CHAT_ID", None)
    os.environ["ATLAS_TELEGRAM_COOLDOWN_SECONDS"] = "300"

    delete_result = _atlas_delete_telegram_config_file()

    return {
        "config_file": delete_result,
        "ok": True,
        "enabled": False,
        "configured": False,
        "bot_token_set": False,
        "bot_token_masked": "",
        "chat_id_set": False,
        "chat_id_masked": "",
        "cooldown_seconds": 300,
        "message": "Telegram runtime config cleared for current backend process.",
    }


@live_router.post("/telegram/test")
def test_telegram_runtime_unique():
    return _atlas_send_telegram_runtime_message(
        "ATLAS-Gen test: Telegram notification channel is working."
    )

# === /ATLAS-Gen Phase 4: unique Telegram runtime config =====================


# === SOC PHASE 4 NOTIFICATION ROUTES FIX =====================================
@live_router.get("/notifications")
async def list_live_notifications_runtime(
    session_id: Optional[str] = Query(default=None),
    incident_id: Optional[str] = Query(default=None),
    delivery_status: Optional[str] = Query(default=None),
    channel: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    """
    Возвращает журнал notification-событий.
    Нужен для проверки: был ли создан Telegram notification, ушёл ли он, была ли ошибка.
    """
    try:
        service = get_live_service()
        return service.list_notifications(
            session_id=session_id,
            incident_id=incident_id,
            delivery_status=delivery_status,
            channel=channel,
            limit=limit,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@live_router.get("/notifications/debug/{session_id}")
async def debug_live_notifications_runtime(
    session_id: str,
    limit: int = Query(default=50, ge=1, le=5000),
):
    """
    Диагностика одной live-сессии:
    status + alerts + incidents + notifications + Telegram runtime config.
    """
    try:
        service = get_live_service()

        try:
            status_payload = service.get_status(session_id)
        except Exception as e:
            status_payload = {"error": str(e)}

        try:
            alerts_payload = service.list_alerts(session_id, limit=limit)
        except Exception as e:
            alerts_payload = {"error": str(e), "items": [], "total": 0}

        try:
            incidents_payload = service.list_incidents(session_id, limit=limit)
        except Exception as e:
            incidents_payload = {"error": str(e), "items": [], "total": 0}

        try:
            notifications_payload = service.list_notifications(session_id=session_id, limit=limit)
        except Exception as e:
            notifications_payload = {"error": str(e), "items": [], "total": 0}

        try:
            telegram_runtime = _atlas_get_telegram_runtime_config()
        except Exception:
            telegram_runtime = {"ok": False, "error": "telegram runtime helper is not available"}

        return {
            "ok": True,
            "session_id": session_id,
            "telegram_runtime": telegram_runtime,
            "status": status_payload,
            "alerts": alerts_payload,
            "incidents": incidents_payload,
            "notifications": notifications_payload,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
# === /SOC PHASE 4 NOTIFICATION ROUTES FIX ====================================

# === ATLAS-GEN INCIDENT-LEVEL LLM REPORT START ===

def _atlas_session_from_incident_id(incident_id: str) -> str:
    text = str(incident_id or "")
    if "_incident_" in text:
        return text.split("_incident_", 1)[0]
    return ""


def _atlas_items(payload):
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return []
    for key in ["items", "incidents", "alerts", "windows", "pcap_chunks", "chunks", "data", "results"]:
        value = payload.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
    return []


def _atlas_id_list(value):
    if isinstance(value, list):
        return [str(x) for x in value if x]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(x) for x in parsed if x]
        except Exception:
            return [text]
    return []


def _atlas_call_list_pcap_chunks(service, session_id: str, limit: int):
    if not hasattr(service, "list_pcap_chunks"):
        return {"items": []}
    try:
        return service.list_pcap_chunks(session_id=session_id, limit=limit)
    except TypeError:
        return service.list_pcap_chunks(session_id, limit=limit)


def _atlas_graph_item_id(item: dict) -> str:
    if not isinstance(item, dict):
        return ""
    return str(
        item.get("technique_id")
        or item.get("short_id")
        or item.get("id")
        or item.get("technique")
        or item.get("step_id")
        or item.get("related_id")
        or ""
    ).strip()


def _atlas_graph_relationship_type(item: dict) -> str:
    if not isinstance(item, dict):
        return ""
    return str(
        item.get("relationship_type")
        or item.get("relationship")
        or item.get("edge_type")
        or item.get("relation_type")
        or ""
    ).strip().upper()


def _atlas_graph_score(item: dict) -> float:
    if not isinstance(item, dict):
        return 0.0
    value = item.get("probability")
    if value is None:
        value = item.get("score")
    try:
        return float(value)
    except Exception:
        return 0.0


def _atlas_is_valid_next_step(item: dict) -> bool:
    if not isinstance(item, dict):
        return False

    technique_id = _atlas_graph_item_id(item)
    if not technique_id:
        return False

    relation_type = _atlas_graph_relationship_type(item)
    if relation_type == "RELATED_TECHNIQUE":
        return False

    source_id = str(
        item.get("source_technique_id")
        or item.get("source_current_technique_id")
        or item.get("source_technique")
        or ""
    ).strip()

    if source_id and source_id == technique_id:
        return False

    # DDoS/DoS impact-neighbour relation must remain RELATED, not predicted NEXT.
    if source_id == "T1498" and technique_id == "T1499":
        return False
    if source_id == "T1499" and technique_id == "T1498":
        return False

    return True


def _atlas_normalize_next_step(item: dict) -> dict:
    technique_id = _atlas_graph_item_id(item)
    if not technique_id:
        return {}

    name = str(item.get("name") or item.get("technique_name") or "")

    score = item.get("probability")
    if score is None:
        score = item.get("score")

    try:
        score_value = float(score)
    except Exception:
        score_value = None

    normalized = {
        "technique_id": technique_id,
        "short_id": str(item.get("short_id") or technique_id),
        "id": str(item.get("id") or technique_id),
        "name": name,
        "technique_name": name,
        "source": item.get("source"),
        "confidence": item.get("confidence"),
        "rationale_ru": item.get("rationale_ru"),
        "tactics": item.get("tactics") if isinstance(item.get("tactics"), list) else [],
        "relationship_type": "NEXT_TECHNIQUE",
        "reason": item.get("reason") or "graph_transition",
    }

    if score_value is not None:
        normalized["score"] = score_value
        normalized["probability"] = score_value

    if item.get("source_technique_id"):
        normalized["source_technique_id"] = item.get("source_technique_id")

    if item.get("derived_from"):
        normalized["derived_from"] = item.get("derived_from")

    return normalized


def _atlas_normalize_related_technique(item: dict) -> dict:
    technique_id = _atlas_graph_item_id(item)
    if not technique_id:
        return {}

    name = str(item.get("name") or item.get("technique_name") or item.get("related_name") or "")

    return {
        "technique_id": technique_id,
        "short_id": str(item.get("short_id") or technique_id),
        "id": str(item.get("id") or technique_id),
        "name": name,
        "technique_name": name,
        "relation": item.get("relation"),
        "confidence": item.get("confidence"),
        "rationale_ru": item.get("rationale_ru"),
        "tactics": item.get("tactics") if isinstance(item.get("tactics"), list) else [],
        "relationship_type": "RELATED_TECHNIQUE",
        "reason": item.get("reason") or "related_context",
        "source_technique_id": item.get("source_technique_id"),
    }


def _atlas_collect_graph_candidates(container, field_names: list[str]) -> list:
    if not isinstance(container, dict):
        return []

    result = []

    for field_name in field_names:
        value = container.get(field_name)
        if isinstance(value, list):
            result.extend([item for item in value if isinstance(item, dict)])
        elif isinstance(value, dict):
            result.append(value)

    for nested_key in ["mitre", "mitre_context", "source_payload", "payload", "narrative_payload"]:
        nested = container.get(nested_key)
        if not isinstance(nested, dict):
            continue

        for field_name in field_names:
            value = nested.get(field_name)
            if isinstance(value, list):
                result.extend([item for item in value if isinstance(item, dict)])
            elif isinstance(value, dict):
                result.append(value)

        nested_mitre = nested.get("mitre")
        if isinstance(nested_mitre, dict):
            for field_name in field_names:
                value = nested_mitre.get(field_name)
                if isinstance(value, list):
                    result.extend([item for item in value if isinstance(item, dict)])
                elif isinstance(value, dict):
                    result.append(value)

    relation_type = _atlas_graph_relationship_type(container)
    if relation_type in {"NEXT_TECHNIQUE", "RELATED_TECHNIQUE"}:
        result.append(container)

    return result


def _atlas_collect_incident_graph_context(payload: dict) -> tuple[list[dict], list[dict]]:
    if not isinstance(payload, dict):
        return [], []

    incident = payload.get("incident") if isinstance(payload.get("incident"), dict) else {}
    if not incident and payload.get("incident_id"):
        incident = payload

    containers = [payload]
    if isinstance(incident, dict):
        containers.append(incident)

    for key in ["alerts", "windows", "pcap_chunks", "chunks"]:
        containers.extend(_atlas_items(payload.get(key)))

    next_by_id: dict[str, dict] = {}
    related_by_id: dict[str, dict] = {}

    next_fields = ["predicted_next_steps", "next_steps"]
    related_fields = ["related_techniques", "related_mitre", "related_context"]

    for container in containers:
        for item in _atlas_collect_graph_candidates(container, next_fields):
            normalized = _atlas_normalize_next_step(item)
            if not normalized:
                continue
            if not _atlas_is_valid_next_step(normalized):
                continue

            key = _atlas_graph_item_id(normalized)
            if not key:
                continue

            current = next_by_id.get(key)
            if current is None or _atlas_graph_score(normalized) > _atlas_graph_score(current):
                next_by_id[key] = normalized

        for item in _atlas_collect_graph_candidates(container, related_fields):
            normalized = _atlas_normalize_related_technique(item)
            if not normalized:
                continue

            key = _atlas_graph_item_id(normalized)
            if not key:
                continue

            related_by_id.setdefault(key, normalized)

        # Safety: if older payload placed RELATED_TECHNIQUE inside predicted_next_steps,
        # move it to related instead of losing it.
        for item in _atlas_collect_graph_candidates(container, next_fields):
            if _atlas_graph_relationship_type(item) != "RELATED_TECHNIQUE":
                continue

            normalized = _atlas_normalize_related_technique(item)
            if not normalized:
                continue

            key = _atlas_graph_item_id(normalized)
            if key:
                related_by_id.setdefault(key, normalized)

    predicted_next_steps = sorted(
        next_by_id.values(),
        key=_atlas_graph_score,
        reverse=True,
    )[:5]

    related_techniques = list(related_by_id.values())[:5]

    return predicted_next_steps, related_techniques


def _atlas_enrich_incident_detail_graph_context(payload: dict) -> dict:
    if not isinstance(payload, dict):
        return payload

    predicted_next_steps, related_techniques = _atlas_collect_incident_graph_context(payload)

    payload["predicted_next_steps"] = predicted_next_steps
    payload["related_techniques"] = related_techniques

    mitre = payload.get("mitre")
    if not isinstance(mitre, dict):
        mitre = {}
    mitre["predicted_next_steps"] = predicted_next_steps
    mitre["related_techniques"] = related_techniques
    payload["mitre"] = mitre

    incident = payload.get("incident")
    if isinstance(incident, dict):
        incident["predicted_next_steps"] = predicted_next_steps
        incident["related_techniques"] = related_techniques

        incident_mitre = incident.get("mitre")
        if not isinstance(incident_mitre, dict):
            incident_mitre = {}
        incident_mitre["predicted_next_steps"] = predicted_next_steps
        incident_mitre["related_techniques"] = related_techniques
        incident["mitre"] = incident_mitre

    return payload


def _atlas_enrich_recent_incidents_with_pcap_counts(service, payload):
    """
    Adds pcap_evidence_count to /live/incidents/recent items.

    Matching logic intentionally mirrors incident-level LLM report:
    - match by chunk.window_id in incident.window_ids
    - or incident_id in chunk.incident_ids
    - or intersection with incident.alert_ids

    This makes SOC Incident Inbox show evidence count without duplicating
    frontend-only guessing logic.
    """
    if not isinstance(payload, dict):
        return payload

    items = payload.get("items")
    if not isinstance(items, list):
        return payload

    session_ids = []
    for item in items:
        if isinstance(item, dict):
            session_id = str(item.get("session_id") or "").strip()
            if session_id and session_id not in session_ids:
                session_ids.append(session_id)

    chunks_by_session = {}
    for session_id in session_ids:
        try:
            chunks_payload = _atlas_call_list_pcap_chunks(service, session_id, 5000)
            chunks_by_session[session_id] = _atlas_items(chunks_payload)
        except Exception:
            chunks_by_session[session_id] = []

    for incident in items:
        if not isinstance(incident, dict):
            continue

        incident_id = str(incident.get("incident_id") or "").strip()
        session_id = str(incident.get("session_id") or "").strip()
        window_ids = set(_atlas_id_list(incident.get("window_ids")))
        alert_ids = set(_atlas_id_list(incident.get("alert_ids")))

        matched_chunk_ids = set()
        matched_count = 0

        for chunk in chunks_by_session.get(session_id, []):
            if not isinstance(chunk, dict):
                continue

            chunk_id = str(
                chunk.get("chunk_id")
                or chunk.get("pcap_chunk_id")
                or chunk.get("path")
                or chunk.get("chunk_path")
                or ""
            ).strip()

            chunk_window_id = str(chunk.get("window_id") or "").strip()
            chunk_incident_ids = set(_atlas_id_list(chunk.get("incident_ids")))
            chunk_alert_ids = set(_atlas_id_list(chunk.get("alert_ids")))

            matched = (
                bool(chunk_window_id and chunk_window_id in window_ids)
                or bool(incident_id and incident_id in chunk_incident_ids)
                or bool(alert_ids.intersection(chunk_alert_ids))
            )

            if not matched:
                continue

            if chunk_id:
                if chunk_id in matched_chunk_ids:
                    continue
                matched_chunk_ids.add(chunk_id)

            matched_count += 1

        incident["pcap_evidence_count"] = matched_count
        incident["pcap_evidence_chunks"] = matched_count
        incident["evidence_chunk_count"] = matched_count

        evidence = incident.get("evidence")
        if isinstance(evidence, dict):
            evidence["pcap_evidence_count"] = matched_count
            evidence["pcap_evidence_chunks"] = matched_count
            evidence["evidence_chunk_count"] = matched_count

    return payload


@live_router.post("/incident_llm_report/{incident_id}")
async def create_incident_llm_report(incident_id: str, payload: dict | None = None):
    try:
        from backend.services.incident_llm_report_service import build_incident_llm_report

        body = payload or {}
        session_id = str(body.get("session_id") or "").strip() or _atlas_session_from_incident_id(incident_id)

        if not session_id:
            raise HTTPException(status_code=400, detail="session_id is required or must be derivable from incident_id")

        timeout = int(body.get("timeout") or 300)
        timeout = max(300, min(timeout, 360))
        use_llm = bool(body.get("use_llm", True))

        service = get_live_service()

        incidents_payload = service.list_incidents(session_id, limit=500)
        incidents = _atlas_items(incidents_payload)

        incident = None
        for item in incidents:
            if str(item.get("incident_id") or "") == incident_id:
                incident = item
                break

        if incident is None:
            raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")

        alert_ids = set(_atlas_id_list(incident.get("alert_ids")))
        window_ids = set(_atlas_id_list(incident.get("window_ids")))

        alerts_payload = service.list_alerts(session_id, limit=500)
        windows_payload = service.list_windows(session_id, limit=500)
        chunks_payload = _atlas_call_list_pcap_chunks(service, session_id, 500)

        all_alerts = _atlas_items(alerts_payload)
        all_windows = _atlas_items(windows_payload)
        all_chunks = _atlas_items(chunks_payload)

        alerts = []
        for alert in all_alerts:
            alert_id = str(alert.get("alert_id") or "")
            window_id = str(alert.get("window_id") or "")
            if alert_id in alert_ids or window_id in window_ids:
                alerts.append(alert)

        windows = []
        for window in all_windows:
            window_id = str(window.get("window_id") or "")
            if window_id in window_ids:
                windows.append(window)

        chunks = []
        for chunk in all_chunks:
            chunk_window_id = str(chunk.get("window_id") or "")
            chunk_incident_ids = set(_atlas_id_list(chunk.get("incident_ids")))
            chunk_alert_ids = set(_atlas_id_list(chunk.get("alert_ids")))

            if (
                chunk_window_id in window_ids
                or incident_id in chunk_incident_ids
                or bool(alert_ids.intersection(chunk_alert_ids))
            ):
                chunks.append(chunk)

        report = build_incident_llm_report(
            incident_id=incident_id,
            session_id=session_id,
            incident=incident,
            alerts=alerts,
            windows=windows,
            pcap_chunks=chunks,
            timeout=timeout,
            use_llm=use_llm,
        )

        return report

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

# === ATLAS-GEN INCIDENT-LEVEL LLM REPORT END ===



# === ATLAS-GEN EVIDENCE ZIP EXPORT PATCH3A START ===
# Adds a separate ZIP evidence export endpoint without changing the existing JSON export.
# Endpoint:
#   GET /live/export_evidence_zip/{session_id}
#
# ZIP includes:
# - JSON metadata: status, summary, alerts, incidents, windows, pcap_chunks
# - PCAP evidence files: retention_class=attack and retention_class=pre_attack_context
# - dumpcap logs from the live_capture session directory if present
#
# Does NOT change detection, retention, capture, LLM, Telegram, frontend, ML model or SQLite schema.

@live_router.get("/export_evidence_zip/{session_id}")
async def export_live_session_evidence_zip(session_id: str):
    import json
    import zipfile
    from pathlib import Path
    from datetime import datetime, timezone
    from fastapi.responses import FileResponse

    def _safe_filename(value: str) -> str:
        text_value = str(value or "").strip()
        if not text_value:
            return "unknown"
        return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in text_value)

    def _json_bytes(payload) -> bytes:
        return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")

    def _items(payload):
        if isinstance(payload, list):
            return payload
        if not isinstance(payload, dict):
            return []
        for key in ["items", "windows", "alerts", "incidents", "pcap_chunks", "chunks", "data", "results"]:
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return []

    def _chunk_path(chunk: dict):
        if not isinstance(chunk, dict):
            return None
        for key in ["chunk_path", "path", "file_path", "pcap_path"]:
            value = chunk.get(key)
            if value:
                return Path(str(value))
        return None

    def _should_include_chunk_file(chunk: dict) -> bool:
        if not isinstance(chunk, dict):
            return False

        retention_class = str(chunk.get("retention_class") or "").strip()
        if retention_class in {"attack", "pre_attack_context"}:
            return True

        if chunk.get("is_attack") is True:
            return True

        if chunk.get("is_linked_to_incident") is True:
            return True

        incident_ids = chunk.get("incident_ids") or []
        alert_ids = chunk.get("alert_ids") or []
        if isinstance(incident_ids, list) and incident_ids:
            return True
        if isinstance(alert_ids, list) and alert_ids:
            return True

        return False

    def _add_file_to_zip(zf, source_path: Path, arcname: str, manifest_files: list, missing_files: list):
        try:
            if source_path and source_path.exists() and source_path.is_file():
                zf.write(str(source_path), arcname)
                manifest_files.append({
                    "arcname": arcname,
                    "source_path": str(source_path),
                    "size_bytes": source_path.stat().st_size,
                    "mtime": datetime.fromtimestamp(source_path.stat().st_mtime, tz=timezone.utc).isoformat(),
                })
            else:
                missing_files.append({
                    "arcname": arcname,
                    "source_path": str(source_path) if source_path else None,
                    "reason": "file_not_found",
                })
        except Exception as exc:
            missing_files.append({
                "arcname": arcname,
                "source_path": str(source_path) if source_path else None,
                "reason": str(exc),
            })

    def _as_dict(value):
        return value if isinstance(value, dict) else {}

    def _as_list(value):
        if isinstance(value, list):
            return value
        if isinstance(value, tuple):
            return list(value)
        if value in (None, "", {}):
            return []
        return [value]

    def _is_confirmed_bot_like_evidence(payload: dict) -> bool:
        if not isinstance(payload, dict):
            return False
        return (
            str(payload.get("pattern_type") or "").strip() == "confirmed_bot_like_beaconing"
            and str(payload.get("detection_stage") or "").strip() == "confirmed"
        )

    def _collect_confirmed_bot_like_evidence(incidents: list) -> dict:
        paths = []
        window_ids = []
        patterns = []
        seen_paths = set()
        seen_window_ids = set()

        for incident in incidents:
            if not isinstance(incident, dict):
                continue
            evidence = _as_dict(incident.get("evidence"))
            latest = _as_dict(evidence.get("latest_evidence"))
            for candidate in [latest, evidence]:
                if not _is_confirmed_bot_like_evidence(candidate):
                    continue

                for path_value in _as_list(candidate.get("evidence_chunk_paths")):
                    path_text = str(path_value or "").strip()
                    if path_text and path_text not in seen_paths:
                        paths.append(path_text)
                        seen_paths.add(path_text)

                for window_id_value in _as_list(candidate.get("evidence_window_ids")):
                    window_id = str(window_id_value or "").strip()
                    if window_id and window_id not in seen_window_ids:
                        window_ids.append(window_id)
                        seen_window_ids.add(window_id)

                patterns.append(
                    {
                        "incident_id": incident.get("incident_id"),
                        "pattern_type": candidate.get("pattern_type"),
                        "detection_stage": candidate.get("detection_stage"),
                        "src_ip": candidate.get("src_ip"),
                        "dst_ip": candidate.get("dst_ip"),
                        "protocol": candidate.get("protocol"),
                        "dst_ports": candidate.get("dst_ports"),
                        "candidate_windows": candidate.get("candidate_windows"),
                        "total_candidate_flows": candidate.get("total_candidate_flows"),
                        "median_interval_sec": candidate.get("median_interval_sec"),
                        "span_seconds": candidate.get("span_seconds"),
                    }
                )
                break

        return {
            "patterns": patterns,
            "evidence_chunk_paths": paths,
            "evidence_window_ids": window_ids,
        }

    def _is_under_any_root(path: Path, roots: list[Path]) -> bool:
        try:
            resolved = path.resolve()
        except Exception:
            return False
        for root in roots:
            try:
                resolved.relative_to(root.resolve())
                return True
            except Exception:
                continue
        return False

    def _resolve_bot_like_chunk_path(path_value, allowed_roots: list[Path]):
        if not path_value:
            return None, "empty_path"
        try:
            resolved = Path(str(path_value)).resolve()
        except Exception as exc:
            return None, f"resolve_failed: {exc}"
        if resolved.suffix.lower() not in {".pcap", ".pcapng", ".cap"}:
            return None, "unsupported_extension"
        if not _is_under_any_root(resolved, allowed_roots):
            return None, "outside_allowed_roots"
        if not resolved.exists():
            return None, "file_not_found"
        if not resolved.is_file():
            return None, "not_file"
        return resolved, None

    def _first_text(payload: dict, keys: list[str]) -> str:
        if not isinstance(payload, dict):
            return ""
        for key in keys:
            value = payload.get(key)
            if value not in (None, ""):
                return str(value)
        return ""

    try:
        service = get_live_service()

        status_payload = service.get_status(session_id)
        if not isinstance(status_payload, dict) or status_payload.get("status") == "not_found":
            raise HTTPException(status_code=404, detail=f"Live session not found: {session_id}")

        windows_payload = service.list_windows(session_id, limit=5000)
        alerts_payload = service.list_alerts(session_id, limit=5000)
        incidents_payload = service.list_incidents(session_id, limit=5000)

        if hasattr(service, "list_pcap_chunks"):
            pcap_chunks_payload = service.list_pcap_chunks(session_id=session_id, limit=5000)
        else:
            pcap_chunks_payload = {"total": 0, "items": [], "error": "service.list_pcap_chunks is not available"}

        try:
            summary_payload = service.summarize_session(session_id)
        except Exception as exc:
            summary_payload = {"session_id": session_id, "status": "summary_error", "error": str(exc)}

        windows = _items(windows_payload)
        alerts = _items(alerts_payload)
        incidents = _items(incidents_payload)
        pcap_chunks = _items(pcap_chunks_payload)

        project_root = Path(__file__).resolve().parents[2]
        export_dir = project_root / "runtime_data" / "live_exports"
        export_dir.mkdir(parents=True, exist_ok=True)

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_sid = _safe_filename(session_id)
        zip_path = export_dir / f"evidence_{safe_sid}_{stamp}.zip"

        included_files = []
        missing_files = []
        included_chunk_ids = []
        skipped_chunk_ids = []
        session_dirs = set()

        # Fallback session dir for dumpcap logs.
        fallback_session_dir = project_root / "runtime_data" / "live_capture" / session_id
        if fallback_session_dir.exists():
            session_dirs.add(fallback_session_dir)

        runtime_capture_root = project_root / "runtime_data" / "live_capture"
        bot_like_allowed_roots = [runtime_capture_root / session_id]
        bot_like_evidence = _collect_confirmed_bot_like_evidence(incidents)
        bot_like_manifest = {
            "archive_folder": "pcap/bot_like_evidence/",
            "patterns": bot_like_evidence.get("patterns", []),
            "referenced_evidence_chunk_paths": bot_like_evidence.get("evidence_chunk_paths", []),
            "referenced_evidence_window_ids": bot_like_evidence.get("evidence_window_ids", []),
            "included": [],
            "skipped": [],
            "deduplicated": [],
            "note": (
                "Bot-like / C2-like beaconing is confirmed by cross-window correlation. "
                "Some included PCAP chunks may have individual window verdict Benign, "
                "but they are included because they are referenced by confirmed_bot_like_beaconing evidence."
            ),
        }

        chunk_by_window_id = {}
        for chunk in pcap_chunks:
            if not isinstance(chunk, dict):
                continue
            chunk_window_id = _first_text(chunk, ["window_id", "analysis_window_id", "live_window_id"])
            if chunk_window_id:
                chunk_by_window_id.setdefault(chunk_window_id, chunk)

        window_chunk_path_by_id = {}
        for window in windows:
            if not isinstance(window, dict):
                continue
            window_id = _first_text(window, ["window_id", "id", "analysis_window_id", "live_window_id"])
            chunk_path = _first_text(window, ["chunk_path", "pcap_path", "file_path", "path"])
            if window_id and chunk_path:
                window_chunk_path_by_id.setdefault(window_id, chunk_path)

        bot_like_candidate_paths = []
        seen_bot_like_refs = set()
        for evidence_path in bot_like_evidence.get("evidence_chunk_paths", []):
            ref_key = ("path", str(evidence_path))
            if ref_key not in seen_bot_like_refs:
                bot_like_candidate_paths.append({
                    "path": evidence_path,
                    "source": "evidence_chunk_paths",
                    "window_id": None,
                })
                seen_bot_like_refs.add(ref_key)

        for evidence_window_id in bot_like_evidence.get("evidence_window_ids", []):
            source_path = None
            chunk = chunk_by_window_id.get(str(evidence_window_id))
            if chunk:
                chunk_path = _chunk_path(chunk)
                source_path = str(chunk_path) if chunk_path else None
            if not source_path:
                source_path = window_chunk_path_by_id.get(str(evidence_window_id))
            ref_key = ("window", str(evidence_window_id), str(source_path or ""))
            if source_path and ref_key not in seen_bot_like_refs:
                bot_like_candidate_paths.append({
                    "path": source_path,
                    "source": "evidence_window_ids",
                    "window_id": evidence_window_id,
                })
                seen_bot_like_refs.add(ref_key)
            elif not source_path:
                bot_like_manifest["skipped"].append({
                    "window_id": evidence_window_id,
                    "reason": "window_chunk_path_not_found",
                })

        included_source_paths = set()
        included_arcnames = set()

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            # JSON metadata
            zf.writestr("metadata/session_status.json", _json_bytes(status_payload))
            zf.writestr("metadata/session_summary.json", _json_bytes(summary_payload))
            zf.writestr("metadata/windows.json", _json_bytes(windows))
            zf.writestr("metadata/alerts.json", _json_bytes(alerts))
            zf.writestr("metadata/incidents.json", _json_bytes(incidents))
            zf.writestr("metadata/pcap_chunks.json", _json_bytes(pcap_chunks))

            for chunk in pcap_chunks:
                if not isinstance(chunk, dict):
                    continue

                chunk_id = str(chunk.get("chunk_id") or chunk.get("filename") or "unknown_chunk")
                retention_class = str(chunk.get("retention_class") or "unknown")
                deleted_at = chunk.get("deleted_at")

                if deleted_at:
                    skipped_chunk_ids.append({
                        "chunk_id": chunk_id,
                        "retention_class": retention_class,
                        "reason": "deleted_at_is_set",
                        "deleted_at": deleted_at,
                    })
                    continue

                if not _should_include_chunk_file(chunk):
                    skipped_chunk_ids.append({
                        "chunk_id": chunk_id,
                        "retention_class": retention_class,
                        "reason": "not_attack_or_pre_attack_context",
                    })
                    continue

                source = _chunk_path(chunk)
                if source and source.parent.exists():
                    session_dirs.add(source.parent)

                filename = _safe_filename(chunk.get("filename") or (source.name if source else chunk_id + ".pcapng"))
                arcname = f"pcap/{_safe_filename(retention_class)}/{filename}"

                _add_file_to_zip(zf, source, arcname, included_files, missing_files)
                if source and source.exists() and source.is_file():
                    try:
                        included_source_paths.add(str(source.resolve()))
                    except Exception:
                        included_source_paths.add(str(source))
                    included_arcnames.add(arcname)
                included_chunk_ids.append({
                    "chunk_id": chunk_id,
                    "retention_class": retention_class,
                    "arcname": arcname,
                    "source_path": str(source) if source else None,
                })

            for candidate in bot_like_candidate_paths:
                resolved_source, skip_reason = _resolve_bot_like_chunk_path(
                    candidate.get("path"),
                    bot_like_allowed_roots,
                )
                if skip_reason:
                    bot_like_manifest["skipped"].append({
                        "source_path": str(candidate.get("path") or ""),
                        "source": candidate.get("source"),
                        "window_id": candidate.get("window_id"),
                        "reason": skip_reason,
                    })
                    continue

                source_key = str(resolved_source)
                if source_key in included_source_paths:
                    bot_like_manifest["deduplicated"].append({
                        "source_path": str(resolved_source),
                        "source": candidate.get("source"),
                        "window_id": candidate.get("window_id"),
                        "reason": "already_included_in_zip",
                    })
                    continue

                filename = _safe_filename(resolved_source.name)
                arcname = f"pcap/bot_like_evidence/{filename}"
                if arcname in included_arcnames:
                    file_name = Path(filename)
                    suffix = file_name.suffix
                    stem = file_name.stem or "chunk"
                    index = 2
                    while arcname in included_arcnames:
                        arcname = f"pcap/bot_like_evidence/{stem}_{index}{suffix}"
                        index += 1

                _add_file_to_zip(zf, resolved_source, arcname, included_files, missing_files)
                included_source_paths.add(source_key)
                included_arcnames.add(arcname)
                bot_like_manifest["included"].append({
                    "archive_path": arcname,
                    "source_path": str(resolved_source),
                    "source": candidate.get("source"),
                    "window_id": candidate.get("window_id"),
                })
                included_chunk_ids.append({
                    "chunk_id": resolved_source.stem,
                    "retention_class": "bot_like_evidence",
                    "arcname": arcname,
                    "source_path": str(resolved_source),
                    "bot_like_evidence": True,
                })

            # dumpcap logs
            for session_dir in sorted(session_dirs, key=lambda p: str(p)):
                for log_name in ["dumpcap_stdout.log", "dumpcap_stderr.log"]:
                    log_path = session_dir / log_name
                    arcname = f"logs/{_safe_filename(session_dir.name)}_{log_name}"
                    if log_path.exists():
                        _add_file_to_zip(zf, log_path, arcname, included_files, missing_files)

            zf.writestr("metadata/bot_like_evidence.json", _json_bytes(bot_like_manifest))

            manifest = {
                "export_type": "ATLAS-Gen live evidence ZIP",
                "session_id": session_id,
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "status": status_payload.get("status"),
                "windows_count": len(windows),
                "alerts_count": len(alerts),
                "incidents_count": len(incidents),
                "pcap_chunks_count": len(pcap_chunks),
                "included_chunk_files_count": len([x for x in included_files if str(x.get("arcname", "")).startswith("pcap/")]),
                "included_files_count": len(included_files),
                "missing_files_count": len(missing_files),
                "bot_like_evidence_chunks_count": len(bot_like_manifest.get("included", [])),
                "bot_like_evidence_chunk_paths": [
                    item.get("archive_path") for item in bot_like_manifest.get("included", [])
                ],
                "bot_like_evidence": bot_like_manifest,
                "included_chunk_ids": included_chunk_ids,
                "skipped_chunk_ids": skipped_chunk_ids,
                "included_files": included_files,
                "missing_files": missing_files,
                "policy": {
                    "included_retention_classes": ["attack", "pre_attack_context"],
                    "additional_bot_like_evidence_folder": "pcap/bot_like_evidence/",
                    "excluded_by_default": ["benign", "noise"],
                    "note": (
                        "Benign/noise chunks are included only if linked to incident/alert, marked as attack evidence, "
                        "or referenced by confirmed_bot_like_beaconing cross-window evidence."
                    ),
                },
            }

            zf.writestr("manifest.json", _json_bytes(manifest))
            zf.writestr(
                "README.txt",
                (
                    "ATLAS-Gen Evidence ZIP\n"
                    f"session_id: {session_id}\n\n"
                    "This archive contains session metadata and retained evidence PCAP files.\n"
                    "Included PCAP policy: retention_class=attack and retention_class=pre_attack_context.\n"
                    "Ordinary benign/noise chunks are not included unless linked to an incident/alert.\n"
                    "Bot-like / C2-like beaconing is confirmed by cross-window correlation. "
                    "Some included PCAP chunks may have individual window verdict Benign, "
                    "but they are included because they are referenced by confirmed_bot_like_beaconing evidence.\n"
                    "Bot-like evidence folder: pcap/bot_like_evidence/\n"
                    "See manifest.json for exact included/skipped files.\n"
                ).encode("utf-8"),
            )

        filename = zip_path.name
        return FileResponse(
            path=str(zip_path),
            media_type="application/zip",
            filename=filename,
        )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
# === ATLAS-GEN EVIDENCE ZIP EXPORT PATCH3A END ===

