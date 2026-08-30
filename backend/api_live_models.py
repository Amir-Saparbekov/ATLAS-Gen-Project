from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


LiveSessionStatus = Literal["starting", "running", "stopping", "stopped", "error"]
LiveSeverity = Literal["info", "low", "medium", "high", "critical"]
LiveAlertStatus = Literal["new", "open", "acknowledged", "closed"]
LiveIncidentStatus = Literal["open", "investigating", "contained", "closed"]


class LiveInterfaceInfo(BaseModel):
    name: str
    display_name: Optional[str] = None
    description: Optional[str] = None
    loopback: bool = False
    addresses: List[str] = Field(default_factory=list)


class LiveStartRequest(BaseModel):
    interface_name: str
    window_sec: int = Field(default=10, ge=3, le=300)
    ring_count: int = Field(default=12, ge=2, le=500)
    snaplen: int = Field(default=128, ge=64, le=65535)
    bpf_filter: str = ""
    enable_llm: bool = False
    session_name: Optional[str] = None


class LiveStartResponse(BaseModel):
    ok: bool = True
    session_id: str
    status: LiveSessionStatus
    interface_name: str
    window_sec: int
    ring_count: int
    snaplen: int
    bpf_filter: str = ""
    enable_llm: bool = False
    session_name: Optional[str] = None
    started_at: datetime


class LiveStopResponse(BaseModel):
    ok: bool = True
    session_id: str
    status: LiveSessionStatus
    stopped_at: datetime


class LiveSessionStatusResponse(BaseModel):
    session_id: str
    session_name: Optional[str] = None
    status: LiveSessionStatus
    interface_name: str
    window_sec: int
    ring_count: int
    snaplen: int
    bpf_filter: str = ""
    enable_llm: bool = False
    started_at: datetime
    updated_at: datetime
    stopped_at: Optional[datetime] = None
    windows_processed: int = 0
    alerts_open: int = 0
    incidents_open: int = 0
    last_error: Optional[str] = None


class LiveWindowSummary(BaseModel):
    session_id: str
    window_id: str
    chunk_path: str
    started_at: datetime
    ended_at: datetime
    received_at: datetime
    flow_count_extracted: int = 0
    model_ready_flow_count: int = 0
    final_file_verdict: Optional[str] = None
    final_file_reason: Optional[str] = None
    attack_class_for_mitre: Optional[str] = None
    current_technique: Optional[Dict[str, Any]] = None
    predicted_next_steps: List[Dict[str, Any]] = Field(default_factory=list)
    risk_level: Optional[str] = None
    top_flood_target: Optional[Dict[str, Any]] = None
    top_scan_pair: Optional[Dict[str, Any]] = None
    primary_attack_verdict: Optional[str] = None
    multi_attack_detected: bool = False
    detected_attack_types: List[str] = Field(default_factory=list)

    attack_pattern_applied: bool = False
    attack_pattern_type: Optional[str] = None
    attack_pattern_details: Dict[str, Any] = Field(default_factory=dict)
    attack_patterns_detected: List[Dict[str, Any]] = Field(default_factory=list)

    original_class_counts: Dict[str, Any] = Field(default_factory=dict)
    final_class_counts: Dict[str, Any] = Field(default_factory=dict)
    original_suspicious_count: int = 0
    final_suspicious_count: int = 0

    bot_detection_stage: Optional[str] = None
    bot_like_candidates: List[Dict[str, Any]] = Field(default_factory=list)
    bot_like_confirmed_patterns: List[Dict[str, Any]] = Field(default_factory=list)


class LiveLatestResponse(BaseModel):
    session_id: str
    latest_window: Optional[LiveWindowSummary] = None


class LiveWindowListResponse(BaseModel):
    session_id: str
    total: int
    items: List[LiveWindowSummary] = Field(default_factory=list)


class LiveAlert(BaseModel):
    alert_id: str
    session_id: str
    window_id: str
    incident_id: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    severity: LiveSeverity
    status: LiveAlertStatus
    category: str
    title: str
    summary: str
    final_file_verdict: Optional[str] = None
    attack_class_for_mitre: Optional[str] = None
    current_technique_id: Optional[str] = None
    current_technique_name: Optional[str] = None
    target_key: Optional[str] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)


class LiveAlertListResponse(BaseModel):
    session_id: str
    total: int
    items: List[LiveAlert] = Field(default_factory=list)


class LiveIncident(BaseModel):
    incident_id: str
    session_id: str
    created_at: datetime
    updated_at: datetime
    first_seen_at: datetime
    last_seen_at: datetime
    status: LiveIncidentStatus
    severity: LiveSeverity
    dominant_verdict: Optional[str] = None
    dominant_attack_class_for_mitre: Optional[str] = None
    current_technique_id: Optional[str] = None
    current_technique_name: Optional[str] = None
    target_key: Optional[str] = None
    title: str
    summary: str
    alert_ids: List[str] = Field(default_factory=list)
    window_ids: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)


class LiveIncidentListResponse(BaseModel):
    session_id: str
    total: int
    items: List[LiveIncident] = Field(default_factory=list)


class LiveIncidentStatusUpdateRequest(BaseModel):
    status: LiveIncidentStatus


class LiveExportResponse(BaseModel):
    session_id: str
    exported_at: datetime
    status: LiveSessionStatus
    windows_processed: int
    alerts_total: int
    incidents_total: int
    latest_window: Optional[LiveWindowSummary] = None
    alerts: List[LiveAlert] = Field(default_factory=list)
    incidents: List[LiveIncident] = Field(default_factory=list)
