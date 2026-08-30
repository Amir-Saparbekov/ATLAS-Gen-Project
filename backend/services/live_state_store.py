from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional


class LiveStateStore(ABC):
    @abstractmethod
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
        raise NotImplementedError

    @abstractmethod
    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def list_sessions(self, limit: int = 100) -> List[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def update_session_status(
        self,
        session_id: str,
        status: str,
        *,
        last_error: Optional[str] = None,
        stopped_at: Optional[datetime] = None,
    ) -> None:
        raise NotImplementedError

    @abstractmethod
    def increment_windows_processed(self, session_id: str, count: int = 1) -> None:
        raise NotImplementedError

    @abstractmethod
    def add_window(self, session_id: str, window_payload: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def get_latest_window(self, session_id: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def list_windows(self, session_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def add_alert(self, session_id: str, alert_payload: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def update_alert_status(self, alert_id: str, status: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def list_alerts(
        self,
        session_id: str,
        *,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def count_open_alerts(self, session_id: str) -> int:
        raise NotImplementedError

    @abstractmethod
    def add_incident(self, session_id: str, incident_payload: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def update_incident(
        self,
        incident_id: str,
        patch: Dict[str, Any],
    ) -> None:
        raise NotImplementedError

    @abstractmethod
    def update_incident_status(self, incident_id: str, status: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def list_incidents(
        self,
        session_id: str,
        *,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def count_open_incidents(self, session_id: str) -> int:
        raise NotImplementedError

    @abstractmethod
    def export_session_bundle(self, session_id: str) -> Dict[str, Any]:
        raise NotImplementedError