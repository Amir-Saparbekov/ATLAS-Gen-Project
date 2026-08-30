from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import requests


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on", "да"}


class TelegramNotificationService:
    """
    Thin Telegram Bot API sender for ATLAS-Gen live SOC notifications.

    Security rule: bot token and chat_id are read only from environment variables.
    The token must never be hardcoded into the repository.
    """

    def __init__(
        self,
        *,
        enabled: Optional[bool] = None,
        bot_token: Optional[str] = None,
        chat_id: Optional[str] = None,
        timeout_sec: Optional[int] = None,
    ) -> None:
        self.enabled = _env_bool("ATLAS_TELEGRAM_ENABLED", False) if enabled is None else bool(enabled)
        self.bot_token = bot_token or os.getenv("ATLAS_TELEGRAM_BOT_TOKEN", "")
        self.chat_id = chat_id or os.getenv("ATLAS_TELEGRAM_CHAT_ID", "")
        self.timeout_sec = int(timeout_sec or os.getenv("ATLAS_TELEGRAM_TIMEOUT_SECONDS", "10") or 10)

    def is_configured(self) -> bool:
        return bool(self.enabled and self.bot_token and self.chat_id)

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "configured": self.is_configured(),
            "has_token": bool(self.bot_token),
            "has_chat_id": bool(self.chat_id),
            "timeout_sec": self.timeout_sec,
        }

    def send_message(self, text: str) -> Dict[str, Any]:
        if not self.enabled:
            return {"ok": False, "delivery_status": "disabled", "error": "ATLAS_TELEGRAM_ENABLED is not enabled"}
        if not self.bot_token:
            return {"ok": False, "delivery_status": "not_configured", "error": "ATLAS_TELEGRAM_BOT_TOKEN is empty"}
        if not self.chat_id:
            return {"ok": False, "delivery_status": "not_configured", "error": "ATLAS_TELEGRAM_CHAT_ID is empty"}

        message = str(text or "").strip()
        if not message:
            return {"ok": False, "delivery_status": "failed", "error": "Telegram message is empty"}

        # Telegram sendMessage limit is 4096 chars. Keep margin for safety.
        if len(message) > 3900:
            message = message[:3800].rstrip() + "\n\n... сообщение укорочено для Telegram"

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": message,
            "disable_web_page_preview": True,
        }

        try:
            response = requests.post(url, json=payload, timeout=self.timeout_sec)
            response_text = response.text
            try:
                response_json = response.json()
            except Exception:
                response_json = {"raw": response_text[:1000]}

            if response.ok and bool(response_json.get("ok", False)):
                return {
                    "ok": True,
                    "delivery_status": "sent",
                    "delivered_at": _now_iso(),
                    "telegram_response": response_json,
                }

            return {
                "ok": False,
                "delivery_status": "failed",
                "error": f"Telegram HTTP {response.status_code}: {response_text[:1000]}",
                "telegram_response": response_json,
            }
        except Exception as exc:
            return {
                "ok": False,
                "delivery_status": "failed",
                "error": str(exc),
            }
