from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional
import re


KZ_TZ = timezone(timedelta(hours=5), name="UTC+5")


def parse_utc_datetime(value: Any) -> Optional[datetime]:
    """
    Backend/API timestamps stay in UTC.
    This helper parses them as UTC so frontend can display local Kazakhstan time.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except Exception:
            return None

    text = str(value).strip()

    if not text or text in {"—", "N/A", "None", "null"}:
        return None

    text = text.replace("...", "")
    normalized = text.replace(" UTC", "+00:00").replace("Z", "+00:00")

    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass

    match = re.search(r"live_(\d{8})_(\d{6})", text)
    if match:
        try:
            return datetime.strptime(
                match.group(1) + match.group(2),
                "%Y%m%d%H%M%S",
            ).replace(tzinfo=timezone.utc)
        except Exception:
            return None

    return None


def format_kz_datetime(
    value: Any,
    *,
    with_seconds: bool = True,
    show_tz: bool = True,
    empty: str = "—",
) -> str:
    dt_utc = parse_utc_datetime(value)

    if dt_utc is None:
        raw = "" if value is None else str(value).strip()
        return raw or empty

    dt_kz = dt_utc.astimezone(KZ_TZ)
    fmt = "%d.%m.%Y %H:%M:%S" if with_seconds else "%d.%m.%Y %H:%M"

    result = dt_kz.strftime(fmt)

    if show_tz:
        result += " UTC+5"

    return result


def format_kz_datetime_short(value: Any, *, empty: str = "—") -> str:
    return format_kz_datetime(value, with_seconds=False, show_tz=True, empty=empty)


def compact_kz_time(value: Any) -> str:
    return format_kz_datetime(value, with_seconds=True, show_tz=True)


def format_kz_range(start: Any, end: Any) -> str:
    left = format_kz_datetime(start, with_seconds=False, show_tz=False)
    right = format_kz_datetime(end, with_seconds=False, show_tz=True)

    if left == "—" and right == "—":
        return "—"

    if right == "—":
        return left + " UTC+5"

    if left == "—":
        return right

    return f"{left} → {right}"
