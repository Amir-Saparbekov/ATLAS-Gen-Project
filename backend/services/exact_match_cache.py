from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


BASE_DIR = Path(__file__).resolve().parent.parent.parent
CACHE_DIR = BASE_DIR / "runtime_data" / "cache"

BATCH_API_CACHE_PATH = CACHE_DIR / "backend_predict_batch_cache.json"
BATCH_LLM_CACHE_PATH = CACHE_DIR / "backend_predict_batch_llm_cache.json"


def _ensure_cache_dir() -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)


def _normalize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _normalize(value[key])
            for key in sorted(value.keys(), key=lambda x: str(x))
        }
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, tuple):
        return [_normalize(item) for item in value]
    if isinstance(value, float):
        return float(value)
    if isinstance(value, (int, str, bool)) or value is None:
        return value
    return str(value)


def build_exact_match_signature(payload: Any, namespace: str) -> str:
    normalized = {
        "namespace": namespace,
        "payload": _normalize(payload),
    }
    raw = json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _load_cache(path: Path) -> Dict[str, Any]:
    _ensure_cache_dir()

    if not path.exists():
        return {}

    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_cache(path: Path, data: Dict[str, Any]) -> None:
    _ensure_cache_dir()
    temp_path = path.with_suffix(path.suffix + ".tmp")
    with temp_path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    temp_path.replace(path)


def _prune_cache(data: Dict[str, Any], max_entries: int) -> Dict[str, Any]:
    if len(data) <= max_entries:
        return data

    sortable = []
    for key, value in data.items():
        saved_at = ""
        if isinstance(value, dict):
            saved_at = str(value.get("saved_at", ""))
        sortable.append((key, saved_at))

    sortable.sort(key=lambda x: x[1], reverse=True)
    keep_keys = {key for key, _ in sortable[:max_entries]}
    return {key: value for key, value in data.items() if key in keep_keys}


def _get_cached_value(path: Path, signature: str) -> Optional[Any]:
    data = _load_cache(path)
    record = data.get(signature)

    if not isinstance(record, dict):
        return None

    return record.get("value")


def _set_cached_value(
    path: Path,
    signature: str,
    value: Any,
    request_meta: Optional[Dict[str, Any]] = None,
    max_entries: int = 100,
) -> None:
    record = {
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "request_meta": request_meta or {},
        "value": value,
    }

    data = _load_cache(path)
    data[signature] = record
    data = _prune_cache(data, max_entries=max_entries)
    _write_cache(path, data)


def get_batch_api_cache(signature: str) -> Optional[Any]:
    return _get_cached_value(BATCH_API_CACHE_PATH, signature)


def set_batch_api_cache(
    signature: str,
    value: Any,
    request_meta: Optional[Dict[str, Any]] = None,
    max_entries: int = 100,
) -> None:
    _set_cached_value(
        path=BATCH_API_CACHE_PATH,
        signature=signature,
        value=value,
        request_meta=request_meta,
        max_entries=max_entries,
    )


def get_batch_llm_cache(signature: str) -> Optional[Any]:
    return _get_cached_value(BATCH_LLM_CACHE_PATH, signature)


def set_batch_llm_cache(
    signature: str,
    value: Any,
    request_meta: Optional[Dict[str, Any]] = None,
    max_entries: int = 100,
) -> None:
    _set_cached_value(
        path=BATCH_LLM_CACHE_PATH,
        signature=signature,
        value=value,
        request_meta=request_meta,
        max_entries=max_entries,
    )