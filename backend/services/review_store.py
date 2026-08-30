from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "runtime_data"
DB_PATH = DATA_DIR / "atlasgen.db"


class ReviewStore:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    saved_at TEXT NOT NULL,
                    sample_id TEXT,
                    predicted_class TEXT,
                    technique_id TEXT,
                    flow_id TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    verdict TEXT NOT NULL,
                    analyst_comment TEXT,
                    review_source TEXT
                )
                """
            )
            conn.commit()

    def save_review(self, record: Dict[str, Any]) -> None:
        saved_at = record.get("saved_at") or datetime.utcnow().isoformat()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviews (
                    saved_at,
                    sample_id,
                    predicted_class,
                    technique_id,
                    flow_id,
                    src_ip,
                    dst_ip,
                    verdict,
                    analyst_comment,
                    review_source
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    saved_at,
                    record.get("sample_id"),
                    record.get("predicted_class"),
                    record.get("technique_id"),
                    record.get("flow_id"),
                    record.get("src_ip"),
                    record.get("dst_ip"),
                    record.get("verdict"),
                    record.get("analyst_comment"),
                    record.get("review_source"),
                ),
            )
            conn.commit()

    def list_reviews(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    saved_at,
                    sample_id,
                    predicted_class,
                    technique_id,
                    flow_id,
                    src_ip,
                    dst_ip,
                    verdict,
                    analyst_comment,
                    review_source
                FROM reviews
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [dict(row) for row in rows]