import sqlite3
import json
import hashlib
import logging

logger = logging.getLogger(__name__)

class LLMCache:
    def __init__(self, db_path='llm_cache.db', ttl_hours=24):
        self.db_path = db_path
        self.ttl_seconds = ttl_hours * 3600
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS cache (
                    key TEXT PRIMARY KEY,
                    response TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            # Удаляем устаревшие записи
            conn.execute('DELETE FROM cache WHERE julianday("now") - julianday(created_at) > ?', (self.ttl_seconds / 86400,))

    def _make_key(self, attack_class, context_str):
        data = f"{attack_class}:{context_str}"
        return hashlib.sha256(data.encode()).hexdigest()

    def get(self, attack_class, context_str):
        key = self._make_key(attack_class, context_str)
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute('SELECT response FROM cache WHERE key = ?', (key,))
            row = cur.fetchone()
            if row:
                logger.info(f"Cache hit for {attack_class}")
                return json.loads(row[0])
        logger.info(f"Cache miss for {attack_class}")
        return None

    def set(self, attack_class, context_str, response_dict):
        key = self._make_key(attack_class, context_str)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('INSERT OR REPLACE INTO cache (key, response) VALUES (?, ?)',
                         (key, json.dumps(response_dict, ensure_ascii=False)))
        logger.info(f"Cached response for {attack_class}")