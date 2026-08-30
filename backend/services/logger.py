import sqlite3
import json
from datetime import datetime

class QueryLogger:
    def __init__(self, db_path='queries.db'):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    attack_class TEXT,
                    probability REAL,
                    technique_id TEXT,
                    technique_name TEXT,
                    predicted_steps TEXT,
                    recommendation_text TEXT,
                    processing_time_ms INTEGER
                )
            ''')

    def log(self, attack_class, probability, technique_id, technique_name, predicted_steps, recommendation_text, processing_time_ms):
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute('''
                    INSERT INTO queries 
                    (attack_class, probability, technique_id, technique_name, predicted_steps, recommendation_text, processing_time_ms)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    attack_class,
                    probability,
                    technique_id,
                    technique_name,
                    json.dumps(predicted_steps, ensure_ascii=False),
                    recommendation_text,
                    processing_time_ms
                ))
        except Exception as e:
            print(f"LOGGER ERROR: {e}")