import json
import sqlite3
from datetime import datetime, timezone

DB_PATH = "triage_audit.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            status TEXT,
            normalized_data TEXT,
            enrichment_data TEXT,
            triage_verdict TEXT,
            updated_at TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_alert_state(alert_id: str, status: str, normalized: dict, enrichment: dict, verdict: dict):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        INSERT OR REPLACE INTO alerts (alert_id, status, normalized_data, enrichment_data, triage_verdict, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        alert_id,
        status,
        json.dumps(normalized),
        json.dumps(enrichment),
        json.dumps(verdict),
        datetime.now(timezone.utc).isoformat()
    ))
    conn.commit()
    conn.close()
