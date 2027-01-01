import sqlite3
import os
from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "cybershield.db"
DB_PATH = Path(os.environ.get("CYBERSHIELD_DB_PATH", str(DEFAULT_DB)))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL
            )
        """)


def add_event(event):
    timestamp = datetime.now(timezone.utc).isoformat()

    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        cursor = conn.execute("""
            INSERT INTO events
            (timestamp, source, event_type, severity, message)
            VALUES (?, ?, ?, ?, ?)
        """, (
            timestamp,
            event["source"],
            event["event_type"],
            event["severity"],
            event["message"]
        ))
        return cursor.lastrowid


def get_events():
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM events
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        return [dict(row) for row in rows]
