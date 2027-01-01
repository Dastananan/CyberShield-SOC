import sqlite3
from contextlib import closing
from datetime import datetime, timezone, timedelta
from backend.database import DB_PATH


def init_alerts():
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                rule TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                is_test INTEGER NOT NULL DEFAULT 0
            )
        """)


def detect(event):
    if event["event_type"] != "authentication_failure":
        return

    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(seconds=60)).isoformat()
    source = event["source"]
    rule = "Repeated authentication failures"

    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")

        count = conn.execute("""
            SELECT COUNT(*) FROM events
            WHERE event_type = ?
            AND source = ?
            AND timestamp >= ?
        """, ("authentication_failure", source, cutoff)).fetchone()[0]

        existing = conn.execute("""
            SELECT id FROM alerts
            WHERE rule = ? AND source = ? AND timestamp >= ?
        """, (rule, source, cutoff)).fetchone()

        if count >= 5 and not existing:
            conn.execute("""
                INSERT INTO alerts
                (timestamp, rule, source, severity, message, is_test)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                now.isoformat(),
                rule,
                source,
                "high",
                f"{count} authentication failures in 60 seconds",
                int(source == "lab-auth-test")
            ))


def get_alerts():
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM alerts ORDER BY id DESC LIMIT 100
        """).fetchall()
        return [dict(row) for row in rows]
