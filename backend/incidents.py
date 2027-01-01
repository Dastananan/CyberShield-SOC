import sqlite3
from datetime import datetime, timezone
from contextlib import closing
from typing import Literal
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from backend.database import DB_PATH

router = APIRouter()


def init_incidents():
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        columns = [
            row[1] for row in
            conn.execute("PRAGMA table_info(alerts)")
        ]

        if "status" not in columns:
            conn.execute("""
                ALTER TABLE alerts
                ADD COLUMN status TEXT NOT NULL DEFAULT 'new'
            """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alert_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                old_status TEXT NOT NULL,
                new_status TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)


class IncidentUpdate(BaseModel):
    status: Literal["new", "investigating", "resolved"]


@router.patch("/api/alerts/{alert_id}")
def update_incident(alert_id: int, update: IncidentUpdate):
    timestamp = datetime.now(timezone.utc).isoformat()

    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT status FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if not row:
            raise HTTPException(404, "Alert not found")

        if row[0] != update.status:
            conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (update.status, alert_id)
            )

            conn.execute("""
                INSERT INTO alert_history
                (alert_id, old_status, new_status, timestamp)
                VALUES (?, ?, ?, ?)
            """, (alert_id, row[0], update.status, timestamp))

    return {"id": alert_id, "status": update.status}


@router.get("/api/alerts/{alert_id}/history")
def history(alert_id: int):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM alert_history
            WHERE alert_id = ?
            ORDER BY id DESC
        """, (alert_id,)).fetchall()

        return [dict(row) for row in rows]
