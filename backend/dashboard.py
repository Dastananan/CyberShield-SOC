import sqlite3
from pathlib import Path
from contextlib import closing
from fastapi import APIRouter
from fastapi.responses import FileResponse
from backend.database import DB_PATH

router = APIRouter()

@router.get("/dashboard", include_in_schema=False)
def dashboard():
    path = Path(__file__).resolve().parent.parent
    return FileResponse(path / "frontend" / "index.html")

@router.get("/api/stats")
def stats():
    with closing(sqlite3.connect(DB_PATH)) as conn:
        return {
            "total_events": conn.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0],
            "real_alerts": conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE is_test=0"
            ).fetchone()[0],
            "test_alerts": conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE is_test=1"
            ).fetchone()[0],
            "sources": conn.execute(
                "SELECT COUNT(DISTINCT source) FROM events"
            ).fetchone()[0],
            "severity": dict(conn.execute(
                "SELECT severity, COUNT(*) FROM events GROUP BY severity"
            ).fetchall())
        }

from datetime import datetime, timezone, timedelta
from typing import Literal

@router.get("/api/timeline")
def timeline(minutes: int = 60):
    now = datetime.now(timezone.utc)
    end = now.replace(
        minute=(now.minute // 5) * 5,
        second=0,
        microsecond=0
    ) + timedelta(minutes=5)

    start = end - timedelta(minutes=minutes)

    buckets = [
        {
            "time": (start + timedelta(minutes=i * 5)).isoformat(),
            "non_test": 0,
            "test": 0
        }
        for i in range(minutes // 5)
    ]

    with closing(sqlite3.connect(DB_PATH)) as conn:
        rows = conn.execute("""
            SELECT timestamp, source FROM events
            WHERE timestamp >= ? AND timestamp < ?
        """, (start.isoformat(), end.isoformat())).fetchall()

    for timestamp, source in rows:
        event_time = datetime.fromisoformat(timestamp)
        index = int((event_time - start).total_seconds() // 300)

        if 0 <= index < len(buckets):
            if source in ("lab-auth-test", "cybershield-test"):
                buckets[index]["test"] += 1
            else:
                buckets[index]["non_test"] += 1

    return buckets
