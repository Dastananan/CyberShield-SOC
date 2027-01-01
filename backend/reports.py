import csv
import io
import sqlite3
from contextlib import closing
from fastapi import APIRouter
from fastapi.responses import Response
from backend.database import DB_PATH

router = APIRouter()


def safe_cell(value):
    if isinstance(value, str):
        if value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        if value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def export_csv(query, filename):
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)

    with closing(sqlite3.connect(DB_PATH)) as conn:
        cursor = conn.execute(query)

        writer.writerow([
            column[0] for column in cursor.description
        ])

        for row in cursor:
            writer.writerow([safe_cell(value) for value in row])

    return Response(
        content=output.getvalue().encode("utf-8-sig"),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"'
        }
    )


@router.get("/api/reports/events.csv")
def event_report():
    return export_csv("""
        SELECT id, timestamp, source, event_type,
               severity, message,
               CASE WHEN source IN (
                   'lab-auth-test', 'cybershield-test'
               ) THEN 1 ELSE 0 END AS is_test
        FROM events
        ORDER BY id DESC
        LIMIT 10000
    """, "cybershield_events.csv")


@router.get("/api/reports/alerts.csv")
def alert_report():
    return export_csv("""
        SELECT id, timestamp, rule, source,
               severity, status, message, is_test
        FROM alerts
        ORDER BY id DESC
        LIMIT 10000
    """, "cybershield_alerts.csv")
