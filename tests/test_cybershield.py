import os
import csv
import io
import sqlite3

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def app_client(tmp_path_factory):
    db = tmp_path_factory.mktemp("database") / "test.db"
    os.environ["CYBERSHIELD_DB_PATH"] = str(db)

    from backend.main import app

    with TestClient(app) as client:
        yield client, db


@pytest.fixture
def client(app_client):
    client, db = app_client

    with sqlite3.connect(db) as conn:
        for table in ("alert_history", "alerts", "events"):
            conn.execute(f"DELETE FROM {table}")

    return client


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_dashboard(client):
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "CyberShield" in response.text


def test_event_storage(client):
    response = client.post("/api/events", json={
        "source": "lab-auth-test",
        "event_type": "system_log",
        "severity": "info",
        "message": "Test event"
    })

    assert response.status_code == 201

    events = client.get("/api/events").json()
    assert len(events) == 1
    assert events[0]["message"] == "Test event"


def test_invalid_severity(client):
    response = client.post("/api/events", json={
        "source": "test",
        "event_type": "system_log",
        "severity": "invalid",
        "message": "Validation test"
    })

    assert response.status_code == 422


def test_threat_detection(client):
    event = {
        "source": "lab-auth-test",
        "event_type": "authentication_failure",
        "severity": "medium",
        "message": "Synthetic authentication test"
    }

    for _ in range(4):
        assert client.post("/api/events", json=event).status_code == 201

    assert client.get("/api/alerts").json() == []

    client.post("/api/events", json=event)

    alerts = client.get("/api/alerts").json()

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["is_test"] == 1

    client.post("/api/events", json=event)
    assert len(client.get("/api/alerts").json()) == 1


def test_incident_management(client):
    for _ in range(5):
        client.post("/api/events", json={
            "source": "lab-auth-test",
            "event_type": "authentication_failure",
            "severity": "medium",
            "message": "Incident lifecycle test"
        })

    alert = client.get("/api/alerts").json()[0]
    alert_id = alert["id"]

    for status in ("investigating", "resolved"):
        response = client.patch(
            f"/api/alerts/{alert_id}",
            json={"status": status}
        )
        assert response.status_code == 200

    history = client.get(
        f"/api/alerts/{alert_id}/history"
    ).json()

    assert len(history) == 2
    assert history[0]["new_status"] == "resolved"


def test_timeline(client):
    client.post("/api/events", json={
        "source": "cybershield-test",
        "event_type": "collector_test",
        "severity": "info",
        "message": "Timeline test"
    })

    response = client.get("/api/timeline?minutes=60")
    assert response.status_code == 200
    assert len(response.json()) == 12
    assert sum(row["test"] for row in response.json()) == 1


def test_csv_export(client):
    client.post("/api/events", json={
        "source": "cybershield-test",
        "event_type": "collector_test",
        "severity": "info",
        "message": "=1+1"
    })

    response = client.get("/api/reports/events.csv")

    assert response.status_code == 200

    rows = list(csv.DictReader(
        io.StringIO(response.content.decode("utf-8-sig"))
    ))

    assert rows[0]["message"] == "'=1+1"
    assert rows[0]["is_test"] == "1"

    assert client.get("/api/reports/alerts.csv").status_code == 200
