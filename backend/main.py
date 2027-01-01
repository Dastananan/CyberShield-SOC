from fastapi import FastAPI
from pydantic import BaseModel, Field
from typing import Literal

from backend.database import init_db, add_event, get_events
from backend.detector import init_alerts, detect, get_alerts

app = FastAPI(
    title="CyberShield SOC",
    description="Security Operations Center Platform",
    version="0.3.0"
)

init_db()
init_alerts()


class SecurityEvent(BaseModel):
    source: str = Field(min_length=1, max_length=100)
    event_type: str = Field(min_length=1, max_length=100)
    severity: Literal["info", "low", "medium", "high", "critical"]
    message: str = Field(min_length=1, max_length=2000)


@app.get("/")
def home():
    return {
        "project": "CyberShield SOC",
        "status": "online"
    }


@app.get("/api/health")
def health():
    return {"status": "healthy"}


@app.post("/api/events", status_code=201)
def create_event(event: SecurityEvent):
    event_id = add_event(event.model_dump())
    detect(event.model_dump())

    return {
        "status": "saved",
        "event_id": event_id
    }


@app.get("/api/events")
def events():
    return get_events()


@app.get("/api/alerts")
def alerts():
    return get_alerts()

from backend.dashboard import router as dashboard_router
app.include_router(dashboard_router)

from backend.incidents import router as incidents_router, init_incidents

init_incidents()
app.include_router(incidents_router)

from backend.reports import router as reports_router
app.include_router(reports_router)
