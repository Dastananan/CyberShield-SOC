# CyberShield SOC

A lightweight Security Operations Center platform for Linux
security monitoring, threat detection and incident management.

## Features

- Real-time Linux log collection
- REST API and SQLite database
- Rule-based threat detection
- Authentication failure correlation
- Interactive security dashboard
- Security event filtering and search
- Incident lifecycle management
- Incident audit history
- CSV report export
- Automated integration tests

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Log Collection | systemd journal |
| Testing | Pytest |

## Architecture

    Linux Journal
         |
    Log Collector
         |
    FastAPI Backend
         |
    SQLite Database
         |
    Detection Engine
         |
    SOC Dashboard

## Installation

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

## Start the Backend

    python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

Dashboard: http://127.0.0.1:8000/dashboard

API Documentation: http://127.0.0.1:8000/docs

## Start the Collector

    source .venv/bin/activate
    sudo journalctl -f -n 0 -o json --no-pager | python -u backend/collector.py

## Run Tests

    pip install -r requirements-dev.txt
    python -m pytest -v

Development test result: 8 passed.

## Security

CyberShield is an educational local SOC prototype.
The API currently has no authentication or role-based
access control. Do not expose it publicly.

Alerts require analyst review. Test events are marked
separately from non-test events.

## Roadmap

- Advanced detection rules
- IP-based event correlation
- Authentication and access control
- Docker deployment
- Advanced security analytics
