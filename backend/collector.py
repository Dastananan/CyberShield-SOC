import sys
import json
import urllib.request

API_URL = "http://127.0.0.1:8000/api/events"


def classify(message, source, priority):
    text = message.lower()

    if source == "cybershield-test":
        return "collector_test", "info"

    if any(pattern in text for pattern in [
        "failed password",
        "authentication failure",
        "invalid user",
        "failed publickey"
    ]):
        return "authentication_failure", "medium"

    levels = {
        "0": "critical",
        "1": "critical",
        "2": "critical",
        "3": "high",
        "4": "medium",
        "5": "low",
        "6": "info",
        "7": "info"
    }

    return "system_log", levels.get(str(priority), "info")


def send_event(event):
    data = json.dumps(event).encode("utf-8")

    request = urllib.request.Request(
        API_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=5):
        pass


print("[+] CyberShield Log Collector started")

for line in sys.stdin:
    try:
        log = json.loads(line)
        message = log.get("MESSAGE", "")

        if not isinstance(message, str) or not message.strip():
            continue

        source = str(
            log.get("SYSLOG_IDENTIFIER")
            or log.get("_SYSTEMD_UNIT")
            or "linux"
        )[:100]

        event_type, severity = classify(
            message,
            source,
            log.get("PRIORITY", "6")
        )

        event = {
            "source": source,
            "event_type": event_type,
            "severity": severity,
            "message": message[:2000]
        }

        send_event(event)

        print(f"[{severity.upper()}] {source}: {event_type}")

    except Exception as error:
        print(f"[ERROR] {error}")
