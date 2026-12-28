import hashlib
import ipaddress
import json
from datetime import datetime, timezone


SEVERITY_MAP = {
    1: "high",
    2: "medium",
    3: "low",
}


def parse_ip(value):
    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError("Invalid IP address")

    return str(ipaddress.ip_address(value))


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Missing or invalid timestamp")

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        raise ValueError("Timestamp must include timezone")

    return timestamp.astimezone(timezone.utc)


def parse_suricata_event(event):
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    if event.get("event_type") != "alert":
        return None

    alert = event.get("alert")

    if not isinstance(alert, dict):
        raise ValueError("Missing alert information")

    signature = alert.get("signature")

    if not isinstance(signature, str) or not signature.strip():
        raise ValueError("Missing signature")

    severity_number = alert.get("severity")

    if type(severity_number) is not int:
        raise ValueError("Invalid severity")

    if severity_number not in SEVERITY_MAP:
        raise ValueError("Unsupported severity")

    signature_id = alert.get("signature_id")

    if type(signature_id) is not int or signature_id <= 0:
        raise ValueError("Invalid signature ID")

    source_ip = parse_ip(event.get("src_ip"))
    destination_ip = parse_ip(event.get("dest_ip"))

    protocol = event.get("proto", "UNKNOWN")

    if not isinstance(protocol, str):
        raise ValueError("Invalid protocol")

    protocol = protocol.upper()[:30]

    detected_at = parse_timestamp(event.get("timestamp"))

    fingerprint_data = {
        "timestamp": detected_at.isoformat(),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": event.get("src_port"),
        "destination_port": event.get("dest_port"),
        "protocol": protocol,
        "signature_id": signature_id,
        "flow_id": event.get("flow_id"),
    }

    fingerprint = hashlib.sha256(
        json.dumps(
            fingerprint_data,
            sort_keys=True
        ).encode("utf-8")
    ).hexdigest()

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "alert_type": signature.strip()[:100],
        "severity": SEVERITY_MAP[severity_number],
        "description": (
            f"Suricata signature {signature_id}: "
            f"{signature.strip()[:500]}"
        ),
        "status": "open",
        "detected_at": detected_at,
        "fingerprint": fingerprint,
    }


def ingest_eve_json(raw_text):
    if not isinstance(raw_text, str):
        raise ValueError("Input must be text")

    if len(raw_text.encode("utf-8")) > 5 * 1024 * 1024:
        raise ValueError("Input exceeds 5 MB")

    alerts = []
    seen = set()

    statistics = {
        "total_events": 0,
        "accepted": 0,
        "ignored": 0,
        "invalid": 0,
        "duplicates": 0,
    }

    for line in raw_text.splitlines():
        if not line.strip():
            continue

        statistics["total_events"] += 1

        if statistics["total_events"] > 10000:
            raise ValueError("Maximum 10000 events per import")

        if len(line) > 65536:
            statistics["invalid"] += 1
            continue

        try:
            event = json.loads(line)
            result = parse_suricata_event(event)

            if result is None:
                statistics["ignored"] += 1
                continue

            fingerprint = result["fingerprint"]

            if fingerprint in seen:
                statistics["duplicates"] += 1
                continue

            seen.add(fingerprint)
            alerts.append(result)
            statistics["accepted"] += 1

        except (ValueError, TypeError, OverflowError, RecursionError):
            statistics["invalid"] += 1

    return {
        "alerts": alerts,
        "statistics": statistics,
    }
