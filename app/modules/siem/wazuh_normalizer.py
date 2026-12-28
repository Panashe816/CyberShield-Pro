from datetime import datetime, timezone
import hashlib
import json


def normalize_wazuh_event(event):
    if not isinstance(event, dict):
        raise ValueError("Invalid Wazuh event")

    rule = event.get("rule")

    if not isinstance(rule, dict):
        raise ValueError("Missing Wazuh rule")

    level = rule.get("level")

    if type(level) is not int or not 0 <= level <= 15:
        raise ValueError("Invalid Wazuh rule level")

    if level >= 12:
        severity = "critical"
    elif level >= 9:
        severity = "high"
    elif level >= 5:
        severity = "medium"
    else:
        severity = "low"

    timestamp = event.get("timestamp")

    if not isinstance(timestamp, str):
        raise ValueError("Missing timestamp")

    detected_at = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    if detected_at.tzinfo is None:
        raise ValueError("Timestamp requires timezone")

    agent = event.get("agent") or {}

    if not isinstance(agent, dict):
        raise ValueError("Invalid agent")

    mitre = rule.get("mitre") or {}

    if not isinstance(mitre, dict):
        mitre = {}

    result = {
        "source": "wazuh",
        "event_type": "host_security_alert",
        "title": str(rule.get("description", "Wazuh alert"))[:255],
        "severity": severity,
        "rule_id": str(rule.get("id", ""))[:100],
        "agent_id": str(agent.get("id", ""))[:100],
        "hostname": str(agent.get("name", ""))[:255],
        "detected_at": detected_at.astimezone(timezone.utc).isoformat(),
        "mitre": mitre,
        "status": "open",
        "requires_verification": True,
    }

    result["fingerprint"] = hashlib.sha256(
        json.dumps(
            result,
            sort_keys=True
        ).encode("utf-8")
    ).hexdigest()

    return result
