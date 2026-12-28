from collections import defaultdict

from app.modules.threat_intelligence.normalizer import (
    normalize_indicator,
)

from app.modules.risk_engine.scorer import (
    calculate_risk,
    SEVERITY_SCORES,
    validate_score,
)


ALLOWED_SOURCES = {
    "vulnerability",
    "phishing",
    "suricata",
    "wazuh",
    "threat_intelligence",
}


def correlate_events(events):
    if not isinstance(events, list):
        raise ValueError("Events must be a list")

    if len(events) > 5000:
        raise ValueError("Maximum 5000 events per assessment")

    groups = defaultdict(list)
    seen = set()
    invalid = 0

    for event in events:
        try:
            if not isinstance(event, dict):
                raise ValueError("Invalid event")

            source = event.get("source")

            if source not in ALLOWED_SOURCES:
                raise ValueError("Invalid event source")

            event_id = event.get("event_id")

            if not isinstance(event_id, (str, int)):
                raise ValueError("Missing event identifier")

            indicator = normalize_indicator(
                event.get("indicator_type"),
                event.get("indicator_value")
            )

            severity = event.get("severity", "medium")

            if severity not in SEVERITY_SCORES:
                raise ValueError("Invalid severity")

            confidence = validate_score(
                event.get("confidence", 50)
            )

            key = (
                indicator["indicator_type"],
                indicator["indicator_value"],
            )

            unique_key = (source, str(event_id), key)

            if unique_key in seen:
                continue

            seen.add(unique_key)

            groups[key].append({
                "source": source,
                "event_id": str(event_id),
                "severity": severity,
                "confidence": confidence,
            })

        except (ValueError, TypeError):
            invalid += 1

    correlations = []

    for key, evidence in groups.items():
        sources = sorted({
            item["source"]
            for item in evidence
        })

        if len(sources) < 2:
            continue

        severity = max(
            (item["severity"] for item in evidence),
            key=lambda value: SEVERITY_SCORES[value]
        )

        confidence = max(
            item["confidence"]
            for item in evidence
        )

        corroboration = min(
            100,
            (len(sources) - 1) * 25
        )

        assessment = calculate_risk(
            severity=severity,
            confidence=confidence,
            corroboration=corroboration,
        )

        correlations.append({
            "indicator_type": key[0],
            "indicator_value": key[1],
            "sources": sources,
            "source_count": len(sources),
            "evidence_count": len(evidence),
            "evidence": evidence,
            "assessment": assessment,
            "confirmed_incident": False,
            "requires_verification": True,
        })

    correlations.sort(
        key=lambda item: item["assessment"]["risk_score"],
        reverse=True
    )

    return {
        "total_events": len(events),
        "invalid_events": invalid,
        "correlation_count": len(correlations),
        "correlations": correlations,
    }
