from app.modules.threat_intelligence.normalizer import (
    normalize_indicator,
)

def match_indicator(indicator_type, value, records):
    candidate = normalize_indicator(
        indicator_type,
        value
    )

    matches = []

    for record in records:
        if not isinstance(record, dict):
            continue

        if record.get("is_active") is False:
            continue

        try:
            known = normalize_indicator(
                record.get("indicator_type"),
                record.get("indicator_value")
            )
        except ValueError:
            continue

        if candidate != known:
            continue

        matches.append({
            "indicator_type": known["indicator_type"],
            "indicator_value": known["indicator_value"],
            "source": record.get("source"),
            "confidence": record.get("confidence"),
            "match_type": "exact",
            "requires_verification": True,
        })

    return {
        "indicator": candidate,
        "matched": bool(matches),
        "match_count": len(matches),
        "matches": matches,
        "confirmed_threat": False,
    }
