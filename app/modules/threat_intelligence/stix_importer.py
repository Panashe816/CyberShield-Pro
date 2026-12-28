import json
import re

from app.modules.threat_intelligence.normalizer import (
    normalize_indicator,
)


PATTERN_TYPES = {
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "domain-name:value": "domain",
    "url:value": "url",
    "email-addr:value": "email",
    "file:hashes.'MD5'": "md5",
    "file:hashes.'SHA-1'": "sha1",
    "file:hashes.'SHA-256'": "sha256",
}


def import_stix_bundle(raw_text):
    if len(raw_text.encode("utf-8")) > 5 * 1024 * 1024:
        raise ValueError("STIX bundle exceeds 5 MB")

    bundle = json.loads(raw_text)

    if not isinstance(bundle, dict):
        raise ValueError("Invalid STIX bundle")

    if bundle.get("type") != "bundle":
        raise ValueError("Expected a STIX bundle")

    objects = bundle.get("objects", [])

    if not isinstance(objects, list) or len(objects) > 10000:
        raise ValueError("Invalid STIX objects")

    indicators = []
    ignored = 0
    invalid = 0

    for item in objects:
        if not isinstance(item, dict):
            invalid += 1
            continue

        if item.get("type") != "indicator":
            ignored += 1
            continue

        if item.get("revoked") is True:
            ignored += 1
            continue

        if item.get("pattern_type") != "stix":
            ignored += 1
            continue

        pattern = item.get("pattern", "")

        if not isinstance(pattern, str):
            invalid += 1
            continue

        match = re.fullmatch(
            r"\[\s*(.+?)\s*=\s*'([^'\\]+)'\s*\]",
            pattern
        )

        if not match:
            ignored += 1
            continue

        field, value = match.groups()
        indicator_type = PATTERN_TYPES.get(field)

        if indicator_type is None:
            ignored += 1
            continue

        try:
            result = normalize_indicator(
                indicator_type,
                value
            )
        except ValueError:
            invalid += 1
            continue

        confidence = item.get("confidence")

        if confidence is not None:
            if type(confidence) is not int or not 0 <= confidence <= 100:
                invalid += 1
                continue

        indicators.append({
            **result,
            "source": "STIX",
            "stix_id": item.get("id"),
            "confidence": confidence,
            "valid_from": item.get("valid_from"),
            "valid_until": item.get("valid_until"),
            "requires_verification": True,
        })

    return {
        "indicators": indicators,
        "accepted": len(indicators),
        "ignored": ignored,
        "invalid": invalid,
    }
