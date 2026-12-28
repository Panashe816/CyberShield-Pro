import hashlib
import json


def normalize(value) -> str:
    return " ".join(
        str(value or "").strip().lower().split()
    )


def vulnerability_fingerprint(
    asset_id: int,
    scanner: str,
    title: str,
    component: str
) -> str:

    identity = {
        "asset_id": asset_id,
        "scanner": normalize(scanner),
        "title": normalize(title),
        "component": normalize(component)
    }

    serialized = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def deduplicate_findings(
    asset_id: int,
    scanner: str,
    findings: list[dict]
) -> list[dict]:

    seen = set()
    unique = []

    for finding in findings:

        fingerprint = vulnerability_fingerprint(
            asset_id,
            scanner,
            finding.get("title", ""),
            finding.get("component", "")
        )

        if fingerprint in seen:
            continue

        seen.add(fingerprint)

        record = dict(finding)
        record["fingerprint"] = fingerprint

        unique.append(record)

    return unique
