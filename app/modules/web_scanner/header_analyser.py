from collections.abc import Mapping


HEADER_RULES = {
    "x-content-type-options": {
        "title": "Missing X-Content-Type-Options",
        "severity": "low",
        "recommendation": "Set X-Content-Type-Options to nosniff."
    },
    "x-frame-options": {
        "title": "Missing X-Frame-Options",
        "severity": "low",
        "recommendation": "Use DENY, SAMEORIGIN or an appropriate CSP frame-ancestors policy."
    },
    "content-security-policy": {
        "title": "Missing Content Security Policy",
        "severity": "low",
        "recommendation": "Configure a Content Security Policy appropriate for the application."
    },
    "referrer-policy": {
        "title": "Missing Referrer Policy",
        "severity": "informational",
        "recommendation": "Configure an appropriate Referrer-Policy."
    }
}


def analyse_security_headers(
    headers: Mapping[str, str],
    https: bool = False
) -> dict:

    normalized = {
        str(key).lower(): str(value).strip()
        for key, value in headers.items()
    }

    observations = []

    rules = dict(HEADER_RULES)

    if https:
        rules["strict-transport-security"] = {
            "title": "Missing Strict Transport Security",
            "severity": "low",
            "recommendation": "Configure HSTS after verifying HTTPS readiness."
        }

    for header, rule in rules.items():

        if normalized.get(header):
            continue

        if header == "x-frame-options":
            csp = normalized.get("content-security-policy", "")
            directives = [
                item.strip().split()
                for item in csp.split(";")
            ]

            if any(
                directive
                and directive[0].lower() == "frame-ancestors"
                and len(directive) > 1
                for directive in directives
            ):
                continue

        observations.append({
            "title": rule["title"],
            "severity": rule["severity"],
            "description": f"Expected HTTP header {header} is absent.",
            "recommendation": rule["recommendation"],
            "component": header,
            "source": "CyberShield HTTP Header Analyzer",
            "confirmed_vulnerability": False
        })

    return {
        "scanner": "CyberShield HTTP Header Analyzer",
        "headers_checked": len(rules),
        "observations_count": len(observations),
        "security_observations": observations
    }
