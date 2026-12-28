from datetime import datetime, timezone


def analyse_tls_certificate(
    certificate: dict,
    protocol: str,
    hostname_verified: bool,
    now: datetime | None = None
) -> dict:

    now = now or datetime.now(timezone.utc)

    observations = []
    days_remaining = None

    expires = certificate.get("notAfter")

    if expires:
        expiry = datetime.strptime(
            expires,
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        days_remaining = (expiry - now).days

        if expiry <= now:
            observations.append({
                "title": "Expired TLS certificate",
                "severity": "high",
                "component": "TLS certificate",
                "recommendation": "Renew the TLS certificate."
            })

        elif days_remaining <= 30:
            observations.append({
                "title": "TLS certificate expiring soon",
                "severity": "medium",
                "component": "TLS certificate",
                "recommendation": "Schedule certificate renewal."
            })

    else:
        observations.append({
            "title": "Certificate expiry unavailable",
            "severity": "informational",
            "component": "TLS certificate",
            "recommendation": "Verify certificate metadata."
        })

    if protocol in {
        "SSLv2", "SSLv3", "TLSv1", "TLSv1.1"
    }:
        observations.append({
            "title": "Legacy TLS protocol observed",
            "severity": "high",
            "component": protocol,
            "recommendation": "Use TLS 1.2 or TLS 1.3."
        })

    if not hostname_verified:
        observations.append({
            "title": "Certificate hostname not verified",
            "severity": "high",
            "component": "TLS hostname",
            "recommendation": "Verify the certificate identity."
        })

    for observation in observations:
        observation["confirmed_vulnerability"] = False
        observation["source"] = "CyberShield TLS Analyzer"

    return {
        "scanner": "CyberShield TLS Analyzer",
        "protocol": protocol,
        "issuer": certificate.get("issuer"),
        "subject": certificate.get("subject"),
        "days_remaining": days_remaining,
        "hostname_verified": hostname_verified,
        "observations_count": len(observations),
        "security_observations": observations
    }
