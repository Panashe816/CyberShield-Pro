import ipaddress
import re

from urllib.parse import urlsplit

from app.modules.phishing_analyser.risk_engine import (
    calculate_phishing_risk
)


SUSPICIOUS_TERMS = {
    "login",
    "verify",
    "password",
    "wallet",
    "urgent",
    "account",
    "secure",
    "update",
    "confirm",
    "suspended"
}


def analyse_url(url: str) -> dict:

    if not isinstance(url, str):
        raise ValueError("URL must be text")

    if not url or len(url) > 4096:
        raise ValueError("Invalid URL length")

    if any(
        char.isspace() or ord(char) < 32
        for char in url
    ):
        raise ValueError("Invalid URL characters")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Malformed URL") from exc

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not hostname:
        raise ValueError("URL hostname is required")

    indicators = []

    def add(code, description, weight):
        indicators.append({
            "code": code,
            "description": description,
            "weight": weight
        })

    if parsed.scheme == "http":
        add(
            "unencrypted_http",
            "URL does not use HTTPS",
            10
        )

    try:
        ipaddress.ip_address(hostname)

        add(
            "literal_ip",
            "URL uses an IP address instead of a domain",
            20
        )

    except ValueError:
        pass

    if parsed.username is not None or parsed.password is not None:
        add(
            "embedded_credentials",
            "URL contains embedded user information",
            30
        )

    if "xn--" in hostname or not hostname.isascii():
        add(
            "internationalized_domain",
            "Internationalized domain requires identity verification",
            10
        )

    if len(hostname.split(".")) > 4:
        add(
            "multiple_subdomains",
            "URL contains multiple domain labels",
            10
        )

    if len(url) > 150:
        add(
            "long_url",
            "URL is unusually long",
            5
        )

    if len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 3:
        add(
            "encoded_url",
            "URL contains multiple encoded characters",
            10
        )

    searchable = (
        hostname + " " + parsed.path
    ).lower()

    matched = sorted({
        term for term in SUSPICIOUS_TERMS
        if term in searchable
    })

    if matched:
        add(
            "sensitive_terms",
            "Sensitive terms detected: " + ", ".join(matched),
            min(15, len(matched) * 5)
        )

    if port is not None and port not in {80, 443}:
        add(
            "nonstandard_port",
            "URL uses a nonstandard web port",
            5
        )

    result = calculate_phishing_risk(indicators)

    result.update({
        "analysis_type": "url",
        "hostname": hostname,
        "scheme": parsed.scheme,
        "network_requests_made": False
    })

    return result
