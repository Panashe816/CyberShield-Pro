import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

SUPPORTED_TYPES = {
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
    "cve",
    "email",
}

def normalize_domain(value):
    value = value.rstrip(".").lower()

    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain") from exc

    if len(value) > 253:
        raise ValueError("Domain too long")

    labels = value.split(".")

    if len(labels) < 2:
        raise ValueError("Invalid domain")

    for label in labels:
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label
        ):
            raise ValueError("Invalid domain label")

    return value

def normalize_url(value):
    if "\\" in value:
        raise ValueError("Invalid URL")

    parsed = urlsplit(value)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Unsupported URL scheme")

    if not parsed.hostname:
        raise ValueError("Missing URL hostname")

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not permitted")

    try:
        address = ipaddress.ip_address(parsed.hostname)
        host = str(address)

        if address.version == 6:
            host = f"[{host}]"

    except ValueError:
        host = normalize_domain(parsed.hostname)

    port = parsed.port
    scheme = parsed.scheme.lower()

    if port == 0:
        raise ValueError("Invalid port")

    default_port = (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    )

    if port is not None and not default_port:
        host = f"{host}:{port}"

    return urlunsplit((
        scheme,
        host,
        parsed.path or "/",
        parsed.query,
        ""
    ))

def normalize_indicator(indicator_type, value):
    if not isinstance(indicator_type, str):
        raise ValueError("Invalid indicator type")

    if not isinstance(value, str):
        raise ValueError("Indicator must be text")

    indicator_type = indicator_type.strip().lower()
    value = value.strip()

    if indicator_type not in SUPPORTED_TYPES:
        raise ValueError("Unsupported indicator type")

    if not value or len(value) > 500:
        raise ValueError("Invalid indicator length")

    if any(
        character.isspace() or ord(character) < 32
        or ord(character) == 127
        for character in value
    ):
        raise ValueError("Invalid indicator characters")

    if indicator_type in {"ipv4", "ipv6"}:
        if "%" in value:
            raise ValueError("Scoped IP addresses not supported")

        address = ipaddress.ip_address(value)

        expected_version = 4 if indicator_type == "ipv4" else 6

        if address.version != expected_version:
            raise ValueError("Incorrect IP version")

        normalized = str(address)

    elif indicator_type == "domain":
        normalized = normalize_domain(value)

    elif indicator_type == "url":
        normalized = normalize_url(value)

    elif indicator_type in {"md5", "sha1", "sha256"}:
        lengths = {
            "md5": 32,
            "sha1": 40,
            "sha256": 64,
        }

        length = lengths[indicator_type]

        if not re.fullmatch(
            rf"[a-fA-F0-9]{{{length}}}",
            value
        ):
            raise ValueError("Invalid hash")

        normalized = value.lower()

    elif indicator_type == "cve":
        normalized = value.upper()

        if not re.fullmatch(
            r"CVE-\d{4}-\d{4,}",
            normalized
        ):
            raise ValueError("Invalid CVE identifier")

    elif indicator_type == "email":
        if value.count("@") != 1:
            raise ValueError("Invalid email")

        local, domain = value.rsplit("@", 1)

        if not local or len(local) > 64:
            raise ValueError("Invalid email local part")

        if not re.fullmatch(
            r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+",
            local
        ):
            raise ValueError("Unsupported email format")

        if local.startswith(".") or local.endswith(".") or ".." in local:
            raise ValueError("Invalid email local part")

        normalized = local + "@" + normalize_domain(domain)

    if len(normalized) > 500:
        raise ValueError("Normalized indicator too long")

    return {
        "indicator_type": indicator_type,
        "indicator_value": normalized,
    }
