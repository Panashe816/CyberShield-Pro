import ipaddress
from urllib.parse import urlsplit, urlunsplit


def validate_local_web_target(target: str) -> str:
    """Validate a local development web application URL."""

    if not isinstance(target, str):
        raise ValueError("Target must be a string")

    if not target or len(target) > 2048:
        raise ValueError("Invalid target length")

    if any(
        character.isspace() or ord(character) < 32
        or ord(character) == 127
        for character in target
    ):
        raise ValueError("Whitespace and control characters are not allowed")

    if "\\" in target:
        raise ValueError("Backslashes are not allowed")

    try:
        parsed = urlsplit(target)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Malformed target URL") from exc

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported")

    if not hostname:
        raise ValueError("Target hostname is required")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not permitted")

    if parsed.fragment:
        raise ValueError("URL fragments are not permitted")

    if hostname.lower() == "localhost":
        hostname = "127.0.0.1"

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError as exc:
        raise ValueError(
            "Only localhost and literal loopback addresses are permitted"
        ) from exc

    if not address.is_loopback:
        raise ValueError("Target is outside the local development scope")

    if address.version != 4:
        raise ValueError("IPv6 web assessments are not yet supported")

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid target port")

    effective_port = port or (
        443 if parsed.scheme == "https" else 80
    )

    if effective_port == 8081:
        raise ValueError("The ZAP management API is not a scan target")

    authority = str(address)

    if port is not None:
        authority = f"{authority}:{port}"

    return urlunsplit((
        parsed.scheme,
        authority,
        parsed.path or "/",
        parsed.query,
        ""
    ))


def get_origin(target: str) -> tuple:
    """Return the normalized scheme, hostname and port."""

    validated = validate_local_web_target(target)
    parsed = urlsplit(validated)

    return (
        parsed.scheme,
        parsed.hostname,
        parsed.port or (
            443 if parsed.scheme == "https" else 80
        )
    )


def is_same_origin(target: str, candidate: str) -> bool:
    """Check whether two URLs belong to the same origin."""

    try:
        return get_origin(target) == get_origin(candidate)
    except ValueError:
        return False
