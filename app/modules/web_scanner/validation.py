import ipaddress

from app.modules.web_scanner.scanner import validate_target
from app.modules.web_scanner.zap_scanner import validate_zap_target


def validate_scan_request(
    asset_type: str,
    target: str,
    scan_type: str
) -> str:
    """Validate scanner compatibility and local testing scope."""

    asset_type = asset_type.strip().lower()
    scan_type = scan_type.strip().lower()

    if scan_type == "http_headers":
        if asset_type != "web_application":
            raise ValueError(
                "HTTP assessments require a web_application asset"
            )

        from urllib.parse import urlsplit

        validated = validate_zap_target(target)
        parsed = urlsplit(validated)

        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port != 8090
        ):
            raise ValueError(
                "HTTP assessments require the local security laboratory"
            )

        return validated

    if scan_type == "zap":
        if asset_type != "web_application":
            raise ValueError(
                "ZAP scans require a web_application asset"
            )

        return validate_zap_target(target)

    if scan_type == "nmap":
        if asset_type == "web_application":
            raise ValueError(
                "Nmap requires a host or network asset, not a web URL"
            )

        validated = validate_target(target)

        # Restrict initial testing to local loopback.
        if validated.lower() == "localhost":
            return "127.0.0.1"

        try:
            address = ipaddress.ip_address(validated)
        except ValueError:
            raise ValueError(
                "Only local loopback targets are currently permitted"
            )

        if not address.is_loopback:
            raise ValueError(
                "Only local loopback targets are currently permitted"
            )

        if address.version != 4:
            raise ValueError(
                "IPv6 scanning is not yet supported"
            )

        return str(address)

    raise ValueError("Unsupported scan type")

