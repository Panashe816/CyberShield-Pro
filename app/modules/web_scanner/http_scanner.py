import http.client
from urllib.parse import urlsplit

from app.modules.web_scanner.scope import validate_local_web_target
from app.modules.web_scanner.header_analyser import analyse_security_headers


def run_http_header_scan(target: str, timeout: int = 10) -> dict:
    target = validate_local_web_target(target)
    parsed = urlsplit(target)

    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port != 8090
    ):
        raise ValueError(
            "HTTP assessments currently require the local security laboratory"
        )

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    connection = http.client.HTTPConnection(
        "127.0.0.1",
        8090,
        timeout=timeout
    )

    try:
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": "CyberShield-Local-Assessment/1.0",
                "Connection": "close"
            }
        )

        response = connection.getresponse()

        if 300 <= response.status < 400:
            raise RuntimeError(
                "Redirect response blocked by assessment policy"
            )

        headers = dict(response.getheaders())

        result = analyse_security_headers(
            headers,
            https=False
        )

        result.update({
            "target": target,
            "status": "completed",
            "http_status": response.status,
            "scan_mode": "http_headers"
        })

        return result

    finally:
        connection.close()
