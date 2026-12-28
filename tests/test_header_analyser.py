from fastapi.testclient import TestClient

from lab.web_target.main import app
from app.modules.web_scanner.header_analyser import (
    analyse_security_headers
)

client = TestClient(app)


def test_missing_headers():
    result = analyse_security_headers({})
    assert result["observations_count"] == 4


def test_secure_lab_page():
    response = client.get("/secure")
    result = analyse_security_headers(response.headers)
    assert result["observations_count"] == 0


def test_normal_lab_page():
    response = client.get("/")
    result = analyse_security_headers(response.headers)
    assert result["observations_count"] == 4


def test_case_insensitive_headers():
    result = analyse_security_headers({
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'",
        "Referrer-Policy": "no-referrer"
    })
    assert result["observations_count"] == 0


def test_https_requires_hsts():
    result = analyse_security_headers({}, https=True)
    assert result["observations_count"] == 5


def test_http_does_not_require_hsts():
    result = analyse_security_headers({}, https=False)
    assert result["observations_count"] == 4


def test_csp_frame_ancestors():
    result = analyse_security_headers({
        "Content-Security-Policy": "frame-ancestors 'none'"
    })
    components = [
        item["component"]
        for item in result["security_observations"]
    ]
    assert "x-frame-options" not in components


def test_observations_require_verification():
    result = analyse_security_headers({})
    assert all(
        item["confirmed_vulnerability"] is False
        for item in result["security_observations"]
    )
