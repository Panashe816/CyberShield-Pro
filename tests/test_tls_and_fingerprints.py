from datetime import datetime, timezone

from app.modules.web_scanner.tls_analyser import (
    analyse_tls_certificate
)

from app.modules.web_scanner.fingerprints import (
    vulnerability_fingerprint,
    deduplicate_findings
)


NOW = datetime(
    2026, 12, 16,
    tzinfo=timezone.utc
)


def test_valid_certificate():
    result = analyse_tls_certificate(
        {"notAfter": "Dec 16 00:00:00 2027 GMT"},
        "TLSv1.3",
        True,
        NOW
    )
    assert result["observations_count"] == 0


def test_expired_certificate():
    result = analyse_tls_certificate(
        {"notAfter": "Dec 15 00:00:00 2026 GMT"},
        "TLSv1.3",
        True,
        NOW
    )
    assert result["observations_count"] == 1


def test_expiring_certificate():
    result = analyse_tls_certificate(
        {"notAfter": "Dec 25 00:00:00 2026 GMT"},
        "TLSv1.3",
        True,
        NOW
    )
    assert result["observations_count"] == 1


def test_legacy_tls():
    result = analyse_tls_certificate(
        {"notAfter": "Dec 16 00:00:00 2027 GMT"},
        "TLSv1.0" if False else "TLSv1",
        True,
        NOW
    )
    assert result["observations_count"] == 1


def test_hostname_not_verified():
    result = analyse_tls_certificate(
        {"notAfter": "Dec 16 00:00:00 2027 GMT"},
        "TLSv1.3",
        False,
        NOW
    )
    assert result["observations_count"] == 1


def test_missing_expiry():
    result = analyse_tls_certificate(
        {},
        "TLSv1.3",
        True,
        NOW
    )
    assert result["observations_count"] == 1


def test_fingerprint_deterministic():
    first = vulnerability_fingerprint(
        1, "http_headers", "Missing CSP", "csp"
    )
    second = vulnerability_fingerprint(
        1, "http_headers", "Missing CSP", "csp"
    )
    assert first == second
    assert len(first) == 64


def test_fingerprint_normalization():
    first = vulnerability_fingerprint(
        1, "HTTP_HEADERS", "Missing CSP", "CSP"
    )
    second = vulnerability_fingerprint(
        1, "http_headers", " missing csp ", "csp"
    )
    assert first == second


def test_different_assets():
    first = vulnerability_fingerprint(
        1, "http_headers", "Missing CSP", "csp"
    )
    second = vulnerability_fingerprint(
        2, "http_headers", "Missing CSP", "csp"
    )
    assert first != second


def test_different_components():
    first = vulnerability_fingerprint(
        1, "scanner", "Finding", "component_a"
    )
    second = vulnerability_fingerprint(
        1, "scanner", "Finding", "component_b"
    )
    assert first != second


def test_duplicate_findings():
    findings = [
        {"title": "Missing CSP", "component": "csp"},
        {"title": "Missing CSP", "component": "csp"},
        {"title": "Missing CSP", "component": "csp"}
    ]

    result = deduplicate_findings(
        1, "http_headers", findings
    )

    assert len(result) == 1
    assert "fingerprint" in result[0]


def test_unique_findings_preserved():
    findings = [
        {"title": "Missing CSP", "component": "csp"},
        {"title": "Missing HSTS", "component": "hsts"}
    ]

    result = deduplicate_findings(
        1, "http_headers", findings
    )

    assert len(result) == 2


def test_empty_findings():
    assert deduplicate_findings(
        1, "http_headers", []
    ) == []
