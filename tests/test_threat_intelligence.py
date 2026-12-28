import pytest

from app.modules.threat_intelligence.normalizer import (
    normalize_indicator,
)
from app.modules.threat_intelligence.matcher import (
    match_indicator,
)
from app.modules.threat_intelligence.confidence import (
    classify_confidence,
)

@pytest.mark.parametrize(
    "kind,value,expected",
    [
        ("ipv4", "192.0.2.10", "192.0.2.10"),
        ("ipv6", "2001:0db8::1", "2001:db8::1"),
        ("domain", "EXAMPLE.COM.", "example.com"),
        ("domain", " Example.com ", "example.com"),
        ("url", "HTTPS://EXAMPLE.COM", "https://example.com/"),
        ("url", "http://example.com:80", "http://example.com/"),
        ("url", "https://example.com:443/a", "https://example.com/a"),
        ("url", "https://example.com:8443", "https://example.com:8443/"),
        ("url", "https://example.com/#test", "https://example.com/"),
        ("md5", "A" * 32, "a" * 32),
        ("sha1", "B" * 40, "b" * 40),
        ("sha256", "C" * 64, "c" * 64),
        ("cve", "cve-2024-12345", "CVE-2024-12345"),
        ("email", "Test@EXAMPLE.COM", "Test@example.com"),
    ]
)
def test_normalization(kind, value, expected):
    result = normalize_indicator(kind, value)
    assert result["indicator_value"] == expected

@pytest.mark.parametrize(
    "kind,value",
    [
        ("ipv4", "999.999.999.999"),
        ("ipv4", "::1"),
        ("ipv6", "127.0.0.1"),
        ("domain", "-example.com"),
        ("domain", "example..com"),
        ("domain", "example com"),
        ("url", "ftp://example.com"),
        ("url", "https://user:password@example.com"),
        ("url", "https://example.com:99999"),
        ("md5", "abc"),
        ("sha1", "abc"),
        ("sha256", "z" * 64),
        ("cve", "CVE-invalid"),
        ("email", "invalid-email"),
        ("unknown", "example.com"),
        ("domain", ""),
    ]
)
def test_invalid_indicators(kind, value):
    with pytest.raises(ValueError):
        normalize_indicator(kind, value)

def sample_records():
    return [
        {
            "indicator_type": "domain",
            "indicator_value": "example.com",
            "source": "local-test-feed",
            "confidence": 85,
            "is_active": True,
        }
    ]

def test_exact_match():
    result = match_indicator(
        "domain",
        "EXAMPLE.COM",
        sample_records()
    )

    assert result["matched"] is True
    assert result["match_count"] == 1

def test_no_match():
    result = match_indicator(
        "domain",
        "example.org",
        sample_records()
    )

    assert result["matched"] is False

def test_no_automatic_threat_confirmation():
    result = match_indicator(
        "domain",
        "example.com",
        sample_records()
    )

    assert result["confirmed_threat"] is False

def test_inactive_indicator():
    records = sample_records()
    records[0]["is_active"] = False

    result = match_indicator(
        "domain",
        "example.com",
        records
    )

    assert result["matched"] is False

def test_invalid_record_ignored():
    result = match_indicator(
        "domain",
        "example.com",
        [{"indicator_type": "invalid"}]
    )

    assert result["matched"] is False

@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "low"),
        (39, "low"),
        (40, "medium"),
        (69, "medium"),
        (70, "high"),
        (89, "high"),
        (90, "very_high"),
        (100, "very_high"),
    ]
)
def test_confidence(score, expected):
    assert (
        classify_confidence(score)["confidence_level"]
        == expected
    )

@pytest.mark.parametrize(
    "score",
    [-1, 101, True, "90", float("nan"), float("inf")]
)
def test_invalid_confidence(score):
    with pytest.raises(ValueError):
        classify_confidence(score)
