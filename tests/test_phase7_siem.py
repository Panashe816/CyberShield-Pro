import json

import pytest

from app.modules.siem.wazuh_normalizer import (
    normalize_wazuh_event,
)

from app.modules.threat_intelligence.stix_importer import (
    import_stix_bundle,
)


def wazuh_event(level=10):
    return {
        "timestamp": "2026-12-28T12:00:00+0200",
        "rule": {
            "id": "100001",
            "level": level,
            "description": "Laboratory security alert",
        },
        "agent": {
            "id": "001",
            "name": "lab-host",
        },
    }


@pytest.mark.parametrize(
    "level,expected",
    [
        (0, "low"),
        (4, "low"),
        (5, "medium"),
        (8, "medium"),
        (9, "high"),
        (11, "high"),
        (12, "critical"),
        (15, "critical"),
    ]
)
def test_wazuh_severity(level, expected):
    result = normalize_wazuh_event(wazuh_event(level))

    assert result["severity"] == expected


def test_wazuh_fingerprint():
    first = normalize_wazuh_event(wazuh_event())
    second = normalize_wazuh_event(wazuh_event())

    assert first["fingerprint"] == second["fingerprint"]
    assert len(first["fingerprint"]) == 64


def test_wazuh_timestamp():
    result = normalize_wazuh_event(wazuh_event())

    assert result["detected_at"].startswith(
        "2026-12-28T10:00:00"
    )


@pytest.mark.parametrize("level", [-1, 16, True, "10"])
def test_invalid_wazuh_level(level):
    with pytest.raises(ValueError):
        normalize_wazuh_event(wazuh_event(level))


def test_missing_wazuh_rule():
    with pytest.raises(ValueError):
        normalize_wazuh_event({})


def stix_bundle(pattern):
    return json.dumps({
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "pattern_type": "stix",
                "pattern": pattern,
                "confidence": 85,
            }
        ]
    })


@pytest.mark.parametrize(
    "pattern,kind,expected",
    [
        (
            "[ipv4-addr:value = '192.0.2.10']",
            "ipv4",
            "192.0.2.10"
        ),
        (
            "[domain-name:value = 'EXAMPLE.COM']",
            "domain",
            "example.com"
        ),
        (
            "[ipv6-addr:value = '2001:db8::1']",
            "ipv6",
            "2001:db8::1"
        ),
        (
            "[url:value = 'https://example.com']",
            "url",
            "https://example.com/"
        ),
    ]
)
def test_stix_import(pattern, kind, expected):
    result = import_stix_bundle(stix_bundle(pattern))

    assert result["accepted"] == 1
    assert result["indicators"][0]["indicator_type"] == kind
    assert result["indicators"][0]["indicator_value"] == expected


def test_invalid_stix_indicator():
    result = import_stix_bundle(
        stix_bundle("[ipv4-addr:value = 'invalid']")
    )

    assert result["invalid"] == 1


def test_unsupported_stix_pattern():
    result = import_stix_bundle(
        stix_bundle("[unknown:value = 'example']")
    )

    assert result["ignored"] == 1


def test_invalid_stix_bundle():
    with pytest.raises(ValueError):
        import_stix_bundle('{"type": "invalid"}')


def test_revoked_stix_indicator():
    result = import_stix_bundle(json.dumps({
        "type": "bundle",
        "objects": [{
            "type": "indicator",
            "revoked": True,
            "pattern_type": "stix",
            "pattern": "[domain-name:value = 'example.com']"
        }]
    }))

    assert result["accepted"] == 0
    assert result["ignored"] == 1
