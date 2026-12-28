import json

import pytest

from app.modules.network_ids.suricata_ingestor import (
    parse_suricata_event,
    ingest_eve_json,
)


def sample_event():
    return {
        "timestamp": "2026-12-16T12:11:14.500106+0200",
        "event_type": "alert",
        "flow_id": 123456,
        "src_ip": "127.0.0.1",
        "dest_ip": "127.0.0.1",
        "proto": "ICMP",
        "alert": {
            "signature_id": 1000001,
            "signature": "CyberShield LAB ICMP Echo Request",
            "severity": 3,
        },
    }


def test_valid_alert():
    result = parse_suricata_event(sample_event())
    assert result["protocol"] == "ICMP"
    assert result["severity"] == "low"
    assert result["status"] == "open"


@pytest.mark.parametrize(
    "number,expected",
    [(1, "high"), (2, "medium"), (3, "low")]
)
def test_severity_mapping(number, expected):
    event = sample_event()
    event["alert"]["severity"] = number

    assert parse_suricata_event(event)["severity"] == expected


def test_fingerprint_length():
    result = parse_suricata_event(sample_event())
    assert len(result["fingerprint"]) == 64


def test_fingerprint_consistency():
    first = parse_suricata_event(sample_event())
    second = parse_suricata_event(sample_event())

    assert first["fingerprint"] == second["fingerprint"]


def test_duplicate_detection():
    line = json.dumps(sample_event())

    result = ingest_eve_json(line + "\n" + line)

    assert result["statistics"]["accepted"] == 1
    assert result["statistics"]["duplicates"] == 1


def test_different_timestamps():
    first = sample_event()
    second = sample_event()

    second["timestamp"] = "2026-12-16T12:11:15+0200"

    result = ingest_eve_json(
        json.dumps(first) + "\n" + json.dumps(second)
    )

    assert result["statistics"]["accepted"] == 2


def test_non_alert_event():
    result = ingest_eve_json(
        json.dumps({"event_type": "stats"})
    )

    assert result["statistics"]["ignored"] == 1


def test_invalid_json():
    result = ingest_eve_json("not-json")
    assert result["statistics"]["invalid"] == 1


def test_invalid_ip():
    event = sample_event()
    event["src_ip"] = "999.999.999.999"

    with pytest.raises(ValueError):
        parse_suricata_event(event)


def test_invalid_timestamp():
    event = sample_event()
    event["timestamp"] = "invalid"

    with pytest.raises(ValueError):
        parse_suricata_event(event)


def test_missing_timezone():
    event = sample_event()
    event["timestamp"] = "2026-12-16T12:11:14"

    with pytest.raises(ValueError):
        parse_suricata_event(event)


def test_missing_alert():
    event = sample_event()
    del event["alert"]

    with pytest.raises(ValueError):
        parse_suricata_event(event)


def test_invalid_severity():
    event = sample_event()
    event["alert"]["severity"] = 99

    with pytest.raises(ValueError):
        parse_suricata_event(event)


def test_invalid_signature():
    event = sample_event()
    event["alert"]["signature"] = ""

    with pytest.raises(ValueError):
        parse_suricata_event(event)


def test_empty_input():
    result = ingest_eve_json("")
    assert result["statistics"]["accepted"] == 0


def test_oversized_input():
    with pytest.raises(ValueError):
        ingest_eve_json("x" * (5 * 1024 * 1024 + 1))


def test_payload_not_retained():
    event = sample_event()
    event["payload"] = "sensitive-test-payload"

    result = parse_suricata_event(event)

    assert "payload" not in result
    assert "sensitive-test-payload" not in str(result)


def test_timestamp_normalized_to_utc():
    result = parse_suricata_event(sample_event())

    assert result["detected_at"].hour == 10
