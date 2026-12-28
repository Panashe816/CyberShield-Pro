import pytest

from app.modules.risk_engine.scorer import calculate_risk
from app.modules.correlation.engine import correlate_events
from app.tasks.risk_tasks import calculate_risk_task


def test_maximum_risk():
    result = calculate_risk(
        "critical", 100, "critical", 100, 100
    )

    assert result["risk_score"] == 100
    assert result["priority"] == "P1"


def test_low_risk():
    result = calculate_risk(
        "low", 10, "low", 0, 0
    )

    assert result["priority"] == "P4"


def test_medium_risk():
    result = calculate_risk(
        "medium", 50, "medium", 50, 0
    )

    assert result["priority"] == "P3"


def test_high_risk():
    result = calculate_risk(
        "high", 90, "high", 80, 50
    )

    assert result["priority"] == "P2"


def test_risk_score_calculation():
    result = calculate_risk(
        "critical", 95, "critical", 90, 75
    )

    assert result["risk_score"] == 95.5


@pytest.mark.parametrize(
    "value",
    [-1, 101, True, "50", float("nan"), float("inf")]
)
def test_invalid_confidence(value):
    with pytest.raises(ValueError):
        calculate_risk("high", confidence=value)


def test_invalid_severity():
    with pytest.raises(ValueError):
        calculate_risk("unknown")


def test_invalid_criticality():
    with pytest.raises(ValueError):
        calculate_risk(
            "high",
            asset_criticality="unknown"
        )


def event(source, event_id, value="example.com"):
    return {
        "source": source,
        "event_id": event_id,
        "indicator_type": "domain",
        "indicator_value": value,
        "severity": "high",
        "confidence": 80,
    }


def test_cross_source_correlation():
    result = correlate_events([
        event("phishing", 1),
        event("threat_intelligence", 2),
    ])

    assert result["correlation_count"] == 1

    correlation = result["correlations"][0]

    assert correlation["source_count"] == 2
    assert correlation["evidence_count"] == 2


def test_single_source_not_correlated():
    result = correlate_events([
        event("phishing", 1),
        event("phishing", 2),
    ])

    assert result["correlation_count"] == 0


def test_duplicate_events():
    result = correlate_events([
        event("phishing", 1),
        event("phishing", 1),
        event("threat_intelligence", 2),
    ])

    assert result["correlations"][0]["evidence_count"] == 2


def test_normalized_correlation():
    result = correlate_events([
        event("phishing", 1, "EXAMPLE.COM"),
        event("threat_intelligence", 2, "example.com"),
    ])

    assert result["correlation_count"] == 1


def test_unrelated_indicators():
    result = correlate_events([
        event("phishing", 1, "example.com"),
        event("threat_intelligence", 2, "example.org"),
    ])

    assert result["correlation_count"] == 0


def test_invalid_event():
    result = correlate_events([{}])

    assert result["invalid_events"] == 1


def test_no_automatic_incident_confirmation():
    result = correlate_events([
        event("phishing", 1),
        event("threat_intelligence", 2),
    ])

    assert (
        result["correlations"][0]["confirmed_incident"]
        is False
    )


def test_corroboration_increases_risk():
    first = calculate_risk(
        "high",
        corroboration=0
    )

    second = calculate_risk(
        "high",
        corroboration=100
    )

    assert second["risk_score"] > first["risk_score"]


def test_empty_correlation():
    result = correlate_events([])

    assert result["correlation_count"] == 0


def test_celery_task_logic():
    result = calculate_risk_task.run({
        "severity": "critical",
        "confidence": 100,
        "asset_criticality": "critical",
        "exposure": 100,
        "corroboration": 100,
    })

    assert result["risk_score"] == 100
