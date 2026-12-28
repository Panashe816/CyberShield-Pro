import pytest

from app.modules.incident_management.lifecycle import (
    validate_transition,
    get_available_transitions,
)

from app.modules.incident_management.classifier import (
    classify_incident,
    INCIDENT_CATEGORIES,
)

from app.modules.incident_management.playbooks import (
    get_playbook,
)


@pytest.mark.parametrize(
    "current,new",
    [
        ("open", "investigating"),
        ("open", "false_positive"),
        ("investigating", "contained"),
        ("investigating", "false_positive"),
        ("contained", "eradicated"),
        ("contained", "investigating"),
        ("eradicated", "recovered"),
        ("eradicated", "investigating"),
        ("recovered", "closed"),
        ("recovered", "investigating"),
    ]
)
def test_valid_transitions(current, new):
    result = validate_transition(current, new)

    assert result["valid"] is True
    assert result["new_status"] == new


@pytest.mark.parametrize(
    "current,new",
    [
        ("open", "closed"),
        ("open", "eradicated"),
        ("investigating", "closed"),
        ("contained", "closed"),
        ("closed", "open"),
        ("false_positive", "investigating"),
        ("unknown", "open"),
        ("open", "unknown"),
    ]
)
def test_invalid_transitions(current, new):
    with pytest.raises(ValueError):
        validate_transition(current, new)


@pytest.mark.parametrize(
    "score,severity,priority",
    [
        (0, "low", "P4"),
        (39, "low", "P4"),
        (40, "medium", "P3"),
        (69, "medium", "P3"),
        (70, "high", "P2"),
        (89, "high", "P2"),
        (90, "critical", "P1"),
        (100, "critical", "P1"),
    ]
)
def test_incident_classification(score, severity, priority):
    result = classify_incident("phishing", score)

    assert result["severity"] == severity
    assert result["priority"] == priority


@pytest.mark.parametrize(
    "score",
    [-1, 101, True, "90", float("nan"), float("inf")]
)
def test_invalid_risk_score(score):
    with pytest.raises(ValueError):
        classify_incident("phishing", score)


def test_invalid_category():
    with pytest.raises(ValueError):
        classify_incident("unknown", 50)


def test_closed_incident_transitions():
    assert get_available_transitions("closed") == []


def test_open_incident_transitions():
    assert "investigating" in get_available_transitions("open")


@pytest.mark.parametrize(
    "category",
    sorted(INCIDENT_CATEGORIES)
)
def test_response_playbooks(category):
    result = get_playbook(category)

    assert result["category"] == category
    assert len(result["steps"]) > 0
    assert result["automatic_execution"] is False


def test_invalid_playbook():
    with pytest.raises(ValueError):
        get_playbook("unknown")


def test_critical_response_target():
    result = classify_incident("malware", 95)

    assert result["recommended_response_hours"] == 1


def test_requires_verification():
    result = classify_incident("phishing", 100)

    assert result["requires_verification"] is True
