import math


INCIDENT_CATEGORIES = {
    "phishing",
    "malware",
    "network_intrusion",
    "data_breach",
    "unauthorized_access",
    "vulnerability_exploitation",
    "denial_of_service",
    "insider_threat",
    "policy_violation",
    "other",
}


def classify_incident(category, risk_score):
    if category not in INCIDENT_CATEGORIES:
        raise ValueError("Unsupported incident category")

    if isinstance(risk_score, bool):
        raise ValueError("Invalid risk score")

    if not isinstance(risk_score, (int, float)):
        raise ValueError("Risk score must be numeric")

    if not math.isfinite(risk_score):
        raise ValueError("Risk score must be finite")

    if not 0 <= risk_score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    if risk_score >= 90:
        severity = "critical"
        priority = "P1"
        response_hours = 1

    elif risk_score >= 70:
        severity = "high"
        priority = "P2"
        response_hours = 4

    elif risk_score >= 40:
        severity = "medium"
        priority = "P3"
        response_hours = 24

    else:
        severity = "low"
        priority = "P4"
        response_hours = 72

    return {
        "category": category,
        "risk_score": float(risk_score),
        "severity": severity,
        "priority": priority,
        "recommended_response_hours": response_hours,
        "requires_verification": True,
    }
