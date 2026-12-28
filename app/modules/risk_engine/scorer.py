import math


SEVERITY_SCORES = {
    "critical": 100,
    "high": 80,
    "medium": 50,
    "low": 20,
    "informational": 5,
    "none": 0,
}

CRITICALITY_SCORES = {
    "critical": 100,
    "high": 75,
    "medium": 50,
    "low": 25,
}


def validate_score(value):
    if isinstance(value, bool):
        raise ValueError("Invalid score")

    if not isinstance(value, (int, float)):
        raise ValueError("Score must be numeric")

    if not math.isfinite(value) or not 0 <= value <= 100:
        raise ValueError("Score must be between 0 and 100")

    return float(value)


def calculate_risk(
    severity,
    confidence=50,
    asset_criticality="medium",
    exposure=50,
    corroboration=0,
):
    if severity not in SEVERITY_SCORES:
        raise ValueError("Invalid severity")

    if asset_criticality not in CRITICALITY_SCORES:
        raise ValueError("Invalid asset criticality")

    factors = {
        "severity": SEVERITY_SCORES[severity],
        "confidence": validate_score(confidence),
        "asset_criticality": CRITICALITY_SCORES[asset_criticality],
        "exposure": validate_score(exposure),
        "corroboration": validate_score(corroboration),
    }

    weights = {
        "severity": 0.40,
        "confidence": 0.20,
        "asset_criticality": 0.20,
        "exposure": 0.10,
        "corroboration": 0.10,
    }

    score = round(sum(
        factors[key] * weights[key]
        for key in weights
    ), 2)

    if score >= 90:
        priority = "P1"
        risk_level = "critical"
        remediation_days = 1

    elif score >= 70:
        priority = "P2"
        risk_level = "high"
        remediation_days = 7

    elif score >= 40:
        priority = "P3"
        risk_level = "medium"
        remediation_days = 30

    else:
        priority = "P4"
        risk_level = "low"
        remediation_days = 90

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "priority": priority,
        "recommended_remediation_days": remediation_days,
        "factors": factors,
        "weights": weights,
        "requires_verification": True,
        "scoring_version": "1.0",
    }
