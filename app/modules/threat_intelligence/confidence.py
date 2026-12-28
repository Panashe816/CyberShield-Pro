import math

def classify_confidence(score):
    if isinstance(score, bool):
        raise ValueError("Invalid confidence score")

    if not isinstance(score, (int, float)):
        raise ValueError("Confidence must be numeric")

    if not math.isfinite(score):
        raise ValueError("Confidence must be finite")

    if not 0 <= score <= 100:
        raise ValueError("Confidence must be between 0 and 100")

    if score >= 90:
        level = "very_high"
    elif score >= 70:
        level = "high"
    elif score >= 40:
        level = "medium"
    else:
        level = "low"

    return {
        "confidence_score": score,
        "confidence_level": level,
        "requires_verification": True,
    }
