def calculate_phishing_risk(indicators: list[dict]) -> dict:

    score = min(
        100,
        sum(item["weight"] for item in indicators)
    )

    if score >= 75:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"

    recommendations = [
        "Verify the sender or website through an independent channel.",
        "Do not submit credentials to an unverified website."
    ]

    if score >= 50:
        recommendations.extend([
            "Report the content to the security team.",
            "Avoid opening links or attachments until reviewed."
        ])

    return {
        "risk_score": score,
        "risk_level": level,
        "indicators_count": len(indicators),
        "indicators": indicators,
        "confirmed_phishing": False,
        "requires_verification": True,
        "recommendations": recommendations
    }
