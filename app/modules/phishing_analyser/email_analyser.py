import re

from email import policy
from email.parser import Parser
from email.utils import parseaddr

from app.modules.phishing_analyser.risk_engine import (
    calculate_phishing_risk
)


def extract_domain(value: str) -> str:

    address = parseaddr(value or "")[1]

    if "@" not in address:
        return ""

    return address.rsplit("@", 1)[1].lower()


def analyse_email(raw_email: str) -> dict:

    if not isinstance(raw_email, str):
        raise ValueError("Email must be text")

    if not raw_email.strip():
        raise ValueError("Email content is required")

    if len(raw_email) > 100000:
        raise ValueError("Email exceeds analysis size limit")

    message = Parser(
        policy=policy.default
    ).parsestr(raw_email)

    indicators = []

    def add(code, description, weight):
        indicators.append({
            "code": code,
            "description": description,
            "weight": weight
        })

    sender = str(message.get("From", ""))
    reply_to = str(message.get("Reply-To", ""))
    subject = str(message.get("Subject", ""))

    sender_domain = extract_domain(sender)
    reply_domain = extract_domain(reply_to)

    if not sender_domain:
        add(
            "missing_sender",
            "Sender domain could not be identified",
            15
        )

    if (
        sender_domain
        and reply_domain
        and sender_domain != reply_domain
    ):
        add(
            "reply_to_mismatch",
            "Sender and Reply-To domains differ",
            20
        )

    authentication = " ".join(
        str(value)
        for value in message.get_all(
            "Authentication-Results", []
        )
    ).lower()

    reported_results = {}

    for mechanism, weight in [
        ("spf", 15),
        ("dkim", 15),
        ("dmarc", 25)
    ]:

        match = re.search(
            rf"\b{mechanism}\s*=\s*([a-z]+)",
            authentication
        )

        reported = match.group(1) if match else "unknown"

        reported_results[mechanism] = reported

        if reported in {"fail", "softfail"}:
            add(
                f"{mechanism}_failure",
                f"Email header reports {mechanism.upper()} failure",
                weight
            )

    urgency_terms = [
        "urgent",
        "immediately",
        "final warning",
        "account suspended",
        "verify your account",
        "action required"
    ]

    matched = [
        term for term in urgency_terms
        if term in subject.lower()
    ]

    if matched:
        add(
            "urgent_subject",
            "Subject contains urgency-related language",
            15
        )

    result = calculate_phishing_risk(indicators)

    result.update({
        "analysis_type": "email",
        "sender_domain": sender_domain,
        "reply_to_domain": reply_domain,
        "subject": subject,
        "reported_authentication": reported_results,
        "authentication_independently_verified": False,
        "network_requests_made": False
    })

    return result
