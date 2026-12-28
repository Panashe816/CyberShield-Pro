import pytest

from app.modules.phishing_analyser.url_analyser import analyse_url
from app.modules.phishing_analyser.email_analyser import analyse_email
from app.modules.phishing_analyser.risk_engine import calculate_phishing_risk


def test_normal_url():
    result = analyse_url("https://example.com/")
    assert result["risk_score"] == 0


def test_http_url():
    result = analyse_url("http://example.com/")
    assert result["risk_score"] == 10


def test_ip_address_url():
    result = analyse_url("https://192.0.2.1/")
    assert result["risk_score"] == 20


def test_embedded_credentials():
    result = analyse_url("https://user@example.com/")
    assert result["risk_score"] == 30


def test_sensitive_terms():
    result = analyse_url("https://example.com/verify/login")
    assert result["risk_score"] == 10


def test_multiple_subdomains():
    result = analyse_url("https://a.b.c.d.example.com/")
    assert result["risk_score"] == 10


def test_nonstandard_port():
    result = analyse_url("https://example.com:8443/")
    assert result["risk_score"] == 5


def test_internationalized_domain():
    result = analyse_url("https://xn--bcher-kva.example/")
    assert result["risk_score"] == 10


@pytest.mark.parametrize("url", [
    "",
    "not-a-url",
    "ftp://example.com",
    "https://",
    "https://example.com:99999",
    "https://example.com/test path"
])
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        analyse_url(url)


def test_no_network_requests():
    result = analyse_url("https://example.com/")
    assert result["network_requests_made"] is False


def test_normal_email():
    result = analyse_email(
        "From: sender@example.com\n"
        "Subject: Meeting\n\n"
        "Hello."
    )

    assert result["risk_score"] == 0


def test_reply_to_mismatch():
    result = analyse_email(
        "From: sender@example.com\n"
        "Reply-To: reply@example.org\n"
        "Subject: Meeting\n\n"
        "Hello."
    )

    assert result["risk_score"] == 20


def test_spf_failure():
    result = analyse_email(
        "From: sender@example.com\n"
        "Authentication-Results: mx.example; spf=fail\n\n"
        "Test."
    )

    assert result["risk_score"] == 15


def test_dkim_failure():
    result = analyse_email(
        "From: sender@example.com\n"
        "Authentication-Results: mx.example; dkim=fail\n\n"
        "Test."
    )

    assert result["risk_score"] == 15


def test_dmarc_failure():
    result = analyse_email(
        "From: sender@example.com\n"
        "Authentication-Results: mx.example; dmarc=fail\n\n"
        "Test."
    )

    assert result["risk_score"] == 25


def test_urgent_subject():
    result = analyse_email(
        "From: sender@example.com\n"
        "Subject: Urgent action required\n\n"
        "Test."
    )

    assert result["risk_score"] == 15


def test_missing_sender():
    result = analyse_email("Subject: Test\n\nHello")
    assert result["risk_score"] == 15


def test_empty_email():
    with pytest.raises(ValueError):
        analyse_email("")


def test_unverified_authentication():
    result = analyse_email(
        "From: sender@example.com\n"
        "Authentication-Results: mx.example; spf=pass\n\n"
        "Test."
    )

    assert result["authentication_independently_verified"] is False


@pytest.mark.parametrize("score,level", [
    (0, "low"),
    (24, "low"),
    (25, "medium"),
    (50, "high"),
    (75, "critical"),
    (100, "critical")
])
def test_risk_classification(score, level):
    result = calculate_phishing_risk([
        {"weight": score}
    ])

    assert result["risk_level"] == level


def test_risk_score_cap():
    result = calculate_phishing_risk([
        {"weight": 80},
        {"weight": 60}
    ])

    assert result["risk_score"] == 100


def test_no_automatic_confirmation():
    result = calculate_phishing_risk([
        {"weight": 100}
    ])

    assert result["confirmed_phishing"] is False
