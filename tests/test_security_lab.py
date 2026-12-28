from fastapi.testclient import TestClient

from lab.web_target.main import app


client = TestClient(app)


def test_lab_home():
    response = client.get("/")
    assert response.status_code == 200
    assert "CyberShield Security Laboratory" in response.text


def test_lab_about():
    response = client.get("/about")
    assert response.status_code == 200


def test_lab_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_secure_content_type_header():
    response = client.get("/secure")
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_secure_frame_header():
    response = client.get("/secure")
    assert response.headers["X-Frame-Options"] == "DENY"


def test_secure_content_policy():
    response = client.get("/secure")
    assert response.headers["Content-Security-Policy"] == "default-src 'self'"


def test_secure_referrer_policy():
    response = client.get("/secure")
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_secure_cache_control():
    response = client.get("/secure")
    assert response.headers["Cache-Control"] == "no-store"
