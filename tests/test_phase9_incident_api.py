import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.connection import Base, get_db
from app.models.entities import User
from app.core.security import hash_password
from app.main import app


@pytest.fixture
def api():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Session = sessionmaker(bind=engine)

    Base.metadata.create_all(engine)

    password = "LocalIncidentTest123!"

    with Session() as db:
        for username, role in [
            ("incidentadmin", "admin"),
            ("incidentanalyst", "analyst"),
            ("incidentviewer", "viewer"),
        ]:
            db.add(User(
                username=username,
                email=f"{username}@example.com",
                hashed_password=hash_password(password),
                role=role,
                is_active=True,
            ))

        db.commit()

    def override_db():
        with Session() as db:
            yield db

    previous = app.dependency_overrides.copy()
    app.dependency_overrides[get_db] = override_db

    try:
        with TestClient(app) as client:
            headers = {}

            for role in ["admin", "analyst", "viewer"]:
                response = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": f"incident{role}",
                        "password": password,
                    }
                )

                assert response.status_code == 200

                headers[role] = {
                    "Authorization": (
                        "Bearer "
                        + response.json()["access_token"]
                    )
                }

            yield client, headers

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)
        engine.dispose()


def create_incident(client, headers):
    response = client.post(
        "/api/v1/incidents/",
        headers=headers,
        json={
            "title": "Laboratory phishing incident",
            "description": "Synthetic incident for testing",
            "category": "phishing",
            "risk_score": 95,
        }
    )

    assert response.status_code == 201

    return response.json()


def test_unauthenticated(api):
    client, headers = api

    response = client.get("/api/v1/incidents/")

    assert response.status_code == 401


def test_create_incident(api):
    client, headers = api

    result = create_incident(client, headers["admin"])

    assert result["priority"] == "P1"
    assert result["status"] == "open"


def test_viewer_denied(api):
    client, headers = api

    response = client.get(
        "/api/v1/incidents/",
        headers=headers["viewer"]
    )

    assert response.status_code == 403


def test_incident_persistence(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.get(
        f"/api/v1/incidents/{incident['id']}",
        headers=headers["admin"]
    )

    assert response.status_code == 200
    assert response.json()["id"] == incident["id"]


def test_analyst_scope(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.get(
        f"/api/v1/incidents/{incident['id']}",
        headers=headers["analyst"]
    )

    assert response.status_code == 404


def test_analyst_own_incident(api):
    client, headers = api

    incident = create_incident(client, headers["analyst"])

    response = client.get(
        f"/api/v1/incidents/{incident['id']}",
        headers=headers["analyst"]
    )

    assert response.status_code == 200


def test_status_update(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.patch(
        f"/api/v1/incidents/{incident['id']}/status",
        headers=headers["admin"],
        json={
            "status": "investigating",
            "reason": "Investigation started",
        }
    )

    assert response.status_code == 200
    assert response.json()["status"] == "investigating"


def test_invalid_status_update(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.patch(
        f"/api/v1/incidents/{incident['id']}/status",
        headers=headers["admin"],
        json={
            "status": "closed",
            "reason": "Invalid transition",
        }
    )

    assert response.status_code == 409


def test_incident_timeline(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.get(
        f"/api/v1/incidents/{incident['id']}/timeline",
        headers=headers["admin"]
    )

    assert response.status_code == 200
    assert response.json()[0]["action"] == "incident_created"


def test_add_note(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.post(
        f"/api/v1/incidents/{incident['id']}/notes",
        headers=headers["admin"],
        json={"note": "Laboratory investigation note"}
    )

    assert response.status_code == 201


def test_attach_evidence(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    response = client.post(
        f"/api/v1/incidents/{incident['id']}/evidence",
        headers=headers["admin"],
        json={
            "source": "manual",
            "description": "Synthetic laboratory evidence",
        }
    )

    assert response.status_code == 201
    assert len(response.json()["evidence"]) == 1
    assert response.json()["evidence"][0]["reference_verified"] is False


def test_statistics(api):
    client, headers = api

    create_incident(client, headers["admin"])

    response = client.get(
        "/api/v1/incidents/statistics",
        headers=headers["admin"]
    )

    assert response.status_code == 200
    assert response.json()["total_incidents"] == 1


def test_complete_lifecycle(api):
    client, headers = api

    incident = create_incident(client, headers["admin"])

    for status in [
        "investigating",
        "contained",
        "eradicated",
        "recovered",
        "closed",
    ]:
        response = client.patch(
            f"/api/v1/incidents/{incident['id']}/status",
            headers=headers["admin"],
            json={
                "status": status,
                "reason": f"Laboratory verification: {status}",
            }
        )

        assert response.status_code == 200

    assert response.json()["status"] == "closed"
    assert response.json()["closed_at"] is not None
