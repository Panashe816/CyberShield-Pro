import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.connection import Base, get_db
from app.models.entities import User
from app.core.security import hash_password


@pytest.fixture
def environment():

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    SessionLocal = sessionmaker(bind=engine)

    Base.metadata.create_all(engine)

    password = "LocalTestPassword123!"

    with SessionLocal() as db:

        for username, role in [
            ("admin_test", "admin"),
            ("analyst_test", "analyst"),
            ("viewer_test", "viewer")
        ]:

            db.add(User(
                username=username,
                email=f"{username}@example.com",
                hashed_password=hash_password(password),
                role=role,
                is_active=True
            ))

        db.commit()

    def override_db():

        with SessionLocal() as db:
            yield db

    previous = dict(app.dependency_overrides)

    app.dependency_overrides[get_db] = override_db

    try:

        with TestClient(app) as client:

            headers = {}

            for username, role in [
                ("admin_test", "admin"),
                ("analyst_test", "analyst"),
                ("viewer_test", "viewer")
            ]:

                response = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": username,
                        "password": password
                    }
                )

                assert response.status_code == 200

                token = response.json()["access_token"]

                headers[role] = {
                    "Authorization": f"Bearer {token}"
                }

            yield client, headers

    finally:

        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)

        engine.dispose()


BASE = "/api/v1/phishing"


def submit(client, headers, value="https://example.com/"):

    return client.post(
        BASE + "/analyse",
        headers=headers,
        json={
            "input_type": "url",
            "submitted_value": value
        }
    )


def test_unauthenticated(environment):

    client, headers = environment

    assert client.get(BASE + "/").status_code == 401


def test_admin_submission(environment):

    client, headers = environment

    response = submit(client, headers["admin"])

    assert response.status_code == 201
    assert response.json()["risk_score"] == 0


def test_analyst_submission(environment):

    client, headers = environment

    response = submit(client, headers["analyst"])

    assert response.status_code == 201


def test_viewer_submission_denied(environment):

    client, headers = environment

    response = submit(client, headers["viewer"])

    assert response.status_code == 403


def test_invalid_url(environment):

    client, headers = environment

    response = submit(
        client,
        headers["admin"],
        "invalid-url"
    )

    assert response.status_code == 422


def test_email_submission(environment):

    client, headers = environment

    response = client.post(
        BASE + "/analyse",
        headers=headers["analyst"],
        json={
            "input_type": "email",
            "submitted_value":
                "From: sender@example.com\n"
                "Subject: Urgent action required\n\n"
                "Test message."
        }
    )

    assert response.status_code == 201
    assert response.json()["risk_score"] == 15


def test_analysis_persistence(environment):

    client, headers = environment

    created = submit(
        client,
        headers["analyst"]
    ).json()

    response = client.get(
        BASE + f"/{created['id']}",
        headers=headers["analyst"]
    )

    assert response.status_code == 200
    assert response.json()["id"] == created["id"]


def test_admin_visibility(environment):

    client, headers = environment

    submit(client, headers["admin"])
    submit(client, headers["analyst"])

    response = client.get(
        BASE + "/",
        headers=headers["admin"]
    )

    assert len(response.json()) == 2


def test_analyst_visibility(environment):

    client, headers = environment

    submit(client, headers["admin"])
    submit(client, headers["analyst"])

    response = client.get(
        BASE + "/",
        headers=headers["analyst"]
    )

    assert len(response.json()) == 1


def test_cross_user_access_denied(environment):

    client, headers = environment

    created = submit(
        client,
        headers["admin"]
    ).json()

    response = client.get(
        BASE + f"/{created['id']}",
        headers=headers["analyst"]
    )

    assert response.status_code == 404


def test_viewer_visibility(environment):

    client, headers = environment

    submit(client, headers["admin"])

    response = client.get(
        BASE + "/",
        headers=headers["viewer"]
    )

    assert response.json() == []


def test_statistics(environment):

    client, headers = environment

    submit(client, headers["admin"])
    submit(client, headers["analyst"])

    response = client.get(
        BASE + "/statistics",
        headers=headers["admin"]
    )

    assert response.status_code == 200
    assert response.json()["total_analyses"] == 2
    assert response.json()["url_analyses"] == 2


def test_scoped_statistics(environment):

    client, headers = environment

    submit(client, headers["admin"])
    submit(client, headers["analyst"])

    response = client.get(
        BASE + "/statistics",
        headers=headers["analyst"]
    )

    assert response.json()["total_analyses"] == 1


def test_sensitive_url_not_retained(environment):

    client, headers = environment

    response = submit(
        client,
        headers["admin"],
        "https://example.com/?token=private-test-value"
    )

    assert response.status_code == 201

    result = response.json()

    assert result["submitted_value"] == "example.com"
    assert "private-test-value" not in response.text


def test_no_network_requests(environment):

    client, headers = environment

    response = submit(client, headers["admin"])

    assert response.json()["indicators"][
        "network_requests_made"
    ] is False


def test_risk_filter(environment):

    client, headers = environment

    submit(client, headers["admin"])

    response = client.get(
        BASE + "/?risk_level=low",
        headers=headers["admin"]
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_invalid_filter(environment):

    client, headers = environment

    response = client.get(
        BASE + "/?risk_level=invalid",
        headers=headers["admin"]
    )

    assert response.status_code == 422


def test_pagination(environment):

    client, headers = environment

    submit(client, headers["admin"])
    submit(client, headers["admin"])

    response = client.get(
        BASE + "/?limit=1",
        headers=headers["admin"]
    )

    assert len(response.json()) == 1
