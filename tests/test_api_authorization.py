import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.connection import Base, get_db
from app.models.entities import User, Asset, Scan, Vulnerability
from app.core.security import hash_password


@pytest.fixture
def environment():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False
    )

    Base.metadata.create_all(engine)

    password = "LocalTestPassword123!"

    with TestingSession() as db:
        users = {}

        for role in ["admin", "analyst", "viewer"]:
            user = User(
                username=f"test_{role}",
                email=f"{role}@example.com",
                hashed_password=hash_password(password),
                role=role,
                is_active=True
            )

            db.add(user)
            db.flush()
            users[role] = user.id

        assets = {}

        for role in ["analyst", "viewer"]:
            asset = Asset(
                name=f"{role} test asset",
                asset_type="server",
                target="127.0.0.1",
                owner_id=users[role]
            )

            db.add(asset)
            db.flush()
            assets[role] = asset.id

        scans = {}
        findings = {}

        for role in ["analyst", "viewer"]:
            scan = Scan(
                asset_id=assets[role],
                created_by=users["admin"],
                target="127.0.0.1",
                scan_type="nmap",
                status="completed"
            )

            db.add(scan)
            db.flush()
            scans[role] = scan.id

            finding = Vulnerability(
                scan_id=scan.id,
                title=f"{role} test finding",
                severity="low",
                status="requires_verification"
            )

            db.add(finding)
            db.flush()
            findings[role] = finding.id

        db.commit()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            headers = {}

            for role in ["admin", "analyst", "viewer"]:
                response = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": f"test_{role}",
                        "password": password
                    }
                )

                assert response.status_code == 200

                token = response.json()["access_token"]

                headers[role] = {
                    "Authorization": f"Bearer {token}"
                }

            yield {
                "client": client,
                "headers": headers,
                "assets": assets,
                "scans": scans,
                "findings": findings
            }

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)
        engine.dispose()


@pytest.mark.parametrize("endpoint", [
    "/assets/",
    "/scans/",
    "/vulnerabilities/",
    "/admin/users",
    "/auth/me"
])
def test_unauthenticated_access(environment, endpoint):
    response = environment["client"].get(
        f"/api/v1{endpoint}"
    )

    assert response.status_code == 401


@pytest.mark.parametrize("role", [
    "admin", "analyst", "viewer"
])
def test_authenticated_identity(environment, role):
    response = environment["client"].get(
        "/api/v1/auth/me",
        headers=environment["headers"][role]
    )

    assert response.status_code == 200
    assert response.json()["role"] == role


@pytest.mark.parametrize("role,expected", [
    ("admin", 2),
    ("analyst", 1),
    ("viewer", 1)
])
@pytest.mark.parametrize("endpoint", [
    "/assets/",
    "/scans/",
    "/vulnerabilities/"
])
def test_record_visibility(
    environment, role, expected, endpoint
):
    response = environment["client"].get(
        f"/api/v1{endpoint}",
        headers=environment["headers"][role]
    )

    assert response.status_code == 200
    assert len(response.json()) == expected

    if role != "admin":
        mapping = {
            "/assets/": "assets",
            "/scans/": "scans",
            "/vulnerabilities/": "findings"
        }

        expected_id = environment[mapping[endpoint]][role]

        assert response.json()[0]["id"] == expected_id


def test_analyst_cannot_read_other_scan(environment):
    scan_id = environment["scans"]["viewer"]

    response = environment["client"].get(
        f"/api/v1/scans/{scan_id}",
        headers=environment["headers"]["analyst"]
    )

    assert response.status_code == 404


def test_analyst_cannot_read_other_finding(environment):
    finding_id = environment["findings"]["viewer"]

    response = environment["client"].get(
        f"/api/v1/vulnerabilities/{finding_id}",
        headers=environment["headers"]["analyst"]
    )

    assert response.status_code == 404


def test_analyst_cannot_update_other_finding(environment):
    finding_id = environment["findings"]["viewer"]

    response = environment["client"].patch(
        f"/api/v1/vulnerabilities/{finding_id}/status",
        headers=environment["headers"]["analyst"],
        json={"status": "resolved"}
    )

    assert response.status_code == 404


def test_analyst_can_update_assigned_finding(environment):
    finding_id = environment["findings"]["analyst"]

    response = environment["client"].patch(
        f"/api/v1/vulnerabilities/{finding_id}/status",
        headers=environment["headers"]["analyst"],
        json={"status": "in_progress"}
    )

    assert response.status_code == 200
    assert response.json()["status"] == "in_progress"


def test_viewer_cannot_update_finding(environment):
    finding_id = environment["findings"]["viewer"]

    response = environment["client"].patch(
        f"/api/v1/vulnerabilities/{finding_id}/status",
        headers=environment["headers"]["viewer"],
        json={"status": "resolved"}
    )

    assert response.status_code == 403


def test_viewer_cannot_start_scan(environment):
    response = environment["client"].post(
        "/api/v1/scans/",
        headers=environment["headers"]["viewer"],
        json={
            "asset_id": environment["assets"]["viewer"],
            "scan_type": "nmap"
        }
    )

    assert response.status_code == 403


def test_analyst_cannot_scan_other_asset(environment):
    response = environment["client"].post(
        "/api/v1/scans/",
        headers=environment["headers"]["analyst"],
        json={
            "asset_id": environment["assets"]["viewer"],
            "scan_type": "nmap"
        }
    )

    assert response.status_code == 403


def test_incompatible_scanner_rejected(environment):
    response = environment["client"].post(
        "/api/v1/scans/",
        headers=environment["headers"]["admin"],
        json={
            "asset_id": environment["assets"]["analyst"],
            "scan_type": "zap"
        }
    )

    assert response.status_code == 422


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_admin_endpoint_restricted(environment, role):
    response = environment["client"].get(
        "/api/v1/admin/users",
        headers=environment["headers"][role]
    )

    assert response.status_code == 403


def test_invalid_token(environment):
    response = environment["client"].get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer invalid-token"}
    )

    assert response.status_code == 401


def test_invalid_login(environment):
    response = environment["client"].post(
        "/api/v1/auth/login",
        json={
            "username": "test_admin",
            "password": "incorrect-password"
        }
    )

    assert response.status_code == 401
