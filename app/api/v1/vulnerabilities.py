from app.services.access_control import restrict_vulnerabilities
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.v1.auth import get_current_user, require_roles
from app.database.connection import get_db
from app.models.entities import Vulnerability, User
from app.schemas.vulnerabilities import (
    VulnerabilityResponse,
    VulnerabilityStatusUpdate
)

router = APIRouter(
    prefix="/vulnerabilities",
    tags=["Vulnerability Management"]
)


@router.get("/", response_model=list[VulnerabilityResponse])
def list_vulnerabilities(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    query = restrict_vulnerabilities(db.query(Vulnerability), current_user)

    if severity:
        query = query.filter(Vulnerability.severity == severity.lower())

    if status:
        query = query.filter(Vulnerability.status == status)

    return query.order_by(
        Vulnerability.discovered_at.desc()
    ).all()


@router.get("/{vulnerability_id}", response_model=VulnerabilityResponse)
def get_vulnerability(
    vulnerability_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    finding = restrict_vulnerabilities(db.query(Vulnerability), current_user).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    return finding


@router.patch("/{vulnerability_id}/status", response_model=VulnerabilityResponse)
def update_vulnerability_status(
    vulnerability_id: int,
    payload: VulnerabilityStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst"))
):
    finding = restrict_vulnerabilities(db.query(Vulnerability), current_user).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    finding.status = payload.status
    db.commit()
    db.refresh(finding)

    return finding

