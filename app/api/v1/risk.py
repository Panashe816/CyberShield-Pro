from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.v1.auth import require_roles
from app.database.connection import get_db
from app.models.entities import Asset
from app.models.risk_assessment import RiskAssessment
from app.modules.risk_engine.scorer import calculate_risk
from app.modules.correlation.engine import correlate_events


router = APIRouter(
    prefix="/risk",
    tags=["Risk Assessment and Threat Correlation"]
)


class RiskRequest(BaseModel):
    asset_id: int | None = Field(default=None, gt=0)

    severity: Literal[
        "critical", "high", "medium",
        "low", "informational", "none"
    ]

    confidence: float = Field(default=50, ge=0, le=100)

    asset_criticality: Literal[
        "critical", "high", "medium", "low"
    ] = "medium"

    exposure: float = Field(default=50, ge=0, le=100)

    corroboration: float = Field(default=0, ge=0, le=100)


class CorrelationRequest(BaseModel):
    events: list[dict] = Field(
        min_length=1,
        max_length=5000
    )


def serialize_assessment(record):
    return {
        "id": record.id,
        "asset_id": record.asset_id,
        "created_by": record.created_by,
        "assessment_type": record.assessment_type,
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "priority": record.priority,
        "details": record.details,
        "created_at": record.created_at,
    }


def scoped_query(db, user):
    query = db.query(RiskAssessment)

    if user.role != "admin":
        query = query.outerjoin(
            Asset,
            RiskAssessment.asset_id == Asset.id
        ).filter(
            RiskAssessment.created_by == user.id
        ).filter(
            (RiskAssessment.asset_id.is_(None))
            | (Asset.owner_id == user.id)
        )

    return query


@router.post("/assess", status_code=201)
def assess_risk(
    payload: RiskRequest,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    if payload.asset_id is not None:
        asset = db.get(Asset, payload.asset_id)

        if asset is None:
            raise HTTPException(404, "Asset not found")

        if user.role != "admin" and asset.owner_id != user.id:
            raise HTTPException(404, "Asset not found")

    try:
        result = calculate_risk(
            severity=payload.severity,
            confidence=payload.confidence,
            asset_criticality=payload.asset_criticality,
            exposure=payload.exposure,
            corroboration=payload.corroboration,
        )

    except ValueError as exc:
        raise HTTPException(422, str(exc))

    record = RiskAssessment(
        asset_id=payload.asset_id,
        created_by=user.id,
        assessment_type="manual",
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        priority=result["priority"],
        details=result,
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    return serialize_assessment(record)


@router.post("/correlate")
def correlate(
    payload: CorrelationRequest,
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        return correlate_events(payload.events)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@router.get("/assessments")
def list_assessments(
    risk_level: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    query = scoped_query(db, user)

    if risk_level:
        query = query.filter(
            RiskAssessment.risk_level == risk_level
        )

    records = query.order_by(
        RiskAssessment.risk_score.desc(),
        RiskAssessment.id.desc()
    ).offset(offset).limit(limit).all()

    return [
        serialize_assessment(record)
        for record in records
    ]


@router.get("/statistics")
def statistics(
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    from sqlalchemy import func

    query = scoped_query(db, user)

    average = query.with_entities(
        func.avg(RiskAssessment.risk_score)
    ).scalar()

    levels = query.with_entities(
        RiskAssessment.risk_level,
        func.count(RiskAssessment.id)
    ).group_by(RiskAssessment.risk_level).all()

    return {
        "total_assessments": query.count(),
        "average_risk_score": round(average or 0, 2),
        "by_risk_level": dict(levels),
    }


@router.get("/assessments/{assessment_id}")
def get_assessment(
    assessment_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    record = scoped_query(db, user).filter(
        RiskAssessment.id == assessment_id
    ).first()

    if record is None:
        raise HTTPException(404, "Assessment not found")

    return serialize_assessment(record)
