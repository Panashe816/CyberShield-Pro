from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.v1.auth import require_roles
from app.database.connection import get_db
from app.models.entities import ThreatIndicator
from app.modules.threat_intelligence.normalizer import normalize_indicator
from app.modules.threat_intelligence.stix_importer import import_stix_bundle


router = APIRouter(
    prefix="/threat-intelligence",
    tags=["Threat Intelligence"]
)


class IndicatorCreate(BaseModel):
    indicator_type: str = Field(min_length=1, max_length=50)
    indicator_value: str = Field(min_length=1, max_length=500)
    source: str = Field(default="manual", max_length=255)


class IndicatorMatch(BaseModel):
    indicator_type: str
    indicator_value: str


class STIXImport(BaseModel):
    bundle: str = Field(min_length=1, max_length=5242880)


def serialize_indicator(record):
    return {
        "id": record.id,
        "indicator_type": record.indicator_type,
        "indicator_value": record.indicator_value,
        "source": record.source,
    }


@router.post("/indicators", status_code=201)
def create_indicator(
    payload: IndicatorCreate,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    try:
        normalized = normalize_indicator(
            payload.indicator_type,
            payload.indicator_value
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))

    existing = db.query(ThreatIndicator).filter_by(
        **normalized
    ).first()

    if existing:
        raise HTTPException(409, "Indicator already exists")

    record = ThreatIndicator(
        **normalized,
        source=payload.source
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    return serialize_indicator(record)


@router.get("/indicators")
def list_indicators(
    indicator_type: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    query = db.query(ThreatIndicator)

    if indicator_type:
        query = query.filter(
            ThreatIndicator.indicator_type == indicator_type
        )

    return [
        serialize_indicator(record)
        for record in query.order_by(
            ThreatIndicator.id.desc()
        ).offset(offset).limit(limit).all()
    ]


@router.post("/match")
def match_indicator(
    payload: IndicatorMatch,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        normalized = normalize_indicator(
            payload.indicator_type,
            payload.indicator_value
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))

    records = db.query(ThreatIndicator).filter_by(
        **normalized
    ).limit(200).all()

    return {
        "indicator": normalized,
        "matched": bool(records),
        "matches": [
            serialize_indicator(record)
            for record in records
        ],
        "confirmed_threat": False,
        "requires_verification": True,
    }


@router.post("/import/stix")
def import_stix(
    payload: STIXImport,
    user=Depends(require_roles("admin")),
):
    try:
        result = import_stix_bundle(payload.bundle)
    except (ValueError, TypeError, RecursionError) as exc:
        raise HTTPException(422, str(exc))

    return {
        **result,
        "persisted": False,
        "mode": "review_before_import",
    }


@router.delete("/indicators/{indicator_id}")
def delete_indicator(
    indicator_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    record = db.get(ThreatIndicator, indicator_id)

    if record is None:
        raise HTTPException(404, "Indicator not found")

    db.delete(record)
    db.commit()

    return {"deleted": True}
