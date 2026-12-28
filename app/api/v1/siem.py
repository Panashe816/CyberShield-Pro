from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.auth import require_roles
from app.database.connection import get_db
from app.models.security_event import SecurityEvent
from app.modules.siem.wazuh_normalizer import normalize_wazuh_event


router = APIRouter(
    prefix="/siem",
    tags=["Security Information and Event Management"]
)


class WazuhImport(BaseModel):
    events: list[dict] = Field(
        min_length=1,
        max_length=1000
    )


class EventStatus(BaseModel):
    status: Literal[
        "open",
        "investigating",
        "resolved",
        "false_positive"
    ]


def serialize_event(event):
    return {
        "id": event.id,
        "source": event.source,
        "event_type": event.event_type,
        "title": event.title,
        "severity": event.severity,
        "status": event.status,
        "detected_at": event.detected_at,
        "details": event.details,
    }


@router.post("/import/wazuh")
def import_wazuh(
    payload: WazuhImport,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    inserted = 0
    duplicates = 0
    invalid = 0

    for raw_event in payload.events:
        try:
            event = normalize_wazuh_event(raw_event)
        except (ValueError, TypeError, OverflowError):
            invalid += 1
            continue

        existing = db.query(SecurityEvent).filter(
            SecurityEvent.fingerprint == event["fingerprint"]
        ).first()

        if existing:
            duplicates += 1
            continue

        try:
            with db.begin_nested():
                db.add(SecurityEvent(
                    fingerprint=event["fingerprint"],
                    source=event["source"],
                    event_type=event["event_type"],
                    title=event["title"],
                    severity=event["severity"],
                    status=event["status"],
                    detected_at=event["detected_at"],
                    details={
                        "rule_id": event["rule_id"],
                        "agent_id": event["agent_id"],
                        "hostname": event["hostname"],
                        "mitre": event["mitre"],
                        "requires_verification": True,
                    }
                ))
                db.flush()

            inserted += 1

        except IntegrityError:
            existing = db.query(SecurityEvent).filter(
                SecurityEvent.fingerprint == event["fingerprint"]
            ).first()

            if existing is None:
                db.rollback()
                raise

            duplicates += 1

    db.commit()

    return {
        "inserted": inserted,
        "duplicates": duplicates,
        "invalid": invalid,
    }


@router.get("/events")
def list_events(
    source: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    query = db.query(SecurityEvent)

    if source:
        query = query.filter(SecurityEvent.source == source)

    if severity:
        query = query.filter(SecurityEvent.severity == severity)

    if status:
        query = query.filter(SecurityEvent.status == status)

    events = query.order_by(
        SecurityEvent.id.desc()
    ).offset(offset).limit(limit).all()

    return [serialize_event(event) for event in events]


@router.get("/statistics")
def statistics(
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    return {
        "total_events": db.query(SecurityEvent).count(),
        "by_severity": dict(
            db.query(
                SecurityEvent.severity,
                func.count(SecurityEvent.id)
            ).group_by(SecurityEvent.severity).all()
        ),
        "by_source": dict(
            db.query(
                SecurityEvent.source,
                func.count(SecurityEvent.id)
            ).group_by(SecurityEvent.source).all()
        ),
    }


@router.patch("/events/{event_id}/status")
def update_status(
    event_id: int,
    payload: EventStatus,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    event = db.get(SecurityEvent, event_id)

    if event is None:
        raise HTTPException(404, "Security event not found")

    event.status = payload.status

    db.commit()
    db.refresh(event)

    return serialize_event(event)
