from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.v1.auth import require_roles
from app.database.connection import get_db
from app.models.entities import Asset, User
from app.models.incident_case import IncidentCase, IncidentActivity

from app.schemas.incident import (
    IncidentCreate,
    IncidentStatusUpdate,
    IncidentAssignment,
    IncidentNote,
    IncidentEvidence,
)

from app.modules.incident_management.lifecycle import (
    validate_transition,
    get_available_transitions,
)

from app.modules.incident_management.classifier import (
    classify_incident,
)

from app.modules.incident_management.playbooks import (
    get_playbook,
)


router = APIRouter(
    prefix="/incidents",
    tags=["Incident Management and Response"]
)


def serialize_incident(record):
    return {
        "id": record.id,
        "title": record.title,
        "description": record.description,
        "category": record.category,
        "severity": record.severity,
        "priority": record.priority,
        "risk_score": record.risk_score,
        "status": record.status,
        "asset_id": record.asset_id,
        "created_by": record.created_by,
        "assigned_to": record.assigned_to,
        "evidence": record.evidence or [],
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "closed_at": record.closed_at,
        "available_transitions": get_available_transitions(
            record.status
        ),
    }


def scoped_query(db, user):
    query = db.query(IncidentCase)

    if user.role != "admin":
        query = query.outerjoin(
            Asset,
            IncidentCase.asset_id == Asset.id
        ).filter(
            or_(
                IncidentCase.created_by == user.id,
                IncidentCase.assigned_to == user.id,
            )
        ).filter(
            or_(
                IncidentCase.asset_id.is_(None),
                Asset.owner_id == user.id,
            )
        )

    return query


def find_incident(db, user, incident_id):
    incident = scoped_query(db, user).filter(
        IncidentCase.id == incident_id
    ).first()

    if incident is None:
        raise HTTPException(404, "Incident not found")

    return incident


def add_activity(
    db,
    incident,
    user,
    action,
    description,
    details=None,
):
    db.add(IncidentActivity(
        incident_id=incident.id,
        performed_by=user.id,
        action=action,
        description=description,
        details=details,
    ))


def ensure_active(incident):
    if incident.status in {"closed", "false_positive"}:
        raise HTTPException(
            409,
            "Incident is no longer active"
        )


@router.post("/", status_code=201)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    if payload.asset_id is not None:
        asset = db.get(Asset, payload.asset_id)

        if asset is None:
            raise HTTPException(404, "Asset not found")

        if user.role != "admin" and asset.owner_id != user.id:
            raise HTTPException(404, "Asset not found")

    classification = classify_incident(
        payload.category,
        payload.risk_score
    )

    incident = IncidentCase(
        title=payload.title,
        description=payload.description,
        category=payload.category,
        severity=classification["severity"],
        priority=classification["priority"],
        risk_score=classification["risk_score"],
        asset_id=payload.asset_id,
        created_by=user.id,
        status="open",
        evidence=[],
    )

    db.add(incident)
    db.flush()

    add_activity(
        db,
        incident,
        user,
        "incident_created",
        "Security incident created",
        classification,
    )

    db.commit()
    db.refresh(incident)

    return serialize_incident(incident)


@router.get("/")
def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    query = scoped_query(db, user)

    if status:
        query = query.filter(IncidentCase.status == status)

    if severity:
        query = query.filter(IncidentCase.severity == severity)

    if category:
        query = query.filter(IncidentCase.category == category)

    records = query.order_by(
        IncidentCase.risk_score.desc(),
        IncidentCase.id.desc()
    ).offset(offset).limit(limit).all()

    return [
        serialize_incident(record)
        for record in records
    ]


@router.get("/statistics")
def statistics(
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    query = scoped_query(db, user)

    return {
        "total_incidents": query.count(),

        "active_incidents": query.filter(
            IncidentCase.status.notin_([
                "closed",
                "false_positive"
            ])
        ).count(),

        "by_status": dict(
            query.with_entities(
                IncidentCase.status,
                func.count(IncidentCase.id)
            ).group_by(IncidentCase.status).all()
        ),

        "by_severity": dict(
            query.with_entities(
                IncidentCase.severity,
                func.count(IncidentCase.id)
            ).group_by(IncidentCase.severity).all()
        ),

        "by_category": dict(
            query.with_entities(
                IncidentCase.category,
                func.count(IncidentCase.id)
            ).group_by(IncidentCase.category).all()
        ),
    }


@router.get("/playbooks/{category}")
def response_playbook(
    category: str,
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        return get_playbook(category)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    return serialize_incident(
        find_incident(db, user, incident_id)
    )


@router.patch("/{incident_id}/status")
def update_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    incident = find_incident(db, user, incident_id)

    try:
        transition = validate_transition(
            incident.status,
            payload.status
        )
    except ValueError as exc:
        raise HTTPException(409, str(exc))

    incident.status = payload.status

    if payload.status in {"closed", "false_positive"}:
        incident.closed_at = datetime.now(timezone.utc)

    add_activity(
        db,
        incident,
        user,
        "status_changed",
        payload.reason,
        transition,
    )

    db.commit()
    db.refresh(incident)

    return serialize_incident(incident)


@router.patch("/{incident_id}/assign")
def assign_incident(
    incident_id: int,
    payload: IncidentAssignment,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    incident = find_incident(db, user, incident_id)
    ensure_active(incident)

    assignee = db.get(User, payload.user_id)

    if (
        assignee is None
        or not assignee.is_active
        or assignee.role not in {"admin", "analyst"}
    ):
        raise HTTPException(422, "Invalid incident assignee")

    if incident.asset_id and assignee.role != "admin":
        asset = db.get(Asset, incident.asset_id)

        if asset is None or asset.owner_id != assignee.id:
            raise HTTPException(
                422,
                "Assignee does not have access to the asset"
            )

    previous_assignee = incident.assigned_to
    incident.assigned_to = assignee.id

    add_activity(
        db,
        incident,
        user,
        "incident_assigned",
        "Incident assigned",
        {
            "previous_assignee": previous_assignee,
            "assigned_to": assignee.id,
        },
    )

    db.commit()
    db.refresh(incident)

    return serialize_incident(incident)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(
    incident_id: int,
    payload: IncidentNote,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    incident = find_incident(db, user, incident_id)
    ensure_active(incident)

    add_activity(
        db,
        incident,
        user,
        "note_added",
        payload.note,
    )

    db.commit()

    return {"added": True}


@router.post("/{incident_id}/evidence", status_code=201)
def attach_evidence(
    incident_id: int,
    payload: IncidentEvidence,
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    incident = find_incident(db, user, incident_id)
    ensure_active(incident)

    evidence = {
        **payload.model_dump(),
        "added_by": user.id,
        "added_at": datetime.now(timezone.utc).isoformat(),
        "reference_verified": False,
    }

    existing = incident.evidence or []

    if len(existing) >= 100:
        raise HTTPException(409, "Evidence limit reached")

    incident.evidence = [*existing, evidence]

    add_activity(
        db,
        incident,
        user,
        "evidence_added",
        "Evidence reference attached",
        evidence,
    )

    db.commit()
    db.refresh(incident)

    return serialize_incident(incident)


@router.get("/{incident_id}/timeline")
def incident_timeline(
    incident_id: int,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    incident = find_incident(db, user, incident_id)

    records = db.query(IncidentActivity).filter(
        IncidentActivity.incident_id == incident.id
    ).order_by(
        IncidentActivity.id.asc()
    ).offset(offset).limit(limit).all()

    return [
        {
            "id": record.id,
            "incident_id": record.incident_id,
            "performed_by": record.performed_by,
            "action": record.action,
            "description": record.description,
            "details": record.details,
            "created_at": record.created_at,
        }
        for record in records
    ]
