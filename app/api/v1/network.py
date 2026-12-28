from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.auth import require_roles
from app.database.connection import get_db
from app.models.entities import NetworkAlert
from app.modules.network_ids.suricata_ingestor import ingest_eve_json
from app.schemas.network_alert import (
    NetworkAlertImport,
    NetworkAlertResponse,
    NetworkAlertStatusUpdate,
    NetworkImportResponse,
)


router = APIRouter(
    prefix="/network",
    tags=["Network Intrusion Detection"]
)


@router.post(
    "/import",
    response_model=NetworkImportResponse
)
def import_alerts(
    payload: NetworkAlertImport,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin")),
):
    try:
        result = ingest_eve_json(payload.eve_json)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc)
        )

    inserted = 0
    existing = 0

    try:
        for alert in result["alerts"]:
            duplicate = db.query(NetworkAlert).filter(
                NetworkAlert.fingerprint == alert["fingerprint"]
            ).first()

            if duplicate:
                existing += 1
                continue

            try:
                with db.begin_nested():
                    db.add(NetworkAlert(**alert))
                    db.flush()

                inserted += 1

            except IntegrityError:
                duplicate = db.query(NetworkAlert).filter(
                    NetworkAlert.fingerprint == alert["fingerprint"]
                ).first()

                if duplicate is None:
                    raise

                existing += 1

        db.commit()

    except Exception:
        db.rollback()
        raise

    return {
        **result["statistics"],
        "inserted": inserted,
        "existing": existing,
    }


@router.get(
    "/alerts",
    response_model=list[NetworkAlertResponse]
)
def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    protocol: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    query = db.query(NetworkAlert)

    if severity:
        if severity not in {
            "critical", "high", "medium", "low"
        }:
            raise HTTPException(422, "Invalid severity")

        query = query.filter(
            NetworkAlert.severity == severity
        )

    if status:
        if status not in {
            "open", "investigating",
            "resolved", "false_positive"
        }:
            raise HTTPException(422, "Invalid status")

        query = query.filter(
            NetworkAlert.status == status
        )

    if protocol:
        query = query.filter(
            NetworkAlert.protocol == protocol.upper()
        )

    return query.order_by(
        NetworkAlert.id.desc()
    ).offset(offset).limit(limit).all()


@router.get("/statistics")
def network_statistics(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    severity_counts = dict(
        db.query(
            NetworkAlert.severity,
            func.count(NetworkAlert.id)
        ).group_by(NetworkAlert.severity).all()
    )

    status_counts = dict(
        db.query(
            NetworkAlert.status,
            func.count(NetworkAlert.id)
        ).group_by(NetworkAlert.status).all()
    )

    protocol_counts = dict(
        db.query(
            NetworkAlert.protocol,
            func.count(NetworkAlert.id)
        ).group_by(NetworkAlert.protocol).all()
    )

    return {
        "total_alerts": db.query(NetworkAlert).count(),
        "by_severity": severity_counts,
        "by_status": status_counts,
        "by_protocol": {
            key or "UNKNOWN": value
            for key, value in protocol_counts.items()
        },
    }


@router.get(
    "/alerts/{alert_id}",
    response_model=NetworkAlertResponse
)
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    alert = db.get(NetworkAlert, alert_id)

    if alert is None:
        raise HTTPException(404, "Network alert not found")

    return alert


@router.patch(
    "/alerts/{alert_id}/status",
    response_model=NetworkAlertResponse
)
def update_alert_status(
    alert_id: int,
    payload: NetworkAlertStatusUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    alert = db.get(NetworkAlert, alert_id)

    if alert is None:
        raise HTTPException(404, "Network alert not found")

    alert.status = payload.status

    db.commit()
    db.refresh(alert)

    return alert
