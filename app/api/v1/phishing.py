from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.v1.auth import get_current_user, require_roles
from app.database.connection import get_db

from app.models.entities import (
    PhishingAnalysis,
    User
)

from app.schemas.phishing import (
    PhishingCreate,
    PhishingResponse,
    PhishingStatistics
)

from app.modules.phishing_analyser.url_analyser import (
    analyse_url
)

from app.modules.phishing_analyser.email_analyser import (
    analyse_email
)


router = APIRouter(
    prefix="/phishing",
    tags=["Phishing Analysis"]
)


def restrict_analyses(query, user):

    if user.role == "admin":
        return query

    return query.filter(
        PhishingAnalysis.submitted_by == user.id
    )


@router.post(
    "/analyse",
    response_model=PhishingResponse,
    status_code=201
)
def create_analysis(
    payload: PhishingCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("admin", "analyst")
    )
):

    try:

        if payload.input_type == "url":

            result = analyse_url(
                payload.submitted_value
            )

            stored_value = result["hostname"]

        else:

            result = analyse_email(
                payload.submitted_value
            )

            stored_value = (
                result.get("sender_domain")
                or "[unknown sender]"
            )

            # Avoid retaining potentially sensitive subjects.
            result.pop("subject", None)

    except ValueError as exc:

        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc

    analysis = PhishingAnalysis(
        submitted_by=current_user.id,
        input_type=payload.input_type,
        submitted_value=stored_value,
        verdict=result["risk_level"],
        risk_score=result["risk_score"],
        indicators=result
    )

    try:

        db.add(analysis)
        db.commit()
        db.refresh(analysis)

    except Exception:

        db.rollback()
        raise

    return analysis


@router.get(
    "/",
    response_model=list[PhishingResponse]
)
def list_analyses(
    risk_level: str | None = None,
    input_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    query = restrict_analyses(
        db.query(PhishingAnalysis),
        current_user
    )

    if risk_level:

        if risk_level not in {
            "low", "medium", "high", "critical"
        }:
            raise HTTPException(
                status_code=422,
                detail="Invalid risk level"
            )

        query = query.filter(
            PhishingAnalysis.verdict == risk_level
        )

    if input_type:

        if input_type not in {"url", "email"}:
            raise HTTPException(
                status_code=422,
                detail="Invalid input type"
            )

        query = query.filter(
            PhishingAnalysis.input_type == input_type
        )

    return (
        query
        .order_by(PhishingAnalysis.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.get(
    "/statistics",
    response_model=PhishingStatistics
)
def get_statistics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    from sqlalchemy import func

    query = restrict_analyses(
        db.query(PhishingAnalysis),
        current_user
    )

    total = query.count()

    average = query.with_entities(
        func.avg(PhishingAnalysis.risk_score)
    ).scalar()

    return {
        "total_analyses": total,

        "url_analyses": query.filter(
            PhishingAnalysis.input_type == "url"
        ).count(),

        "email_analyses": query.filter(
            PhishingAnalysis.input_type == "email"
        ).count(),

        "critical": query.filter(
            PhishingAnalysis.verdict == "critical"
        ).count(),

        "high": query.filter(
            PhishingAnalysis.verdict == "high"
        ).count(),

        "medium": query.filter(
            PhishingAnalysis.verdict == "medium"
        ).count(),

        "low": query.filter(
            PhishingAnalysis.verdict == "low"
        ).count(),

        "average_risk_score": round(
            float(average or 0),
            2
        )
    }


@router.get(
    "/{analysis_id}",
    response_model=PhishingResponse
)
def get_analysis(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    analysis = restrict_analyses(
        db.query(PhishingAnalysis),
        current_user
    ).filter(
        PhishingAnalysis.id == analysis_id
    ).first()

    if not analysis:

        raise HTTPException(
            status_code=404,
            detail="Phishing analysis not found"
        )

    return analysis
