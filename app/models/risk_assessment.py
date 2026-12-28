from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    JSON,
    DateTime,
    ForeignKey,
)

from datetime import datetime, timezone

from app.database.connection import Base


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True, index=True)

    asset_id = Column(
        Integer,
        ForeignKey("assets.id"),
        nullable=True,
        index=True
    )

    created_by = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    assessment_type = Column(
        String(50),
        nullable=False
    )

    risk_score = Column(Float, nullable=False)

    risk_level = Column(
        String(30),
        nullable=False,
        index=True
    )

    priority = Column(String(10), nullable=False)

    details = Column(JSON, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )
