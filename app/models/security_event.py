from sqlalchemy import (
    Column,
    Integer,
    String,
    JSON,
)

from app.database.connection import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)

    fingerprint = Column(
        String(64),
        nullable=False,
        unique=True,
        index=True
    )

    source = Column(String(50), nullable=False, index=True)

    event_type = Column(String(100), nullable=False)

    title = Column(String(255), nullable=False)

    severity = Column(String(30), nullable=False, index=True)

    status = Column(
        String(30),
        nullable=False,
        default="open"
    )

    detected_at = Column(String(50), nullable=False)

    details = Column(JSON, nullable=True)
