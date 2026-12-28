from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, Boolean, Float,
    DateTime, ForeignKey, JSON
)

from app.database.connection import Base


def utc_now():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(30), nullable=False, default="analyst")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), nullable=False)
    asset_type = Column(String(50), nullable=False)
    target = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    target = Column(String(500), nullable=False)
    scan_type = Column(String(50), nullable=False, default="nmap")
    status = Column(String(30), nullable=False, default="pending")
    results = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(30), nullable=False, default="unknown")
    cvss_score = Column(Float, nullable=True)
    affected_component = Column(String(255), nullable=True)
    remediation = Column(Text, nullable=True)
    status = Column(String(30), nullable=False, default="open")
    discovered_at = Column(DateTime(timezone=True), default=utc_now)


class PhishingAnalysis(Base):
    __tablename__ = "phishing_analyses"

    id = Column(Integer, primary_key=True, index=True)
    submitted_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    input_type = Column(String(30), nullable=False)
    submitted_value = Column(Text, nullable=False)
    verdict = Column(String(30), nullable=False, default="pending")
    risk_score = Column(Float, nullable=True)
    indicators = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class NetworkAlert(Base):
    __tablename__ = "network_alerts"

    fingerprint = Column(String(64), nullable=True, unique=True, index=True)

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), nullable=True)
    destination_ip = Column(String(45), nullable=True)
    protocol = Column(String(30), nullable=True)
    alert_type = Column(String(100), nullable=False)
    severity = Column(String(30), nullable=False, default="medium")
    description = Column(Text, nullable=True)
    status = Column(String(30), nullable=False, default="open")
    detected_at = Column(DateTime(timezone=True), default=utc_now)


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(50), nullable=False)
    indicator_value = Column(String(500), nullable=False, index=True)
    source = Column(String(255), nullable=True)
    threat_type = Column(String(100), nullable=True)
    confidence = Column(Float, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(30), nullable=False, default="medium")
    status = Column(String(30), nullable=False, default="open")
    source_module = Column(String(50), nullable=True)
    risk_score = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(100), nullable=False)
    resource_type = Column(String(100), nullable=True)
    resource_id = Column(String(100), nullable=True)
    ip_address = Column(String(45), nullable=True)
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


from app.models.security_event import SecurityEvent

from app.models.risk_assessment import RiskAssessment

from app.models.incident_case import IncidentCase, IncidentActivity
