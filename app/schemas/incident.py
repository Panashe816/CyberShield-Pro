from typing import Literal

from pydantic import BaseModel, Field


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)

    description: str = Field(
        min_length=3,
        max_length=10000
    )

    category: Literal[
        "phishing",
        "malware",
        "network_intrusion",
        "data_breach",
        "unauthorized_access",
        "vulnerability_exploitation",
        "denial_of_service",
        "insider_threat",
        "policy_violation",
        "other",
    ]

    risk_score: float = Field(ge=0, le=100)

    asset_id: int | None = Field(default=None, gt=0)


class IncidentStatusUpdate(BaseModel):
    status: Literal[
        "open",
        "investigating",
        "contained",
        "eradicated",
        "recovered",
        "closed",
        "false_positive",
    ]

    reason: str = Field(min_length=3, max_length=5000)


class IncidentAssignment(BaseModel):
    user_id: int = Field(gt=0)


class IncidentNote(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class IncidentEvidence(BaseModel):
    source: Literal[
        "vulnerability",
        "phishing",
        "suricata",
        "siem",
        "threat_intelligence",
        "risk_assessment",
        "manual",
    ]

    reference_id: int | None = Field(default=None, gt=0)

    description: str = Field(
        min_length=1,
        max_length=5000
    )
