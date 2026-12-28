from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class VulnerabilityResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    title: str
    description: str | None
    severity: str
    cvss_score: float | None
    affected_component: str | None
    remediation: str | None
    status: str
    discovered_at: datetime | None


class VulnerabilityStatusUpdate(BaseModel):
    status: Literal[
        "requires_verification",
        "open",
        "in_progress",
        "resolved",
        "false_positive"
    ]
