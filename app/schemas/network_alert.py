from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class NetworkAlertImport(BaseModel):
    eve_json: str = Field(
        min_length=1,
        max_length=5242880
    )


class NetworkAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: str | None = None
    alert_type: str
    severity: str
    description: str | None = None
    status: str
    detected_at: datetime
    fingerprint: str | None = None


class NetworkAlertStatusUpdate(BaseModel):
    status: Literal[
        "open",
        "investigating",
        "resolved",
        "false_positive"
    ]


class NetworkImportResponse(BaseModel):
    total_events: int
    accepted: int
    ignored: int
    invalid: int
    duplicates: int
    inserted: int
    existing: int
