from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ScanCreate(BaseModel):
    asset_id: int = Field(gt=0)
    scan_type: Literal["nmap", "zap", "http_headers"] = "nmap"


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int | None
    created_by: int | None
    target: str
    scan_type: str
    status: str
    results: dict[str, Any] | None
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
