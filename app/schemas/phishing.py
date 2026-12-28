from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class PhishingCreate(BaseModel):
    input_type: Literal["url", "email"]

    submitted_value: str = Field(
        min_length=1,
        max_length=100000
    )


class PhishingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    submitted_by: int | None
    input_type: str
    submitted_value: str
    verdict: str
    risk_score: float | None
    indicators: dict | None
    created_at: datetime


class PhishingStatistics(BaseModel):
    total_analyses: int
    url_analyses: int
    email_analyses: int
    critical: int
    high: int
    medium: int
    low: int
    average_risk_score: float
