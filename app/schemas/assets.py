from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    asset_type: str = Field(min_length=2, max_length=50)
    target: str = Field(min_length=1, max_length=500)
    description: str | None = None
    owner_id: int | None = None


class AssetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    asset_type: str | None = Field(default=None, min_length=2, max_length=50)
    target: str | None = Field(default=None, min_length=1, max_length=500)
    description: str | None = None
    owner_id: int | None = None


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    asset_type: str
    target: str
    description: str | None
    owner_id: int | None
    created_at: datetime