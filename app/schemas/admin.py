from typing import Literal

from pydantic import BaseModel, ConfigDict


class AdminUserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: str
    is_active: bool


class RoleUpdate(BaseModel):
    role: Literal["admin", "analyst", "viewer"]


class UserStatusUpdate(BaseModel):
    is_active: bool