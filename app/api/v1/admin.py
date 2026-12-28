from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.v1.auth import require_roles
from app.database.connection import get_db
from app.models.entities import User, AuditLog
from app.schemas.admin import (
    AdminUserResponse,
    RoleUpdate,
    UserStatusUpdate,
)

router = APIRouter(
    prefix="/admin",
    tags=["Administration"]
)


@router.get("/dashboard")
def admin_dashboard(
    current_user: User = Depends(require_roles("admin"))
):
    return {
        "message": "Administrator access granted",
        "username": current_user.username,
        "role": current_user.role
    }


@router.get("/users", response_model=list[AdminUserResponse])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin"))
):
    return db.query(User).order_by(User.id).all()


@router.patch("/users/{user_id}/role", response_model=AdminUserResponse)
def update_user_role(
    user_id: int,
    payload: RoleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin"))
):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.id == current_user.id and payload.role != "admin":
        raise HTTPException(
            status_code=400,
            detail="You cannot remove your own administrator role"
        )

    old_role = user.role

    if old_role == "admin" and payload.role != "admin" and user.is_active:
        active_admins = db.query(User).filter(
            User.role == "admin",
            User.is_active.is_(True)
        ).count()

        if active_admins <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot demote the last active administrator"
            )

    user.role = payload.role

    db.add(AuditLog(
        user_id=current_user.id,
        action="user_role_updated",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=request.client.host if request.client else None,
        details={
            "username": user.username,
            "old_role": old_role,
            "new_role": payload.role
        }
    ))

    db.commit()
    db.refresh(user)

    return user


@router.patch("/users/{user_id}/status", response_model=AdminUserResponse)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin"))
):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.id == current_user.id and not payload.is_active:
        raise HTTPException(
            status_code=400,
            detail="You cannot deactivate your own account"
        )

    if user.role == "admin" and user.is_active and not payload.is_active:
        active_admins = db.query(User).filter(
            User.role == "admin",
            User.is_active.is_(True)
        ).count()

        if active_admins <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot deactivate the last active administrator"
            )

    old_status = user.is_active
    user.is_active = payload.is_active

    db.add(AuditLog(
        user_id=current_user.id,
        action="user_status_updated",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=request.client.host if request.client else None,
        details={
            "username": user.username,
            "old_status": old_status,
            "new_status": payload.is_active
        }
    ))

    db.commit()
    db.refresh(user)

    return user