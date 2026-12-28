from app.services.access_control import restrict_assets
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.v1.auth import get_current_user, require_roles
from app.database.connection import get_db
from app.models.entities import Asset, User, Scan, AuditLog
from app.schemas.assets import (
    AssetCreate,
    AssetUpdate,
    AssetResponse,
)
from app.modules.web_scanner.scanner import validate_target
from app.modules.web_scanner.zap_scanner import validate_zap_target
from app.modules.web_scanner.external_https import (
    is_approved_external_target, validate_external_target
)


router = APIRouter(
    prefix="/assets",
    tags=["Asset Management"]
)


def validate_asset_target(asset_type: str, target: str) -> str:
    """Validate targets according to their registered asset type."""
    try:
        if asset_type.strip().lower() == "web_application":
            if is_approved_external_target(target):
                return validate_external_target(target)
            return validate_zap_target(target)

        return validate_target(target)

    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/", response_model=AssetResponse, status_code=201)
def create_asset(
    payload: AssetCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin"))
):
    validated_target = validate_asset_target(
        payload.asset_type,
        payload.target
    )

    if payload.owner_id is not None:
        owner = db.query(User).filter(
            User.id == payload.owner_id
        ).first()

        if not owner:
            raise HTTPException(
                status_code=404,
                detail="Asset owner not found"
            )

    asset_data = payload.model_dump()
    asset_data["target"] = validated_target

    asset = Asset(**asset_data)

    db.add(asset)
    db.flush()

    db.add(AuditLog(
        user_id=current_user.id,
        action="asset_created",
        resource_type="asset",
        resource_id=str(asset.id),
        ip_address=request.client.host if request.client else None,
        details={
            "name": asset.name,
            "target": asset.target,
            "asset_type": asset.asset_type
        }
    ))

    db.commit()
    db.refresh(asset)

    return asset


@router.get("/", response_model=list[AssetResponse])
def list_assets(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return restrict_assets(
        db.query(Asset), current_user
    ).order_by(Asset.id).all()


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: int,
    payload: AssetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin"))
):
    asset = db.query(Asset).filter(
        Asset.id == asset_id
    ).first()

    if not asset:
        raise HTTPException(
            status_code=404,
            detail="Asset not found"
        )

    updates = payload.model_dump(exclude_unset=True)

    if "name" in updates and updates["name"] is None:
        raise HTTPException(status_code=422, detail="Name cannot be null")

    if "asset_type" in updates and updates["asset_type"] is None:
        raise HTTPException(status_code=422, detail="Asset type cannot be null")

    if "target" in updates and updates["target"] is None:
        raise HTTPException(status_code=422, detail="Target cannot be null")

    effective_type = updates.get("asset_type", asset.asset_type)
    effective_target = updates.get("target", asset.target)

    if "asset_type" in updates or "target" in updates:
        updates["target"] = validate_asset_target(
            effective_type,
            effective_target
        )

    if "owner_id" in updates and updates["owner_id"] is not None:
        owner = db.query(User).filter(
            User.id == updates["owner_id"]
        ).first()

        if not owner:
            raise HTTPException(
                status_code=404,
                detail="Asset owner not found"
            )

    for field, value in updates.items():
        setattr(asset, field, value)

    db.add(AuditLog(
        user_id=current_user.id,
        action="asset_updated",
        resource_type="asset",
        resource_id=str(asset.id),
        ip_address=request.client.host if request.client else None,
        details={"updated_fields": list(updates.keys())}
    ))

    db.commit()
    db.refresh(asset)

    return asset


@router.delete("/{asset_id}")
def delete_asset(
    asset_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin"))
):
    asset = db.query(Asset).filter(
        Asset.id == asset_id
    ).first()

    if not asset:
        raise HTTPException(
            status_code=404,
            detail="Asset not found"
        )

    existing_scans = db.query(Scan).filter(
        Scan.asset_id == asset_id
    ).first()

    if existing_scans:
        raise HTTPException(
            status_code=409,
            detail="Cannot delete an asset with existing scan records"
        )

    db.add(AuditLog(
        user_id=current_user.id,
        action="asset_deleted",
        resource_type="asset",
        resource_id=str(asset.id),
        ip_address=request.client.host if request.client else None,
        details={"name": asset.name, "target": asset.target}
    ))

    db.delete(asset)
    db.commit()

    return {"message": "Asset deleted successfully"}
