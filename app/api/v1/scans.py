from app.modules.web_scanner.http_scanner import run_http_header_scan
from app.services.access_control import restrict_scans
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.v1.auth import get_current_user, require_roles
from app.database.connection import get_db
from app.models.entities import Asset, Scan, AuditLog, User, Vulnerability
from app.modules.web_scanner.scanner import run_nmap_scan
from app.modules.web_scanner.analyser import analyse_scan_results
from app.modules.web_scanner.zap_scanner import run_zap_scan
from app.schemas.scans import ScanCreate, ScanResponse
from app.modules.web_scanner.validation import validate_scan_request
from app.modules.web_scanner.external_https import (
    is_approved_external_target, validate_external_target, run_external_https_scan
)


router = APIRouter(
    prefix="/scans",
    tags=["Web Vulnerability Scanner"]
)


@router.post("/", response_model=ScanResponse, status_code=201)
def create_scan(
    payload: ScanCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst"))
):
    asset = db.query(Asset).filter(
        Asset.id == payload.asset_id
    ).first()

    if not asset:
        raise HTTPException(
            status_code=404,
            detail="Registered asset not found"
        )

    scan_type = payload.scan_type

    if current_user.role != "admin":
        if asset.owner_id != current_user.id:
            raise HTTPException(
                status_code=403,
                detail="You are not authorized to scan this asset"
            )

    try:
        if is_approved_external_target(asset.target):
            if scan_type != "http_headers" or asset.asset_type.strip().lower() != "web_application":
                raise ValueError("Approved external websites support HTTP header assessment only")
            validated_target = validate_external_target(asset.target)
        else:
            validated_target = validate_scan_request(
                asset_type=asset.asset_type,
                target=asset.target,
                scan_type=scan_type
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc)
        )

    scan = Scan(
        asset_id=asset.id,
        created_by=current_user.id,
        target=validated_target,
        scan_type=scan_type,
        status="running",
        started_at=datetime.now(timezone.utc)
    )

    db.add(scan)
    db.flush()

    db.add(AuditLog(
        user_id=current_user.id,
        action=f"{scan_type}_scan_started",
        resource_type="scan",
        resource_id=str(scan.id),
        ip_address=request.client.host if request.client else None,
        details={
            "asset_id": asset.id,
            "asset_name": asset.name,
            "target": asset.target,
            "scan_type": scan_type
        }
    ))

    db.commit()
    db.refresh(scan)

    try:
        if scan_type == "nmap":
            results = run_nmap_scan(validated_target)
            observations = analyse_scan_results(results)

            for observation in observations:
                component = (
                    f'{observation.get("protocol", "tcp")}/'
                    f'{observation.get("port")} '
                    f'({observation.get("service") or "unknown"})'
                )

                db.add(Vulnerability(
                    scan_id=scan.id,
                    title=observation["title"],
                    description=(
                        observation["description"]
                        + " Automated observation; not a confirmed vulnerability."
                    ),
                    severity=observation["severity"],
                    cvss_score=None,
                    affected_component=component,
                    remediation=observation["recommendation"],
                    status="requires_verification"
                ))

            results["security_observations"] = observations

        elif scan_type == "http_headers":
            if is_approved_external_target(validated_target):
                results = run_external_https_scan(validated_target)
            else:
                results = run_http_header_scan(validated_target)

            for observation in results.get("security_observations", []):
                db.add(Vulnerability(
                    scan_id=scan.id,
                    title=observation["title"],
                    description=observation["description"],
                    severity=observation["severity"],
                    cvss_score=None,
                    affected_component=observation["component"],
                    remediation=observation["recommendation"],
                    status="requires_verification"
                ))

        else:
            results = run_zap_scan(
                validated_target,
                timeout=300
            )

            for observation in results.get("security_observations", []):
                description = observation.get("description", "")
                evidence = observation.get("evidence", "")
                reference = observation.get("reference", "")

                details = (
                    f"{description}\n"
                    f"Evidence: {evidence}\n"
                    f"References: {reference}\n"
                    "Automated ZAP finding; manual verification required."
                )

                component = observation.get("component", asset.target)
                parameter = observation.get("parameter")

                if parameter:
                    component += f" (parameter: {parameter})"

                db.add(Vulnerability(
                    scan_id=scan.id,
                    title=observation["title"],
                    description=details,
                    severity=observation["severity"],
                    cvss_score=None,
                    affected_component=component,
                    remediation=observation.get("recommendation", ""),
                    status="requires_verification"
                ))

        scan.results = results
        scan.status = "completed"

    except Exception as exc:
        scan.status = "failed"
        scan.error_message = str(exc)

    finally:
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(scan)

    return scan


@router.get("/", response_model=list[ScanResponse])
def list_scans(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return restrict_scans(db.query(Scan), current_user).order_by(
        Scan.created_at.desc()
    ).all()


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    scan = restrict_scans(db.query(Scan), current_user).filter(
        Scan.id == scan_id
    ).first()

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found"
        )

    return scan



