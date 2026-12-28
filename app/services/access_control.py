from sqlalchemy.orm import Query

from app.models.entities import Asset, Scan, Vulnerability, User


def restrict_assets(query: Query, user: User) -> Query:
    """Restrict asset access according to ownership."""

    if user.role == "admin":
        return query

    return query.filter(Asset.owner_id == user.id)


def restrict_scans(query: Query, user: User) -> Query:
    """Restrict scan access to assigned assets."""

    if user.role == "admin":
        return query

    return query.join(
        Asset, Scan.asset_id == Asset.id
    ).filter(
        Asset.owner_id == user.id
    )


def restrict_vulnerabilities(query: Query, user: User) -> Query:
    """Restrict vulnerability access to assigned assets."""

    if user.role == "admin":
        return query

    return query.join(
        Scan, Vulnerability.scan_id == Scan.id
    ).join(
        Asset, Scan.asset_id == Asset.id
    ).filter(
        Asset.owner_id == user.id
    )
