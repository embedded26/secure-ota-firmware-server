"""Administrator endpoints (X-API-Key): releases and device registry."""

import errno
import logging
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ota_server.api.deps import hash_token
from ota_server.config import get_settings
from ota_server.db.models import Device, Release
from ota_server.db.session import get_db
from ota_server.logging_config import log_extra
from ota_server.schemas import (
    DeviceCreate,
    DeviceCreated,
    DeviceOut,
    ProtocolCount,
    ReleaseOut,
    ReleaseStats,
    ReleaseUpdate,
)
from ota_server.services.releases import ReleaseError, ReleaseService
from ota_server.services.signing import SigningError

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1", tags=["admin"])

ALLOWED_TRANSITIONS = {
    "draft": {"active", "revoked"},
    "active": {"paused", "revoked"},
    "paused": {"active", "revoked"},
    "revoked": set(),
}


def _release(db: Session, release_id: int) -> Release:
    release = db.get(Release, release_id)
    if release is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "release not found")
    return release


@router.post("/releases", response_model=ReleaseOut, status_code=status.HTTP_201_CREATED)
def upload_release(
    product: str = Form(pattern=r"^[a-zA-Z0-9_.-]+$", max_length=64),
    version: str = Form(max_length=64),
    hw_revisions: str = Form(description="Comma-separated hardware revisions, e.g. 'revA,revB'"),
    notes: str = Form(default="", max_length=4000),
    min_from_version: str | None = Form(default=None, max_length=64),
    v1_signature: str | None = Form(
        default=None, max_length=128, description="Offline signature for v1 devices"
    ),
    firmware: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    revs = [r.strip() for r in hw_revisions.split(",") if r.strip()]
    try:
        return ReleaseService(db, settings).create(
            product,
            version,
            revs,
            firmware.file,
            notes,
            min_from_version or None,
            v1_signature or None,
        )
    except SigningError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    except ReleaseError as exc:
        code = status.HTTP_409_CONFLICT if "exists" in str(exc) else 422
        raise HTTPException(code, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    except OSError as exc:
        if exc.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        log.error("no space left for firmware", extra=log_extra(path=settings.storage_dir))
        raise HTTPException(
            status.HTTP_507_INSUFFICIENT_STORAGE, "no space left for firmware"
        ) from None


@router.get("/releases", response_model=list[ReleaseOut])
def list_releases(product: str | None = None, db: Session = Depends(get_db)):
    q = select(Release).order_by(Release.id.desc())
    if product:
        q = q.where(Release.product == product)
    return db.scalars(q).all()


@router.get("/releases/{release_id}", response_model=ReleaseOut)
def get_release(release_id: int, db: Session = Depends(get_db)):
    return _release(db, release_id)


@router.patch("/releases/{release_id}", response_model=ReleaseOut)
def update_release(release_id: int, body: ReleaseUpdate, db: Session = Depends(get_db)):
    # Locked, so that a change at the same moment cannot undo a revocation.
    release = db.get(Release, release_id, with_for_update=True)
    if release is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "release not found")
    if body.status and body.status != release.status:
        if body.status not in ALLOWED_TRANSITIONS[release.status]:
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"cannot change status {release.status} -> {body.status}"
            )
        release.status = body.status
        release.status_reason = "manual"
    if body.rollout_percent is not None:
        if release.status == "revoked":
            raise HTTPException(status.HTTP_409_CONFLICT, "release is revoked")
        release.rollout_percent = body.rollout_percent
    if body.notes is not None:
        release.notes = body.notes
    db.commit()
    db.refresh(release)
    return release


@router.get("/releases/{release_id}/stats", response_model=ReleaseStats)
def release_stats(release_id: int, db: Session = Depends(get_db)):
    _release(db, release_id)
    counts = ReleaseService(db, get_settings()).stats(release_id)
    failures = counts.get("failed", 0) + counts.get("rolled_back", 0)
    done = failures + counts.get("installed", 0)
    return ReleaseStats(
        release_id=release_id,
        counts=counts,
        failure_rate=round(failures / done, 4) if done else None,
    )


@router.post("/devices", response_model=DeviceCreated, status_code=status.HTTP_201_CREATED)
def register_device(body: DeviceCreate, db: Session = Depends(get_db)):
    token = secrets.token_urlsafe(32)
    device = Device(**body.model_dump(), token_hash=hash_token(token))
    db.add(device)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "device already registered") from None
    db.refresh(device)
    return DeviceCreated(**DeviceOut.model_validate(device).model_dump(), token=token)


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(
    product: str | None = None,
    version: str | None = None,
    protocol: Literal["v1", "v2", "none"] | None = None,
    after_id: int = Query(default=0, ge=0, description="The last id of the previous page"),
    limit: int = Query(default=500, ge=1, le=10_000),
    db: Session = Depends(get_db),
):
    q = select(Device).where(Device.id > after_id).order_by(Device.id)
    if product:
        q = q.where(Device.product == product)
    if version:
        q = q.where(Device.current_version == version)
    if protocol:
        q = q.where(Device.update_protocol == (None if protocol == "none" else protocol))
    return db.scalars(q.limit(limit)).all()


@router.get("/devices/protocols", response_model=list[ProtocolCount])
def count_protocols(db: Session = Depends(get_db)):
    """Devices per product and update protocol: is anything left that needs v1?"""
    q = (
        select(
            Device.product,
            Device.update_protocol,
            func.count().label("devices"),
            func.max(Device.last_seen).label("last_seen"),
        )
        .group_by(Device.product, Device.update_protocol)
        .order_by(Device.product, Device.update_protocol)
    )
    return [ProtocolCount(**row._mapping) for row in db.execute(q)]


@router.post("/devices/{device_id}/rotate-token", response_model=DeviceCreated)
def rotate_token(device_id: int, db: Session = Depends(get_db)):
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
    token = secrets.token_urlsafe(32)
    device.token_hash = hash_token(token)
    db.commit()
    return DeviceCreated(**DeviceOut.model_validate(device).model_dump(), token=token)


@router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_device(device_id: int, db: Session = Depends(get_db)):
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
    db.delete(device)
    db.commit()
