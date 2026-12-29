"""Device-facing endpoints (bearer token + X-Device-Id)."""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ota_server.api.deps import current_device
from ota_server.config import get_settings
from ota_server.db.models import Device, Release
from ota_server.db.session import get_db
from ota_server.schemas import CheckRequest, CheckResponse, Manifest, ReportRequest
from ota_server.services import rollout
from ota_server.services.releases import ReleaseService, signed_fields
from ota_server.services.storage import BlobStore

router = APIRouter(prefix="/device/v1", tags=["device"])


@router.post("/check", response_model=CheckResponse)
def check(
    body: CheckRequest, device: Device = Depends(current_device), db: Session = Depends(get_db)
):
    settings = get_settings()
    device.current_version = body.current_version
    device.update_protocol = "v1"
    db.commit()
    if not settings.ota_v1_enabled:
        # Not "no update": this device was left behind, and it shows up as v1 in the inventory.
        raise HTTPException(status.HTTP_410_GONE, "v1 update checks are switched off")
    service = ReleaseService(db, settings)
    release = service.candidate_for(device, body.current_version, lambda r: bool(r.signature))
    if release is None:
        return CheckResponse(update_available=False)
    service.record_offer(device, release)
    return CheckResponse(
        update_available=True,
        manifest=Manifest(
            release_id=release.id,
            product=release.product,
            version=release.version,
            sha256=release.sha256,
            size_bytes=release.size_bytes,
            url=f"{settings.public_base_url.rstrip('/')}/device/v1/firmware/{release.id}",
            signature=release.signature,
            signed_fields=signed_fields(release),
        ),
    )


@router.get("/firmware/{release_id}")
def download(
    release_id: int, device: Device = Depends(current_device), db: Session = Depends(get_db)
):
    release = db.get(Release, release_id)
    if (
        release is None
        or release.product != device.product
        or release.status != "active"
        or device.hw_revision not in release.hw_revisions
        or not rollout.in_rollout(device.device_uid, release.id, release.rollout_percent)
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "firmware not available")
    path = BlobStore(get_settings().storage_dir).path_for(release.sha256)
    if not path.exists():
        raise HTTPException(status.HTTP_410_GONE, "firmware blob missing")
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=f"{release.product}-{release.version}.bin",
        headers={"X-Firmware-SHA256": release.sha256},
    )


@router.post("/report", status_code=status.HTTP_202_ACCEPTED)
def report(
    body: ReportRequest, device: Device = Depends(current_device), db: Session = Depends(get_db)
):
    release = db.get(Release, body.release_id)
    service = ReleaseService(db, get_settings())
    # Paused and revoked releases stay reportable: the device may already be installing.
    if release is None or not service.was_offered(device, release):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "release not found")
    service.record(device, release, body.status, body.detail)
    return {"accepted": True}
