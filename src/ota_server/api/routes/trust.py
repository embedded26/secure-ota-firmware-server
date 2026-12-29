"""Trust metadata: publishing (admin) and update checks for v2 devices."""

import re

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session
from tuf.api.metadata import Root, Targets, Timestamp

from ota_server.api.deps import current_device
from ota_server.config import get_settings
from ota_server.db.models import Device
from ota_server.db.session import get_db
from ota_server.schemas import (
    CheckV2Request,
    CheckV2Response,
    Offer,
    TrustBundle,
    TrustStatus,
)
from ota_server.services.releases import ReleaseService
from ota_server.services.trust import (
    TrustConflictError,
    TrustError,
    TrustService,
    TrustUnavailableError,
    online_signers,
)
from ota_trust import profile

admin_router = APIRouter(prefix="/api/v2", tags=["trust"])
device_router = APIRouter(prefix="/device/v2", tags=["device"])

# TUF file names with consistent snapshots: only the timestamp has no version.
_FILE = re.compile(r"^(?:(timestamp)|([1-9]\d{0,9})\.(root|targets|snapshot))\.json$")


def _status(service: TrustService, product: str) -> TrustStatus:
    md = service.current(product)
    if Root.type not in md:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "product has no trust metadata")
    return TrustStatus(
        product=product,
        versions={role: m.signed.version for role, m in md.items()},
        expires={role: m.signed.expires for role, m in md.items()},
        targets=sorted(md[Targets.type].signed.targets),
    )


@admin_router.get("/online-keys")
def list_online_keys() -> list[dict]:
    """Public halves of OTA_ONLINE_KEYS, to be listed in the root."""
    try:
        signers = online_signers(get_settings())
    except TrustUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    return [profile.key_to_dict(s.public_key) for s in signers]


@admin_router.get("/trust", response_model=list[TrustStatus])
def list_trust(db: Session = Depends(get_db)):
    service = TrustService(db, get_settings())
    return [_status(service, product) for product in service.products()]


@admin_router.get("/trust/{product}", response_model=TrustStatus)
def trust_status(product: str, db: Session = Depends(get_db)):
    return _status(TrustService(db, get_settings()), product)


@admin_router.post("/trust/{product}", response_model=TrustStatus)
def publish_trust(product: str, body: TrustBundle, db: Session = Depends(get_db)):
    service = TrustService(db, get_settings())
    try:
        service.publish(product, body.roots, body.targets)
    except TrustConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    except TrustError as exc:
        raise HTTPException(422, str(exc)) from None
    return _status(service, product)


@device_router.get("/metadata/{filename}")
def metadata(
    filename: str, device: Device = Depends(current_device), db: Session = Depends(get_db)
):
    match = _FILE.match(filename)
    body = None
    if match:
        service = TrustService(db, get_settings())
        if match[1]:
            body = service.body(device.product, Timestamp.type)
        elif int(match[2]) <= profile.MAX_VERSION:
            body = service.body(device.product, match[3], int(match[2]))
    if body is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "metadata not found")
    return Response(body, media_type="application/json")


@device_router.post("/check", response_model=CheckV2Response)
def check(
    body: CheckV2Request, device: Device = Depends(current_device), db: Session = Depends(get_db)
):
    settings = get_settings()
    device.current_version = body.current_version
    device.update_protocol = "v2"
    db.commit()
    trust = TrustService(db, settings)
    if not trust.has_root(device.product):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "product has no trust metadata")
    try:
        trust.renew(device.product)
        time = trust.attest_time(device, body.nonce)
    except TrustUnavailableError as exc:
        # Not "no update": the fleet is cut off from updates and someone has to act.
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None

    service = ReleaseService(db, settings)
    targets = trust.targets(device.product)
    release = service.candidate_for(device, body.current_version, lambda r: trust.lists(targets, r))
    if release is None:
        return CheckV2Response(update_available=False, time=time)
    service.record_offer(device, release)
    return CheckV2Response(
        update_available=True,
        offer=Offer(
            release_id=release.id,
            target=profile.target_name(release.product, release.version),
            url=f"{settings.public_base_url.rstrip('/')}/device/v1/firmware/{release.id}",
        ),
        time=time,
    )
