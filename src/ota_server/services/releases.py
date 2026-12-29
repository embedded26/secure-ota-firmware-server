"""Release creation, selection of the update for a device, and outcome reporting."""

import logging
from collections.abc import Callable
from typing import BinaryIO

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ota_server.config import Settings
from ota_server.db.models import Device, Release, UpdateEvent
from ota_server.logging_config import log_extra
from ota_server.services import rollout, signing
from ota_server.services.semver import Version
from ota_server.services.storage import BlobStore, BlobTooLargeError
from ota_server.services.trust import TrustService

log = logging.getLogger(__name__)


class ReleaseError(ValueError):
    pass


def signed_fields(release: Release) -> dict:
    return signing.manifest_fields(
        release.product,
        release.version,
        release.sha256,
        release.size_bytes,
        release.hw_revisions,
        release.min_from_version,
    )


class ReleaseService:
    def __init__(self, db: Session, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def create(
        self,
        product: str,
        version: str,
        hw_revisions: list[str],
        image: BinaryIO,
        notes: str = "",
        min_from_version: str | None = None,
        v1_signature: str | None = None,
    ) -> Release:
        version = str(Version(version))  # without the spaces around it
        if min_from_version:
            min_from_version = str(Version(min_from_version))
        if not hw_revisions:
            raise ReleaseError("at least one hardware revision is required")
        exists = self.db.scalar(
            select(Release.id).where(Release.product == product, Release.version == version)
        )
        if exists:
            raise ReleaseError(f"{product} {version} already exists")

        limit_mb = self.settings.max_firmware_mb
        try:
            staged = BlobStore(self.settings.storage_dir).stage(image, limit_mb * 1024 * 1024)
        except BlobTooLargeError:
            raise ReleaseError(f"firmware exceeds {limit_mb} MB") from None
        with staged:
            if not staged.size:
                raise ReleaseError("firmware image is empty")
            release = Release(
                product=product,
                version=version,
                hw_revisions=sorted(set(hw_revisions)),
                min_from_version=min_from_version,
                sha256=staged.sha256,
                size_bytes=staged.size,
                signature="",
                notes=notes,
            )
            release.signature = self._v1_signature(release, v1_signature)
            staged.keep()
        self.db.add(release)
        try:
            self.db.commit()
        except IntegrityError:  # the same version was uploaded twice at the same moment
            self.db.rollback()
            raise ReleaseError(f"{product} {version} already exists") from None
        self.db.refresh(release)
        log.info(
            "release created",
            extra=log_extra(
                product=product,
                version=version,
                sha256=release.sha256,
                size=release.size_bytes,
            ),
        )
        return release

    def _v1_signature(self, release: Release, supplied: str | None) -> str:
        """Signature for v1 devices, or "" when the release is for v2 devices only."""
        if not self.settings.ota_v1_enabled:
            if supplied:
                raise ReleaseError("v1 is switched off (OTA_V1_ENABLED)")
            return ""
        if supplied:
            public = self.settings.ota_v1_public_key
            if not public and self.settings.ota_signing_key:
                key = signing.load_private_key(self.settings.ota_signing_key)
                public = signing.public_key_b64(key)
            if not public:
                raise ReleaseError("set OTA_V1_PUBLIC_KEY to accept offline v1 signatures")
            if not signing.verify(public, signed_fields(release), supplied):
                raise ReleaseError("v1_signature does not match this release")
            return supplied
        if not self.settings.ota_signing_key and TrustService(self.db, self.settings).has_root(
            release.product
        ):
            return ""
        key = signing.load_private_key(self.settings.ota_signing_key)
        return signing.sign(key, signed_fields(release))

    def candidate_for(
        self, device: Device, current: str, deliverable: Callable[[Release], bool]
    ) -> Release | None:
        """Highest active release newer than `current` that this device may install.

        `deliverable` tells whether the device's protocol can prove the release authentic.
        """
        cur = Version(current)
        releases = self.db.scalars(
            select(Release).where(Release.product == device.product, Release.status == "active")
        ).all()
        eligible = [
            r
            for r in releases
            if Version(r.version) > cur
            and deliverable(r)
            and device.hw_revision in r.hw_revisions
            and (r.min_from_version is None or cur >= Version(r.min_from_version))
            and rollout.in_rollout(device.device_uid, r.id, r.rollout_percent)
        ]
        return max(eligible, key=lambda r: Version(r.version), default=None)

    def was_offered(self, device: Device, release: Release) -> bool:
        return (
            self.db.scalar(
                select(UpdateEvent.id)
                .where(
                    UpdateEvent.device_id == device.id,
                    UpdateEvent.release_id == release.id,
                    UpdateEvent.status == "offered",
                )
                .limit(1)
            )
            is not None
        )

    def record_offer(self, device: Device, release: Release) -> None:
        """Remember the first offer. Devices may only report on releases they were offered."""
        if not self.was_offered(device, release):
            self.db.add(UpdateEvent(device_id=device.id, release_id=release.id, status="offered"))
            self.db.commit()

    def record(self, device: Device, release: Release, status: str, detail: str) -> None:
        self.db.add(
            UpdateEvent(device_id=device.id, release_id=release.id, status=status, detail=detail)
        )
        if status == "installed":
            device.current_version = release.version
        self.db.commit()
        if status in ("failed", "rolled_back", "installed"):
            self._maybe_halt(release)

    def stats(self, release_id: int) -> dict[str, int]:
        """Devices per status. Each device counts once, by its latest event."""
        latest = (
            select(func.max(UpdateEvent.id))
            .where(UpdateEvent.release_id == release_id)
            .group_by(UpdateEvent.device_id)
        )
        rows = self.db.execute(
            select(UpdateEvent.status, func.count())
            .where(UpdateEvent.id.in_(latest))
            .group_by(UpdateEvent.status)
        ).all()
        return {status: count for status, count in rows}

    def _maybe_halt(self, release: Release) -> None:
        if release.status != "active":
            return
        counts = self.stats(release.id)
        failures = counts.get("failed", 0) + counts.get("rolled_back", 0)
        successes = counts.get("installed", 0)
        if rollout.should_halt(
            failures,
            successes,
            self.settings.auto_halt_failure_rate,
            self.settings.auto_halt_min_reports,
        ):
            reason = f"auto-halted: {failures} failures / {failures + successes} reports"
            # Only if it is still active: it may have been revoked since it was read, and a
            # paused release can be activated again.
            halted = self.db.scalar(
                update(Release)
                .where(Release.id == release.id, Release.status == "active")
                .values(status="paused", status_reason=reason)
                .returning(Release.id)
            )
            self.db.commit()
            if halted is None:
                return
            log.warning(
                "release auto-halted",
                extra=log_extra(release_id=release.id, failures=failures, successes=successes),
            )
