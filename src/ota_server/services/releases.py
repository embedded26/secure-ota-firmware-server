"""Release creation, selection of the update for a device, and outcome reporting."""

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ota_server.config import Settings
from ota_server.db.models import Device, Release, UpdateEvent
from ota_server.logging_config import log_extra
from ota_server.services import rollout, signing
from ota_server.services.semver import Version
from ota_server.services.storage import BlobStore

log = logging.getLogger(__name__)


class ReleaseError(ValueError):
    pass


def signed_fields(release: Release) -> dict:
    """The exact fields covered by the signature. Devices rebuild this dict to verify."""
    return {
        "product": release.product,
        "version": release.version,
        "sha256": release.sha256,
        "size_bytes": release.size_bytes,
        "hw_revisions": sorted(release.hw_revisions),
        "min_from_version": release.min_from_version,
    }


class ReleaseService:
    def __init__(self, db: Session, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def create(
        self,
        product: str,
        version: str,
        hw_revisions: list[str],
        data: bytes,
        notes: str = "",
        min_from_version: str | None = None,
    ) -> Release:
        Version(version)
        if min_from_version:
            Version(min_from_version)
        if not data:
            raise ReleaseError("firmware image is empty")
        if len(data) > self.settings.max_firmware_mb * 1024 * 1024:
            raise ReleaseError(f"firmware exceeds {self.settings.max_firmware_mb} MB")
        if not hw_revisions:
            raise ReleaseError("at least one hardware revision is required")
        exists = self.db.scalar(
            select(Release.id).where(Release.product == product, Release.version == version)
        )
        if exists:
            raise ReleaseError(f"{product} {version} already exists")

        digest = signing.sha256_hex(data)
        BlobStore(self.settings.storage_dir).put(digest, data)
        release = Release(
            product=product,
            version=version,
            hw_revisions=sorted(set(hw_revisions)),
            min_from_version=min_from_version,
            sha256=digest,
            size_bytes=len(data),
            signature="",
            notes=notes,
        )
        key = signing.load_private_key(self.settings.ota_signing_key)
        release.signature = signing.sign(key, signed_fields(release))
        self.db.add(release)
        self.db.commit()
        self.db.refresh(release)
        log.info(
            "release created",
            extra=log_extra(product=product, version=version, sha256=digest, size=len(data)),
        )
        return release

    def candidate_for(self, device: Device, current: str) -> Release | None:
        """Highest active release newer than `current` that this device may install."""
        cur = Version(current)
        releases = self.db.scalars(
            select(Release).where(Release.product == device.product, Release.status == "active")
        ).all()
        eligible = [
            r
            for r in releases
            if Version(r.version) > cur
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
            release.status = "paused"
            release.status_reason = (
                f"auto-halted: {failures} failures / {failures + successes} reports"
            )
            self.db.commit()
            log.warning(
                "release auto-halted",
                extra=log_extra(release_id=release.id, failures=failures, successes=successes),
            )
