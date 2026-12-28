"""Trust metadata (docs/update-trust.md): check what is published, renew the online part.

The server verifies every root and target list before it stores one, so a mistake on the
release machine is refused here and not discovered by the fleet. It cannot create either.
"""

import logging
from datetime import UTC, datetime, timedelta

from securesystemslib.signer import CryptoSigner
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from tuf.api.metadata import Metadata, Root, Snapshot, TargetFile, Targets, Timestamp

from ota_server.config import Settings
from ota_server.db.models import Device, Release, TrustMetadata
from ota_server.logging_config import log_extra
from ota_trust import profile
from ota_trust.profile import ProfileError

log = logging.getLogger(__name__)

KINDS = {k.type: k for k in (Root, Targets, Snapshot, Timestamp)}
# A device may still be fetching the snapshot that an earlier timestamp named.
SNAPSHOTS_KEPT = 5
CLOCK_SKEW = timedelta(minutes=5)


class TrustError(ValueError):
    """The published metadata was refused."""


class TrustConflictError(TrustError):
    """Someone else published at the same time, or the version is not the next one."""


class TrustUnavailableError(RuntimeError):
    """Devices would refuse the current metadata, and only an operator can fix it."""


def online_signers(settings: Settings) -> list[CryptoSigner]:
    seeds = [s.strip() for s in settings.ota_online_keys.split(",") if s.strip()]
    try:
        return [profile.signer_from_seed(s) for s in seeds]
    except ProfileError as exc:
        raise TrustUnavailableError(f"OTA_ONLINE_KEYS: {exc}") from None


class TrustService:
    def __init__(self, db: Session, settings: Settings, now: datetime | None = None) -> None:
        self.db = db
        self.settings = settings
        self.now = now or datetime.now(UTC).replace(microsecond=0)

    # ---- reading ----

    def body(self, product: str, role: str, version: int | None = None) -> bytes | None:
        """Stored file; the newest one when no version is given."""
        q = select(TrustMetadata.body).where(
            TrustMetadata.product == product, TrustMetadata.role == role
        )
        if version is not None:
            q = q.where(TrustMetadata.version == version)
        return self.db.scalar(q.order_by(TrustMetadata.version.desc()).limit(1))

    def _latest(self, product: str, role: str) -> Metadata | None:
        body = self.body(product, role)
        return profile.parse(KINDS[role], body) if body is not None else None

    def has_root(self, product: str) -> bool:
        return self.body(product, Root.type) is not None

    def current(self, product: str) -> dict[str, Metadata]:
        found = {role: self._latest(product, role) for role in KINDS}
        return {role: md for role, md in found.items() if md is not None}

    def targets(self, product: str) -> dict[str, TargetFile]:
        md = self._latest(product, Targets.type)
        return md.signed.targets if md else {}

    @staticmethod
    def lists(targets: dict[str, TargetFile], release: Release) -> bool:
        """Whether the signed list contains exactly this release."""
        target = targets.get(profile.target_name(release.product, release.version))
        return target is not None and _matches(target, release)

    # ---- publishing ----

    def publish(self, product: str, roots: list[dict], targets: dict | None) -> None:
        """Store new roots and targets together, or nothing.

        They come as one unit because a new release key makes the old target list invalid.
        """
        try:
            self._stage(product, roots, targets)
            self._renew_online(product)
            self.db.commit()
        except IntegrityError:
            self.db.rollback()
            raise TrustConflictError("another publish happened at the same time, retry") from None
        except (ProfileError, TrustUnavailableError) as exc:
            self.db.rollback()
            raise TrustError(str(exc)) from None
        except TrustError:
            self.db.rollback()
            raise
        log.info(
            "trust metadata published",
            extra=log_extra(product=product, roots=len(roots), targets=targets is not None),
        )

    def _stage(self, product: str, roots: list[dict], targets: dict | None) -> None:
        root = self._latest(product, Root.type)
        for data in roots:
            md = _from_dict(Root, data)
            profile.check_root_signed(md, root.signed if root else None, product)
            self._check_issued(md)
            self._store(product, md)
            root = md
        if root is None:
            raise TrustError(f"{product} has no root yet, publish version 1 first")
        if root.signed.is_expired(self.now):
            raise TrustError("the newest root has expired")

        current = self._latest(product, Targets.type)
        if targets is not None:
            md = _from_dict(Targets, targets)
            profile.check_targets(md.signed, product)
            self._check_issued(md)
            self._check_images(product, md.signed)
            if current and md.signed.version <= current.signed.version:
                raise TrustConflictError(f"targets version must be above {current.signed.version}")
            # A list by a replaced key does not bind: a thief may have pushed the counter up.
            if current and not profile.missing_signatures(root.signed, Targets.type, current):
                profile.check_successor(md.signed, current.signed)
            self._store(product, md)
            current = md
        if current is None:
            raise TrustError("publish a target list together with the first root")
        # Also covers a new root that no longer trusts the key of the stored list.
        profile.verify(root.signed, Targets.type, current)
        if current.signed.is_expired(self.now):
            raise TrustError("the target list has expired")

    def _check_issued(self, md: Metadata) -> None:
        # Devices take this as proof of the time. A date in the future would make them
        # treat everything else as expired.
        issued = profile.parse_time(md.signed.unrecognized_fields[profile.ISSUED])
        if issued > self.now + CLOCK_SKEW:
            raise TrustError(f"{md.signed.type} was signed in the future, check the clock")

    def _check_images(self, product: str, targets: Targets) -> None:
        uploaded = {
            profile.target_name(r.product, r.version): r
            for r in self.db.scalars(select(Release).where(Release.product == product))
        }
        for name, target in targets.targets.items():
            if name not in uploaded:
                raise TrustError(f"{name}: upload the image before publishing it")
            if not _matches(target, uploaded[name]):
                raise TrustError(f"{name}: differs from the uploaded release")

    def _store(self, product: str, md: Metadata) -> None:
        self.db.add(
            TrustMetadata(
                product=product,
                role=md.signed.type,
                version=md.signed.version,
                body=profile.dump(md),
            )
        )
        self.db.flush()

    # ---- online metadata ----

    def _signer(self, root: Root) -> CryptoSigner:
        for signer in online_signers(self.settings):
            if signer.public_key.keyid in root.roles[Timestamp.type].keyids:
                return signer
        raise TrustUnavailableError("no key in OTA_ONLINE_KEYS is authorised by the current root")

    def _renew_online(self, product: str) -> None:
        """Sign a new snapshot and timestamp if the stored ones are wrong or half expired."""
        md = self.current(product)
        if Root.type not in md or Targets.type not in md:
            raise TrustUnavailableError(f"{product} has no trust metadata")
        root = md[Root.type].signed
        for role in (Root.type, Targets.type):
            if md[role].signed.is_expired(self.now):
                raise TrustUnavailableError(f"{role} metadata of {product} has expired")
        signer = self._signer(root)
        lifetime = timedelta(hours=self.settings.online_metadata_hours)

        def usable(role: str, names: Metadata, body: bytes) -> bool:
            old = md.get(role)
            if old is None or old.signed.expires < self.now + lifetime / 2:
                return False
            meta = (
                old.signed.meta["targets.json"]
                if role == Snapshot.type
                else old.signed.snapshot_meta
            )
            return (
                meta.version == names.signed.version
                and meta.length == len(body)
                and not profile.missing_signatures(root, role, old)
            )

        def renew(role: str, signed: Snapshot | Timestamp) -> None:
            new: Metadata = Metadata(signed)
            new.sign(signer)
            self._store(product, new)
            md[role] = new

        def next_version(role: str) -> int:
            # Minutes since 1970 at least. After a database restore, counting on from the old
            # backup would give versions that devices have already seen and refuse.
            last = md[role].signed.version if role in md else 0
            return max(last + 1, int(self.now.timestamp()) // 60)

        expires = self.now + lifetime
        targets = md[Targets.type]
        body = profile.dump(targets)
        if not usable(Snapshot.type, targets, body):
            version = next_version(Snapshot.type)
            renew(
                Snapshot.type,
                profile.new_snapshot(product, version, targets.signed.version, body, expires),
            )
        snapshot = md[Snapshot.type]
        body = profile.dump(snapshot)
        if not usable(Timestamp.type, snapshot, body):
            version = next_version(Timestamp.type)
            renew(
                Timestamp.type,
                profile.new_timestamp(product, version, snapshot.signed.version, body, expires),
            )
            self._prune(product, Timestamp.type, keep=1)
            self._prune(product, Snapshot.type, keep=SNAPSHOTS_KEPT)

    def _prune(self, product: str, role: str, keep: int) -> None:
        files = (TrustMetadata.product == product, TrustMetadata.role == role)
        newest = self.db.scalars(
            select(TrustMetadata.version)
            .where(*files)
            .order_by(TrustMetadata.version.desc())
            .limit(keep)
        ).all()
        # Versions have gaps, so count files and not version numbers.
        self.db.execute(delete(TrustMetadata).where(*files, TrustMetadata.version < newest[-1]))

    def renew(self, product: str) -> None:
        """Keep the online metadata fresh. Called by every update check, usually a no-op."""
        try:
            self._renew_online(product)
            self.db.commit()
        except IntegrityError:
            # Another server process renewed it first; its files are just as good.
            self.db.rollback()
        except TrustUnavailableError:
            self.db.rollback()
            raise

    def attest_time(self, device: Device, nonce: str) -> dict:
        md = self.current(device.product)
        return profile.time_statement(
            self._signer(md[Root.type].signed),
            device.product,
            device.device_uid,
            nonce,
            md[Timestamp.type].signed.version,
            self.now,
        )

    def products(self) -> list[str]:
        return list(
            self.db.scalars(
                select(TrustMetadata.product)
                .group_by(TrustMetadata.product)
                .order_by(func.min(TrustMetadata.id))
            )
        )


def _matches(target: TargetFile, release: Release) -> bool:
    custom = target.custom
    return (
        target.hashes["sha256"] == release.sha256
        and target.length == release.size_bytes
        and custom["hw_revisions"] == sorted(release.hw_revisions)
        and custom["min_from_version"] == release.min_from_version
    )


def _from_dict(kind: type, data: dict) -> Metadata:
    # Through bytes, so that size limits and format checks are the same everywhere.
    try:
        return profile.parse(kind, profile.canonical(data))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProfileError(f"invalid {kind.type} metadata: {exc}") from None  # type: ignore[attr-defined]
