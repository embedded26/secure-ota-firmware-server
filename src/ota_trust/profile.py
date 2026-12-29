"""The project's TUF profile: how metadata is built and which rules it must meet.

`tuf` handles the format and the signature thresholds. This module adds the rules in
docs/update-trust.md that TUF leaves open. See that document for the reasons.
"""

import base64
import hashlib
import json
import secrets
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.exceptions import FormatError
from securesystemslib.formats import encode_canonical
from securesystemslib.signer import CryptoSigner, Key, SSlibKey
from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Signed,
    Snapshot,
    T,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer

from ota_server.services.semver import Version

PRODUCT = "x-product"
ISSUED = "x-issued"
HIGHEST_COUNTER = "x-highest-counter"
TIME_TYPE = "x-ota-time"
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
MAX_VERSION = 2**31 - 1
# Limits that devices enforce. Publishing more would cut the fleet off from updates.
MAX_METADATA_BYTES = 64 * 1024
MAX_ROOT_BYTES = 4096
ONLINE_ROLES = (Snapshot.type, Timestamp.type)


class ProfileError(ValueError):
    """The metadata breaks a rule of the profile."""


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def format_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime(TIME_FORMAT)


def parse_time(text: object) -> datetime:
    try:
        return datetime.strptime(str(text), TIME_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        raise ProfileError(f"invalid time: {text!r}") from None


def canonical(data: Any) -> bytes:
    """OLPC canonical JSON, the byte string that TUF signs."""
    try:
        text = encode_canonical(data)
    except FormatError as exc:  # such as a fraction, which this format does not have
        raise ProfileError(f"not canonical JSON: {exc}") from None
    assert text is not None
    return text.encode()


# ---- keys ----


def signer_from_seed(seed_b64: str) -> CryptoSigner:
    """Signer for a base64 Ed25519 private key, the format used in the server's settings."""
    try:
        seed = base64.b64decode(seed_b64, validate=True)
        private = Ed25519PrivateKey.from_private_bytes(seed)
    except ValueError:
        raise ProfileError("expected a base64-encoded 32-byte Ed25519 private key") from None
    return CryptoSigner(private)


def key_from_dict(data: Mapping[str, Any]) -> SSlibKey:
    """Public key from its JSON form, checked against the key ID it claims."""
    fields = dict(data)
    keyid = str(fields.pop("keyid", ""))
    try:
        key = SSlibKey.from_dict(keyid, fields)
    except (KeyError, ValueError, TypeError) as exc:
        raise ProfileError(f"invalid public key: {exc}") from None
    check_key(key)
    return key


def key_to_dict(key: Key) -> dict[str, Any]:
    return {"keyid": key.keyid, **key.to_dict()}


def check_key(key: Key) -> None:
    if (key.keytype, key.scheme) != ("ed25519", "ed25519"):
        raise ProfileError(f"key {key.keyid[:8]} is not an Ed25519 key")
    if key.unrecognized_fields or set(key.keyval) != {"public"}:
        raise ProfileError(f"key {key.keyid[:8]} has unknown fields")
    if key.keyid != key_id(key):
        # Otherwise one key under two IDs would count twice towards a threshold.
        raise ProfileError(f"key ID {key.keyid[:8]} does not match its public key")


def key_id(key: Key) -> str:
    return hashlib.sha256(canonical(key.to_dict())).hexdigest()


# ---- parsing and general rules ----


def dump(md: Metadata) -> bytes:
    return JSONSerializer(compact=True).serialize(md)


def parse(kind: type[T], data: bytes) -> Metadata[T]:
    if len(data) > MAX_METADATA_BYTES:
        raise ProfileError(f"{kind.type} metadata exceeds {MAX_METADATA_BYTES} bytes")
    try:
        md = Metadata.from_bytes(data)
    except (RepositoryError, ValueError, RecursionError) as exc:
        raise ProfileError(f"invalid {kind.type} metadata: {exc}") from None
    if not isinstance(md.signed, kind):
        raise ProfileError(f"expected {kind.type} metadata, got {md.signed.type}")
    return cast("Metadata[T]", md)


def _check_common(signed: Signed, product: str) -> None:
    if signed.unrecognized_fields.get(PRODUCT) != product:
        raise ProfileError(f"{signed.type} metadata is not for product {product!r}")
    if not 1 <= signed.version <= MAX_VERSION:
        raise ProfileError(f"{signed.type} version is out of range")


def verify(root: Root, role: str, md: Metadata) -> None:
    """Check the signature threshold that `root` sets for `role`."""
    try:
        root.verify_delegate(role, md.signed_bytes, md.signatures)
    except (RepositoryError, ValueError) as exc:
        raise ProfileError(str(exc)) from None


def missing_signatures(root: Root, role: str, md: Metadata) -> int:
    return root.get_verification_result(role, md.signed_bytes, md.signatures).missing


# ---- root ----


def new_root(
    product: str,
    keys: Mapping[str, Iterable[Key]],
    thresholds: Mapping[str, int],
    lifetime: timedelta,
    now: datetime | None = None,
) -> Metadata[Root]:
    """Unsigned version 1 root. `keys` maps "root", "targets" and "online" to public keys."""
    issued = now or utcnow()
    root = Root(
        expires=issued + lifetime,
        consistent_snapshot=True,
        unrecognized_fields={PRODUCT: product, ISSUED: format_time(issued)},
    )
    for name in ("root", "targets", "online"):
        set_role_keys(root, name, keys[name], thresholds.get(name, 1))
    check_root(root, product)
    return Metadata(root)


def set_role_keys(root: Root, name: str, keys: Iterable[Key], threshold: int) -> None:
    """Replace the keys of "root", "targets" or "online" (snapshot and timestamp together)."""
    keys = list(keys)
    for role in ONLINE_ROLES if name == "online" else (name,):
        for keyid in list(root.roles[role].keyids):
            root.revoke_key(keyid, role)
        for key in keys:
            root.add_key(key, role)
        root.roles[role].threshold = threshold


def check_root(root: Root, product: str) -> None:
    _check_common(root, product)
    parse_time(root.unrecognized_fields.get(ISSUED))
    if not root.consistent_snapshot:
        raise ProfileError("root must enable consistent snapshots")
    for keyid, key in root.keys.items():
        if key.keyid != keyid:
            raise ProfileError("root lists a key under the wrong ID")
        check_key(key)
    for name, role in root.roles.items():
        if not 1 <= role.threshold <= len(role.keyids):
            raise ProfileError(f"{name}: threshold {role.threshold} of {len(role.keyids)} keys")
        if not set(role.keyids) <= set(root.keys):
            raise ProfileError(f"{name} refers to an unknown key")
    if set(root.roles[Snapshot.type].keyids) != set(root.roles[Timestamp.type].keyids):
        raise ProfileError("snapshot and timestamp must use the same online keys")
    if any(root.roles[r].threshold != 1 for r in ONLINE_ROLES):
        raise ProfileError("the online threshold must be 1, the server signs with one key")
    groups = [set(root.roles[r].keyids) for r in (Root.type, Targets.type, Timestamp.type)]
    if len(set.union(*groups)) != sum(map(len, groups)):
        raise ProfileError("root, release and online keys must be different keys")


def check_root_signed(root: Metadata[Root], previous: Root | None, product: str) -> None:
    """Check a complete root: its own threshold, and that of the version it follows."""
    check_root(root.signed, product)
    if len(dump(root)) > MAX_ROOT_BYTES:
        raise ProfileError(f"root exceeds the {MAX_ROOT_BYTES} bytes that devices accept")
    expected = previous.version + 1 if previous else 1
    if root.signed.version != expected:
        raise ProfileError(f"expected root version {expected}, got {root.signed.version}")
    if previous:
        verify(previous, Root.type, root)
    verify(root.signed, Root.type, root)


# ---- targets ----


def target_name(product: str, version: str) -> str:
    return f"{product}-{version}.bin"


def new_targets(product: str, lifetime: timedelta, now: datetime | None = None) -> Targets:
    issued = now or utcnow()
    return Targets(
        expires=issued + lifetime,
        unrecognized_fields={PRODUCT: product, ISSUED: format_time(issued), HIGHEST_COUNTER: 0},
    )


def add_target(
    targets: Targets,
    version: str,
    hw_revisions: Iterable[str],
    image: bytes,
    security_counter: int,
    min_from_version: str | None = None,
) -> TargetFile:
    name = target_name(targets.unrecognized_fields[PRODUCT], version)
    target = TargetFile.from_data(name, image, ["sha256"])
    target.unrecognized_fields["custom"] = {
        "version": version,
        "hw_revisions": sorted(set(hw_revisions)),
        "min_from_version": min_from_version,
        "security_counter": security_counter,
    }
    fields = targets.unrecognized_fields
    fields[HIGHEST_COUNTER] = max(fields[HIGHEST_COUNTER], security_counter)
    targets.targets[name] = target
    return target


def highest_counter(targets: Targets) -> int:
    """Highest counter ever listed, also by targets that have been removed since.

    Devices that installed a removed release keep its counter in their fuses.
    """
    return targets.unrecognized_fields[HIGHEST_COUNTER]


def check_successor(targets: Targets, previous: Targets) -> None:
    """Refuse new entries that devices on an earlier release could not install."""
    highest = highest_counter(previous)
    if highest_counter(targets) < highest:
        raise ProfileError(f"{HIGHEST_COUNTER} must not go below {highest}")
    for name, target in targets.targets.items():
        counter = target.custom["security_counter"]
        old = previous.targets.get(name)
        if counter < highest and (old is None or counter < old.custom["security_counter"]):
            raise ProfileError(
                f"{name}: security counter {counter} is below {highest}, which an earlier"
                " release had; devices on that release would refuse it"
            )


def _check_target(name: str, target: TargetFile, product: str) -> tuple[Version, int]:
    custom = target.custom
    if not isinstance(custom, dict):
        raise ProfileError(f"{name}: missing custom fields")
    counter = custom.get("security_counter")
    revisions = custom.get("hw_revisions")
    minimum = custom.get("min_from_version")
    try:
        version = Version(str(custom.get("version")))
        if minimum is not None:
            Version(str(minimum))
    except ValueError as exc:
        raise ProfileError(f"{name}: {exc}") from None
    if name != target_name(product, custom["version"]):
        raise ProfileError(f"{name}: the name does not match product and version")
    if type(counter) is not int or not 0 <= counter <= MAX_VERSION:
        raise ProfileError(f"{name}: invalid security_counter")
    if (
        not isinstance(revisions, list)
        or not revisions
        or not all(isinstance(r, str) and r for r in revisions)
    ):
        raise ProfileError(f"{name}: invalid hw_revisions")
    if set(target.hashes) != {"sha256"} or target.length < 1:
        raise ProfileError(f"{name}: expected a length and one SHA-256 hash")
    return version, counter


def check_targets(targets: Targets, product: str) -> None:
    _check_common(targets, product)
    parse_time(targets.unrecognized_fields.get(ISSUED))
    highest = targets.unrecognized_fields.get(HIGHEST_COUNTER)
    if type(highest) is not int or not 0 <= highest <= MAX_VERSION:
        raise ProfileError(f"invalid {HIGHEST_COUNTER}")
    if targets.delegations is not None:
        raise ProfileError("delegated targets are not used")
    entries = sorted(_check_target(n, t, product) for n, t in targets.targets.items())
    for (older, low), (newer, high) in zip(entries, entries[1:], strict=False):
        if high < low:
            # Devices that confirmed `older` would refuse `newer` for good.
            raise ProfileError(f"{newer} has a lower security counter than {older}")
    if any(counter > highest for _, counter in entries):
        raise ProfileError(f"a target is above {HIGHEST_COUNTER}")


# ---- online metadata ----


def new_snapshot(
    product: str, version: int, targets_version: int, targets: bytes, expires: datetime
) -> Snapshot:
    return Snapshot(
        version=version,
        expires=expires,
        meta={"targets.json": MetaFile.from_data(targets_version, targets, ["sha256"])},
        unrecognized_fields={PRODUCT: product},
    )


def new_timestamp(
    product: str, version: int, snapshot_version: int, snapshot: bytes, expires: datetime
) -> Timestamp:
    return Timestamp(
        version=version,
        expires=expires,
        snapshot_meta=MetaFile.from_data(snapshot_version, snapshot, ["sha256"]),
        unrecognized_fields={PRODUCT: product},
    )


def time_statement(
    signer: CryptoSigner,
    product: str,
    device_uid: str,
    nonce: str,
    timestamp_version: int,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Signed answer to a device's nonce. `_type` keeps it apart from TUF metadata."""
    signed = {
        "_type": TIME_TYPE,
        PRODUCT: product,
        "device": device_uid,
        "nonce": nonce,
        "time": format_time(now or utcnow()),
        "timestamp_version": timestamp_version,
    }
    signature = signer.sign(canonical(signed))
    return {
        "signed": signed,
        "signatures": [{"keyid": signature.keyid, "sig": signature.signature}],
    }


def new_nonce() -> str:
    return secrets.token_hex(16)


def to_dict(md: Metadata) -> dict[str, Any]:
    return json.loads(dump(md))
