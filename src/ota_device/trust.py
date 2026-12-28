"""Metadata verification on the device. Written from the specification, without `tuf`."""

import hashlib
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ota_device.store import RecordStore

MAX_ROOT_BYTES = 4096  # it is stored in the trust record
MAX_TIMESTAMP_BYTES = 1024
MAX_LISTED_BYTES = 64 * 1024
MAX_ROOT_STEPS = 32
MAX_VERSION = 2**31 - 1
# Storing the attested time at every check would wear out flash for no benefit.
TIME_STEP = 3600
TIME = "x-ota-time"


class Rejected(Exception):  # noqa: N818 (a verdict)
    """The server's answer is not trustworthy or not usable. `reason` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class Transport(Protocol):
    def metadata(self, name: str, limit: int) -> bytes | None:
        """The file, None if it does not exist. Reads at most limit + 1 bytes."""

    def check(self, version: str, nonce: str) -> dict[str, Any]: ...


# ---- encoding ----


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _no_fraction(text: str) -> None:
    raise ValueError(f"number {text} is not an integer")


def canonical(value: object) -> bytes:
    """Canonical JSON. Equal to `json.dumps` once control characters are ruled out."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if "\\" in text.replace("\\\\", "").replace('\\"', ""):
        raise ValueError("control character in a string")
    return text.encode()


def _parse(data: bytes, kind: str, product: str) -> dict[str, Any]:
    try:
        envelope = json.loads(
            data,
            object_pairs_hook=_no_duplicates,
            parse_float=_no_fraction,
            parse_constant=_no_fraction,
        )
        signed = envelope["signed"]
        if signed["_type"] != kind:
            raise Rejected("wrong-type", f"expected {kind}")
        if signed["x-product"] != product:
            raise Rejected("wrong-product")
        version = 1 if kind == TIME else signed["version"]
        if type(version) is not int or not 1 <= version <= MAX_VERSION:
            raise ValueError("version")
        signatures = {s["keyid"]: s["sig"] for s in envelope["signatures"]}
        if len(signatures) != len(envelope["signatures"]):
            raise ValueError("two signatures with one key ID")
        return {"signed": signed, "signatures": signatures, "payload": canonical(signed)}
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
        raise Rejected("malformed", f"{kind}: {exc}") from None


def _seconds(text: object) -> int:
    try:
        parsed = datetime.strptime(str(text), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise Rejected("malformed", "time") from None
    return int(parsed.replace(tzinfo=UTC).timestamp())


# ---- signatures ----


def key_id(key: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(key)).hexdigest()


def _check_roles(root: dict[str, Any]) -> None:
    """A stored root must be usable, or the device could never leave it again."""
    try:
        for role in ("root", "targets", "snapshot", "timestamp"):
            entry = root["roles"][role]
            keys = {k for k in entry["keyids"] if key_id(root["keys"][k]) == k}
            if type(entry["threshold"]) is not int or not 1 <= entry["threshold"] <= len(keys):
                raise ValueError(f"{role} threshold")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Rejected("malformed", f"root: {exc}") from None
    _seconds(root.get("x-issued"))
    _seconds(root.get("expires"))


def _valid_signers(root: dict[str, Any], role: str, file: dict[str, Any]) -> list[str]:
    """Key IDs of the role with a valid signature. Raises if they miss the threshold."""
    try:
        entry = root["roles"][role]
        good = []
        for keyid in sorted(set(entry["keyids"])):
            key, signature = root["keys"][keyid], file["signatures"].get(keyid)
            if signature is None or key["scheme"] != "ed25519" or key_id(key) != keyid:
                continue
            public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["keyval"]["public"]))
            try:
                public.verify(bytes.fromhex(signature), file["payload"])
            except InvalidSignature:
                continue
            good.append(keyid)
        threshold = entry["threshold"]
        if type(threshold) is not int or threshold < 1:
            raise ValueError("threshold")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Rejected("malformed", f"{role} keys: {exc}") from None
    if len(good) < threshold:
        raise Rejected("bad-signature", f"{role}: {len(good)} of {threshold}")
    return good


# ---- state ----


@dataclass
class Anchor:
    """A value that must not go back, and the keys that vouched for it."""

    role: str
    value: int
    signers: list[str]
    digest: str = ""

    def binding(self, root: dict[str, Any]) -> bool:
        """False once its signers can no longer produce trusted files for the role."""
        entry = root["roles"][self.role]
        return len(set(self.signers) & set(entry["keyids"])) >= entry["threshold"]


class TrustStore:
    """The trusted root and the anchors, in one power-safe record."""

    def __init__(self, records: RecordStore, product: str) -> None:
        self.records = records
        self.product = product
        self.root: dict[str, Any] = {}
        self.anchors: dict[str, Anchor] = {}
        self._saved: dict[str, Any] = {}

    def provision(self, root: bytes) -> None:
        """Factory state: the root compiled into the firmware."""
        self.root = _parse(root, "root", self.product)["signed"]
        self.anchors = {}
        self.save()

    def load(self) -> None:
        self._saved = self.records.load() or {}
        if not self._saved:
            raise Rejected("no-root", "the trust record is missing")
        self.root = self._saved["root"]
        self.anchors = {k: Anchor(*v) for k, v in self._saved["anchors"].items()}

    def save(self) -> None:
        anchors = {name: [a.role, a.value, a.signers, a.digest] for name, a in self.anchors.items()}
        value = {"root": self.root, "anchors": anchors}
        if value != self._saved:
            self.records.save(value)
            self._saved = value

    def anchor(self, name: str) -> Anchor | None:
        found = self.anchors.get(name)
        return found if found and found.binding(self.root) else None

    def advance(
        self, name: str, role: str, value: int, signers: list[str], digest: str = ""
    ) -> None:
        """Move an anchor forward, or refuse a value behind it."""
        old = self.anchor(name)
        if old and value < old.value:
            raise Rejected("rollback", f"{name} {value} is behind {old.value}")
        if old and value == old.value and digest != old.digest:
            raise Rejected("rollback", f"{name} {value} changed its content")
        if not old or value > old.value:
            self.anchors[name] = Anchor(role, value, signers, digest)


# ---- the update check ----


class TrustClient:
    def __init__(
        self,
        store: TrustStore,
        device_uid: str,
        clock: Callable[[], int] | None = None,
    ) -> None:
        """`clock` is the device's own clock in seconds, if it has one."""
        self.store = store
        self.device_uid = device_uid
        self.clock = clock

    def refresh(self, transport: Transport, version: str) -> tuple[dict[str, Any], dict | None]:
        """Run one check. Returns the verified target list and the server's offer."""
        self.store.load()
        self._update_root(transport)
        nonce = secrets.token_hex(16)
        answer = transport.check(version, nonce)
        try:
            targets = self._verify_chain(transport, answer, nonce)
        finally:
            # Also after a refusal: what was verified before it must not go back either.
            self.store.save()
        offer = answer.get("offer") if answer.get("update_available") is True else None
        return targets, offer

    def _update_root(self, transport: Transport) -> None:
        """Follow the chain of roots, one version at a time."""
        store = self.store
        for _ in range(MAX_ROOT_STEPS):
            version = store.root["version"] + 1
            data = transport.metadata(f"{version}.root.json", MAX_ROOT_BYTES)
            if data is None:
                return
            file = self._sized(data, MAX_ROOT_BYTES, "root")
            _valid_signers(store.root, "root", file)
            new = file["signed"]
            _valid_signers(new, "root", file)
            if new["version"] != version:
                raise Rejected("rollback", f"root {new['version']} instead of {version}")
            _check_roles(new)
            store.root = new
            store.save()

    def _sized(self, data: bytes, limit: int, kind: str) -> dict[str, Any]:
        if len(data) > limit:
            raise Rejected("too-large", kind)
        return _parse(data, kind, self.store.product)

    def _fetch_listed(self, transport: Transport, role: str, meta: Any) -> dict[str, Any]:
        """Fetch a file whose version, length and hash a verified file has fixed."""
        try:
            version, length, digest = meta["version"], meta["length"], meta["hashes"]["sha256"]
            if type(version) is not int or type(length) is not int:
                raise ValueError("version or length")
        except (KeyError, TypeError, ValueError) as exc:
            raise Rejected("malformed", f"{role} entry: {exc}") from None
        if length > MAX_LISTED_BYTES:
            raise Rejected("too-large", role)
        data = transport.metadata(f"{version}.{role}.json", length)
        if data is None:
            raise Rejected("missing", role)
        if len(data) != length or hashlib.sha256(data).hexdigest() != digest:
            raise Rejected("mix-and-match", f"{role} is not the listed file")
        file = _parse(data, role, self.store.product)
        if file["signed"]["version"] != version:
            raise Rejected("mix-and-match", f"{role} has another version")
        return file

    def _verify_time(self, answer: dict[str, Any], nonce: str) -> tuple[int, int]:
        """Returns (now, timestamp version the server vouches for)."""
        store = self.store
        file = _parse(json.dumps(answer.get("time")).encode(), TIME, store.product)
        signers = _valid_signers(store.root, "timestamp", file)
        signed = file["signed"]
        if signed.get("nonce") != nonce or signed.get("device") != self.device_uid:
            raise Rejected("replay", "the time statement answers another request")
        listed = signed.get("timestamp_version")
        if type(listed) is not int:
            raise Rejected("malformed", "timestamp_version")

        attested = _seconds(signed.get("time"))
        known = store.anchor("time")
        if not known or attested >= known.value + TIME_STEP:
            store.advance("time", "timestamp", attested, signers)
        floors = [a.value for n in ("time", "issued") if (a := store.anchor(n))]
        own = [self.clock()] if self.clock else []
        return max(attested, _seconds(store.root["x-issued"]), *floors, *own), listed

    @staticmethod
    def _check_fresh(signed: dict[str, Any], now: int) -> None:
        if _seconds(signed.get("expires")) <= now:
            raise Rejected("expired", signed["_type"])

    def _verify_chain(
        self, transport: Transport, answer: dict[str, Any], nonce: str
    ) -> dict[str, Any]:
        store = self.store
        now, vouched = self._verify_time(answer, nonce)
        # Not earlier: only now is a time from a replaced online key out of the picture.
        self._check_fresh(store.root, now)

        data = transport.metadata("timestamp.json", MAX_TIMESTAMP_BYTES)
        if data is None:
            raise Rejected("missing", "timestamp")
        file = self._sized(data, MAX_TIMESTAMP_BYTES, "timestamp")
        signers = _valid_signers(store.root, "timestamp", file)
        timestamp = file["signed"]
        self._check_fresh(timestamp, now)
        if timestamp["version"] < vouched:
            raise Rejected("replay", "older than the timestamp the server vouched for")
        entry = self._entry(timestamp, "snapshot.json")
        digest = hashlib.sha256(data).hexdigest()
        store.advance("timestamp", "timestamp", timestamp["version"], signers, digest)
        store.advance("snapshot", "timestamp", entry["version"], signers)

        file = self._fetch_listed(transport, "snapshot", entry)
        signers = _valid_signers(store.root, "snapshot", file)
        snapshot = file["signed"]
        self._check_fresh(snapshot, now)
        entry = self._entry(snapshot, "targets.json")
        store.advance("listed", "snapshot", entry["version"], signers)

        file = self._fetch_listed(transport, "targets", entry)
        signers = _valid_signers(store.root, "targets", file)
        targets = file["signed"]
        self._check_fresh(targets, now)
        store.advance("targets", "targets", targets["version"], signers)
        issued = _seconds(targets.get("x-issued"))
        known = store.anchor("issued")
        if not known or issued > known.value:
            store.advance("issued", "targets", issued, signers)
        if not isinstance(targets.get("targets"), dict):
            raise Rejected("malformed", "targets")
        return targets["targets"]

    @staticmethod
    def _entry(signed: dict[str, Any], name: str) -> dict[str, Any]:
        try:
            entry = signed["meta"][name]
            if type(entry["version"]) is int and 1 <= entry["version"] <= MAX_VERSION:
                return entry
        except (KeyError, TypeError):
            pass
        raise Rejected("malformed", f"entry for {name}")
