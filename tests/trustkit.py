"""A vendor with keys, and an update server that a test can turn hostile."""

import copy
import datetime as dt
import hashlib
import json
from collections.abc import Iterator
from typing import Any

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, Root, Snapshot, Targets, Timestamp

from ota_device.boot import Image
from ota_device.device import Device
from ota_trust import profile

PRODUCT = "node"
START = dt.datetime(2027, 1, 1, tzinfo=dt.UTC)
YEAR = dt.timedelta(days=365)


def new_key() -> CryptoSigner:
    return CryptoSigner.generate_ed25519()


def firmware(version: str, size: int = 700) -> bytes:
    seed = hashlib.sha256(version.encode()).digest()
    return (seed * (size // 32 + 1))[:size]


class Vendor:
    """Holds every key and signs what the test asks for, valid or not."""

    def __init__(self, product: str = PRODUCT, root_keys: list[CryptoSigner] | None = None):
        self.product = product
        self.now = START
        self.root_keys = root_keys or [new_key() for _ in range(3)]
        self.root_threshold = 2
        self.release = new_key()
        self.online = new_key()
        root = profile.new_root(
            product,
            {
                "root": [k.public_key for k in self.root_keys],
                "targets": [self.release.public_key],
                "online": [self.online.public_key],
            },
            {"root": self.root_threshold},
            YEAR,
            self.now,
        )
        self.roots = [self.sign(root.signed, *self.root_keys[:2])]
        self.targets = profile.new_targets(product, YEAR, self.now)
        self.images: dict[str, bytes] = {}
        self.versions = {"targets": 1, "snapshot": 0, "timestamp": 0}
        self.files: dict[str, bytes] = {"1.root.json": profile.dump(self.roots[0])}

    @staticmethod
    def sign(signed: Any, *signers: CryptoSigner) -> Metadata:
        md: Metadata = Metadata(copy.deepcopy(signed))
        for signer in signers:
            md.sign(signer, append=True)
        return md

    def add(self, version: str, counter: int = 0, hw=("revA",), minimum=None, image=None) -> bytes:
        data = image if image is not None else firmware(version)
        profile.add_target(self.targets, version, hw, data, counter, minimum)
        self.images[profile.target_name(self.product, version)] = data
        return data

    def rotate(self, root=None, release=None, online=None, signers=None, threshold=None) -> None:
        """Next root. Arguments are new key lists; `signers` overrides who signs it."""
        old_keys = self.root_keys[: self.root_threshold]
        new = copy.deepcopy(self.roots[-1].signed)
        new.version += 1
        new.expires = self.now + YEAR
        new.unrecognized_fields[profile.ISSUED] = profile.format_time(self.now)
        if root:
            self.root_keys = root
            self.root_threshold = threshold or self.root_threshold
        for name, keys, limit in (
            ("root", root, self.root_threshold),
            ("targets", release, 1),
            ("online", online, 1),
        ):
            if keys:
                profile.set_role_keys(new, name, [k.public_key for k in keys], limit)
        if release:
            self.release = release[0]
        if online:
            self.online = online[0]
        if signers is None:
            signers = {
                k.public_key.keyid: k for k in old_keys + self.root_keys[: self.root_threshold]
            }.values()
        self.roots.append(self.sign(new, *signers))
        self.files[f"{new.version}.root.json"] = profile.dump(self.roots[-1])

    def publish(self, lifetime: dt.timedelta = dt.timedelta(days=2), **overrides: int) -> None:
        """Sign targets, snapshot and timestamp. `overrides` force a version."""
        for role in self.versions:
            self.versions[role] = overrides.get(role, self.versions[role] + 1)
        expires = self.now + lifetime
        self.targets.version = self.versions["targets"]
        self.targets.expires = self.now + YEAR
        self.targets.unrecognized_fields[profile.ISSUED] = profile.format_time(self.now)
        targets = profile.dump(self.sign(self.targets, self.release))
        self.sign_online(targets, expires)

    def sign_online(self, targets: bytes, expires: dt.datetime) -> None:
        v = self.versions
        snapshot = profile.dump(
            self.sign(
                profile.new_snapshot(self.product, v["snapshot"], v["targets"], targets, expires),
                self.online,
            )
        )
        timestamp = profile.new_timestamp(
            self.product, v["timestamp"], v["snapshot"], snapshot, expires
        )
        self.files[f"{v['targets']}.targets.json"] = targets
        self.files[f"{v['snapshot']}.snapshot.json"] = snapshot
        self.files["timestamp.json"] = profile.dump(self.sign(timestamp, self.online))


class Server:
    """Serves a vendor's files to devices. Every answer can be replaced."""

    def __init__(self, vendor: Vendor, offer: str | None = None) -> None:
        self.vendor = vendor
        self.offer = offer
        self.files = vendor.files
        self.images = vendor.images
        self.time: dt.datetime | None = None
        self.time_key: CryptoSigner | None = None
        self.replayed_answer: dict | None = None
        self.last_answer: dict | None = None
        self.reports: list[tuple[int, str]] = []

    def metadata(self, name: str, limit: int) -> bytes | None:
        data = self.files.get(name)
        return None if data is None else data[: limit + 1]

    def check(self, version: str, nonce: str) -> dict[str, Any]:
        if self.replayed_answer:
            return self.replayed_answer
        timestamp = json.loads(self.files["timestamp.json"])["signed"]["version"]
        answer: dict[str, Any] = {
            "update_available": self.offer is not None and self.offer != version,
            "time": profile.time_statement(
                self.time_key or self.vendor.online,
                self.vendor.product,
                "dev-1",
                nonce,
                timestamp,
                self.time or self.vendor.now,
            ),
        }
        if answer["update_available"]:
            name = profile.target_name(self.vendor.product, str(self.offer))
            answer["offer"] = {"release_id": 7, "target": name, "url": ""}
        self.last_answer = answer
        return answer

    def firmware(self, offer: dict[str, Any]) -> Iterator[bytes]:
        data = self.images[offer["target"]]
        for start in range(0, len(data), 300):
            yield data[start : start + 300]

    def report(self, release_id: int, status: str, detail: str) -> None:
        self.reports.append((release_id, status))


def new_device(vendor: Vendor, version: str = "1.0.0", counter: int = 0, **kwargs) -> Device:
    """Device as it leaves the factory, with the vendor's first root."""
    device = Device("dev-1", vendor.product, "revA", slot_sectors=1, **kwargs)
    data = firmware(version)
    image = Image(version, hashlib.sha256(data).hexdigest(), len(data), counter)
    device.provision(vendor.files["1.root.json"], data, image)
    return device


__all__ = [
    "PRODUCT",
    "START",
    "YEAR",
    "Root",
    "Server",
    "Snapshot",
    "Targets",
    "Timestamp",
    "Vendor",
    "firmware",
    "new_device",
    "new_key",
]
