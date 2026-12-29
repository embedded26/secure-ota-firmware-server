"""Attacks on the update path, and a comparison with the reference TUF client.

Each attack states what the attacker holds. Where an attack succeeds, the test says so: the
point is to show the real limits, not only the good news.
"""

import copy
import datetime as dt
import json
import random
import tempfile
from pathlib import Path

import pytest
from tuf.api.exceptions import DownloadError, DownloadHTTPError, RepositoryError
from tuf.api.metadata import Metadata
from tuf.ngclient import FetcherInterface, Updater

from ota_device.device import Device
from ota_device.trust import MAX_VERSION, Rejected, canonical
from ota_trust import profile
from tests.trustkit import START, Server, Vendor, firmware, new_device, new_key

HOUR = dt.timedelta(hours=1)
DAY = dt.timedelta(days=1)


@pytest.fixture
def vendor() -> Vendor:
    vendor = Vendor()
    vendor.add("1.0.0")
    vendor.add("1.1.0", counter=1)
    vendor.publish()
    return vendor


def refused(device: Device, server: Server, reason: str) -> None:
    before = device.version
    with pytest.raises(Rejected) as caught:
        device.power_on(server)
    assert caught.value.reason == reason, caught.value
    assert device.version == before


# ---- the network, no keys ----


def test_replaying_a_recorded_answer(vendor):
    device, server = new_device(vendor), Server(vendor)
    device.power_on(server)
    replay = Server(vendor)
    replay.replayed_answer = server.last_answer
    refused(device, replay, "replay")


def test_answer_made_for_another_device(vendor):
    device = new_device(vendor)
    device.client.device_uid = "dev-2"
    refused(device, Server(vendor), "replay")


def test_old_metadata_after_newer_was_seen(vendor):
    old = dict(vendor.files)
    vendor.publish()
    device = new_device(vendor)
    device.power_on(Server(vendor))
    server = Server(vendor)
    server.files = old
    refused(device, server, "rollback")


def test_old_timestamp_with_a_live_answer(vendor):
    """The files come from a cache that the attacker controls, the check goes through."""
    old = vendor.files["timestamp.json"]
    vendor.publish()
    server = Server(vendor, "1.1.0")
    honest = server.metadata
    server.metadata = lambda name, limit: old if name == "timestamp.json" else honest(name, limit)
    refused(new_device(vendor), server, "replay")


def test_frozen_server_state_expires(vendor):
    vendor.now = START + 3 * DAY
    refused(new_device(vendor), Server(vendor, "1.1.0"), "expired")


def test_expiry_never_stops_the_device_from_booting(vendor):
    device = new_device(vendor)
    vendor.now = START + dt.timedelta(days=4000)
    refused(device, Server(vendor, "1.1.0"), "expired")
    assert device.bootloader.boot()[0].version == "1.0.0"


@pytest.mark.parametrize("role", ["targets", "snapshot"])
def test_mixing_files_of_two_states(vendor, role):
    name = f"{vendor.versions[role]}.{role}.json"
    old = vendor.files[name]
    vendor.publish()
    vendor.files[f"{vendor.versions[role]}.{role}.json"] = old
    refused(new_device(vendor), Server(vendor, "1.1.0"), "mix-and-match")


def test_swapped_or_endless_image(vendor):
    name = "node-1.1.0.bin"
    for image in (firmware("evil"), firmware("1.1.0") + b"x" * 50_000, b""):
        server = Server(vendor, "1.1.0")
        server.images = {name: image}
        refused(new_device(vendor), server, "bad-image")


def test_endless_metadata(vendor):
    server = Server(vendor, "1.1.0")
    server.files = {**vendor.files, "2.root.json": b" " * 10**6}
    refused(new_device(vendor), server, "too-large")
    server.files = {**vendor.files, "timestamp.json": vendor.files["timestamp.json"] + b" " * 10**4}
    with pytest.raises(Rejected, match="too-large"):
        # The answer is made from the good file, only the download is padded.
        server.check = Server(vendor).check  # type: ignore[method-assign]
        new_device(vendor).power_on(server)


# ---- control of the server: its online key and its choice of offers ----


def test_server_cannot_list_its_own_firmware(vendor):
    evil = Vendor()
    evil.targets = copy.deepcopy(vendor.targets)
    evil.versions = dict(vendor.versions)
    evil.online = vendor.online  # stolen
    evil.add("9.9.9", image=firmware("evil"))
    evil.publish()
    server = Server(evil, "9.9.9")
    server.files = {**evil.files, "1.root.json": vendor.files["1.root.json"]}
    refused(new_device(vendor), server, "bad-signature")


@pytest.mark.parametrize(
    ("offer", "running", "counter", "reason"),
    [
        ("1.0.0", "1.0.5", 0, "downgrade"),  # an older version
        ("1.2.0", "1.0.0", 5, "downgrade"),  # newer version, but a counter below the device's
        ("2.0.0", "1.0.0", 0, "wrong-hardware"),
        ("3.0.0", "1.0.0", 0, "needs-intermediate"),
        ("4.0.0", "1.0.0", 0, "not-listed"),
    ],
)
def test_server_makes_a_harmful_offer(vendor, offer, running, counter, reason):
    vendor.add("1.2.0", counter=1)
    vendor.add("2.0.0", counter=1, hw=("revB",))
    vendor.add("3.0.0", counter=1, minimum="2.5.0")
    vendor.publish()
    refused(new_device(vendor, running, counter), Server(vendor, offer), reason)


def test_revoked_release_cannot_be_offered(vendor):
    del vendor.targets.targets["node-1.1.0.bin"]
    vendor.publish()
    refused(new_device(vendor), Server(vendor, "1.1.0"), "not-listed")


def test_stolen_online_key_can_withhold_updates_from_a_device_without_a_clock(vendor):
    """A known limit. A device with its own clock notices once the target list expires."""
    later = START + dt.timedelta(days=400)
    vendor.sign_online(vendor.files["2.targets.json"], START + dt.timedelta(days=4000))
    server = Server(vendor)
    server.time = START
    assert new_device(vendor).power_on(server) == "up-to-date"
    with_clock = new_device(vendor, clock=lambda: int(later.timestamp()))
    refused(with_clock, server, "expired")


@pytest.mark.parametrize("damage", ["versions", "time"])
def test_damage_by_a_stolen_online_key_ends_with_the_key(vendor, damage):
    """The thief pushes stored values to the limit, so that honest files look old."""
    thief = copy.deepcopy(vendor)
    server = Server(thief)
    if damage == "versions":
        thief.versions.update(snapshot=MAX_VERSION, timestamp=MAX_VERSION)
        thief.sign_online(thief.files["2.targets.json"], START + 2 * DAY)
        reason = "rollback"
    else:
        server.time = dt.datetime(2090, 1, 1, tzinfo=dt.UTC)
        reason = "expired"
    device = new_device(vendor)
    if damage == "versions":
        device.power_on(server)
    else:
        refused(device, server, "expired")
    vendor.publish()
    refused(device, Server(vendor, "1.1.0"), reason)

    vendor.rotate(online=[new_key()])
    vendor.publish()
    device.power_on(Server(vendor, "1.1.0"))
    assert device.version == "1.1.0"


# ---- stolen offline keys ----


def test_stolen_release_key_needs_the_server_and_ends_with_a_new_root(vendor):
    evil = copy.deepcopy(vendor)
    evil.add("1.5.0", counter=1, image=firmware("evil"))
    evil.online = new_key()  # does not have the server's
    evil.publish()
    device = new_device(vendor)
    refused(device, Server(evil, "1.5.0"), "bad-signature")

    # With both keys the thief wins until the device sees a new root.
    both = copy.deepcopy(evil)
    both.online = vendor.online
    both.publish()
    victim = new_device(vendor)
    victim.power_on(Server(both, "1.5.0"))
    assert victim.version == "1.5.0"

    vendor.rotate(release=[new_key()], online=[new_key()])
    vendor.publish()
    refused_by = new_device(vendor)
    server = Server(both, "1.5.0")
    server.files = {**both.files, "2.root.json": vendor.files["2.root.json"]}
    refused(refused_by, server, "bad-signature")


def test_revocation_does_not_reach_a_device_whose_connection_the_thief_controls(vendor):
    """A known limit of TUF: the device cannot follow a root that it never sees."""
    thief = copy.deepcopy(vendor)  # has the release and the online key
    vendor.rotate(release=[new_key()], online=[new_key()])
    vendor.publish()
    thief.add("1.5.0", counter=1, image=firmware("evil"))
    thief.publish(lifetime=dt.timedelta(days=4000))
    server = Server(thief, "1.5.0")  # answers 404 for 2.root.json, and stops the time
    server.time = START

    unprotected = new_device(vendor)
    unprotected.power_on(server)
    assert unprotected.version == "1.5.0"

    # Its own clock saves a device once the old root has expired.
    after = START + dt.timedelta(days=366)
    refused(new_device(vendor, clock=lambda: int(after.timestamp())), server, "expired")

    # So does having seen the new root before.
    informed = new_device(vendor)
    informed.power_on(Server(vendor))
    refused(informed, server, "bad-signature")


def test_one_root_key_of_two_is_not_enough(vendor):
    thief = copy.deepcopy(vendor)
    stolen = thief.root_keys[0]
    thief.rotate(root=[new_key()], release=[new_key()], threshold=1, signers=[stolen])
    refused(new_device(vendor), Server(thief, "1.1.0"), "bad-signature")


def test_new_root_needs_the_old_and_the_new_keys(vendor):
    fresh = [new_key(), new_key()]
    for signers in (fresh, vendor.root_keys[:2]):
        other = copy.deepcopy(vendor)
        other.rotate(root=fresh, signers=signers)
        refused(new_device(vendor), Server(other), "bad-signature")


def test_one_key_under_two_names_counts_once(vendor):
    """Built by hand, because the profile refuses to create it."""
    key = vendor.root_keys[0]
    root = copy.deepcopy(vendor.roots[0].signed)
    alias = copy.deepcopy(key.public_key)
    alias.keyid = "ab" * 32
    root.version = 2
    root.keys = {**root.keys, alias.keyid: alias}
    root.roles["root"].keyids = [key.public_key.keyid, alias.keyid]
    with pytest.raises(profile.ProfileError, match="does not match"):
        profile.check_root(root, "node")
    md = Vendor.sign(root, *vendor.root_keys[:2])
    raw = json.loads(profile.dump(md))
    signature = next(s for s in raw["signatures"] if s["keyid"] == key.public_key.keyid)
    raw["signatures"].append({**signature, "keyid": alias.keyid})
    vendor.files["2.root.json"] = json.dumps(raw).encode()
    refused(new_device(vendor), Server(vendor), "bad-signature")


def test_metadata_of_another_product_with_the_same_root_keys(vendor):
    other = Vendor("gateway", root_keys=vendor.root_keys)
    other.rotate()
    other.publish()
    server = Server(vendor)
    server.files = {**vendor.files, "2.root.json": other.files["2.root.json"]}
    refused(new_device(vendor), server, "wrong-product")


# ---- rotation without an attacker ----


def test_device_that_slept_through_many_rotations(vendor):
    device = new_device(vendor)
    for i in range(6):
        vendor.now += 200 * DAY
        roots = [new_key(), new_key()] if i % 2 else None
        vendor.rotate(root=roots, release=[new_key()], online=[new_key()])
    vendor.publish()
    device.power_on(Server(vendor, "1.1.0"))
    assert device.version == "1.1.0"
    device.trust.load()
    assert device.trust.root["version"] == 7


def test_adding_a_second_online_key_resets_nothing(vendor):
    """Files signed by the first key stay valid, so they must stay blocked when old."""
    old = dict(vendor.files)
    vendor.publish()
    device = new_device(vendor)
    device.power_on(Server(vendor))
    vendor.rotate(online=[vendor.online, new_key()])
    server = Server(vendor)
    server.files = {**old, "2.root.json": vendor.files["2.root.json"]}
    refused(device, server, "rollback")


# ---- the reference client ----


class Fetcher(FetcherInterface):
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def _fetch(self, url: str):
        data = self.files.get(url.rsplit("/", 1)[-1])
        if data is None:
            raise DownloadHTTPError("not found", 404)
        yield data


class ReferenceClient:
    """`tuf.ngclient` with the test's clock."""

    def __init__(self, root: bytes) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.root: bytes | None = root

    def timestamp_version(self) -> int:
        try:
            stored = Path(self.dir.name, "timestamp.json").read_bytes()
        except FileNotFoundError:
            return 0
        return Metadata.from_bytes(stored).signed.version

    def accepts(self, files: dict[str, bytes], now: dt.datetime) -> bool:
        try:
            updater = Updater(
                self.dir.name, "https://ota.example/", fetcher=Fetcher(files), bootstrap=self.root
            )
            self.root = None  # from now on it uses what it stored
            updater._trusted_set.reference_time = now
            updater.refresh()
        except (RepositoryError, DownloadError):
            return False
        return True


def accepts(device: Device, vendor: Vendor, files: dict[str, bytes]) -> bool:
    server = Server(vendor)
    server.files = files
    # The reference client has no signed time to compare with, so nothing is vouched for.
    server.vouched = 1
    try:
        device.power_on(server)
    except Rejected:
        return False
    return True


def mutate(rng: random.Random, vendor: Vendor, history: list[dict[str, bytes]]) -> dict[str, bytes]:
    """One thing an attacker or a careless operator could do to the served files."""
    files = dict(vendor.files)
    latest = {
        "timestamp": "timestamp.json",
        "snapshot": f"{vendor.versions['snapshot']}.snapshot.json",
        "targets": f"{vendor.versions['targets']}.targets.json",
    }
    role = rng.choice(list(latest))
    name = latest[role]
    action = rng.choice(["none", "replay", "drop", "flip", "unsign", "resign", "bump", "expire"])
    if action == "replay":
        # Roots stay: they are fetched by number, so an old one cannot be offered.
        files.update({k: v for k, v in rng.choice(history).items() if "root" not in k})
    elif action == "drop":
        del files[name]
    elif action == "flip":
        data = bytearray(files[name])
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(7)
        files[name] = bytes(data)
    elif action != "none":
        md = Metadata.from_bytes(files[name])
        if action == "bump":
            md.signed.version += rng.choice([-1, 1, 1000])
            md.signed.version = max(md.signed.version, 1)
        elif action == "expire":
            md.signed.expires = START
        key = {"unsign": None, "resign": new_key()}.get(
            action, vendor.release if role == "targets" else vendor.online
        )
        md = Vendor.sign(md.signed, *([key] if key else []))
        files[name] = profile.dump(md)
    return files


@pytest.mark.parametrize("seed", range(40))
def test_same_verdict_as_the_reference_client(seed):
    """Both clients see the same series of honest and damaged states.

    The device never accepts what the reference client refuses. It is stricter in one case:
    a new timestamp file under a version it already has. The reference client ignores the
    file and carries on with its stored copy. The device has no copy and reports it.
    """
    rng = random.Random(seed)
    vendor = Vendor()
    vendor.add("1.0.0")
    vendor.publish()
    device = new_device(vendor)
    reference = ReferenceClient(vendor.files["1.root.json"])
    history = [dict(vendor.files)]
    verdicts = set()
    for step in range(25):
        vendor.now += rng.choice([HOUR, DAY])
        if rng.random() < 0.2:
            vendor.rotate(
                release=[new_key()] if rng.random() < 0.5 else None,
                online=[new_key()] if rng.random() < 0.5 else None,
            )
        vendor.publish()
        history.append(dict(vendor.files))
        files = mutate(rng, vendor, history)
        known = reference.timestamp_version()
        expected = reference.accepts(files, vendor.now)
        if accepts(device, vendor, files) != expected:
            repeated = json.loads(files["timestamp.json"])["signed"]["version"] == known
            assert expected and repeated, f"step {step}"
        verdicts.add(expected)
    assert verdicts == {True, False}


def test_encoding_agrees_with_the_reference_library():
    for value in ({"b": [1, True, None], "a": 'q"\\u'}, {"é": "ü", "\\n": "\\"}, []):
        assert canonical(value) == profile.canonical(value)
    with pytest.raises(ValueError, match="control character"):
        canonical({"a": "line\nbreak"})


def test_stolen_online_key_can_offer_a_recalled_release(vendor):
    """A known limit, for devices that have not seen the newer list."""
    thief = copy.deepcopy(vendor)
    del vendor.targets.targets["node-1.1.0.bin"]
    vendor.publish()
    late, informed = new_device(vendor), new_device(vendor)
    informed.power_on(Server(vendor))
    late.power_on(Server(thief, "1.1.0"))
    assert late.version == "1.1.0"

    # Newer online files that point to the older list.
    thief.versions.update(snapshot=50, timestamp=50)
    thief.sign_online(thief.files["2.targets.json"], START + 2 * DAY)
    refused(informed, Server(thief, "1.1.0"), "rollback")
