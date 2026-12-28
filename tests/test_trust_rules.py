"""Each rule for metadata, broken on its own and signed with the right keys."""

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest

from ota_device.boot import Image, InstallError
from ota_device.trust import Rejected, TrustStore
from ota_server.config import get_settings
from ota_server.services.trust import TrustConflictError, TrustError, TrustService
from ota_trust import profile
from ota_trust.profile import ProfileError
from tests.trustkit import START, YEAR, Server, Vendor, firmware, new_device, new_key

Change = Callable[[dict[str, Any]], Any]


@pytest.fixture
def vendor() -> Vendor:
    vendor = Vendor()
    vendor.add("1.1.0")
    vendor.publish()
    return vendor


def sign_raw(signed: dict[str, Any], *signers) -> bytes:
    """Signs anything, unlike the library."""
    signatures = [
        {"keyid": s.public_key.keyid, "sig": s.sign(profile.canonical(signed)).signature}
        for s in signers
    ]
    return json.dumps({"signed": signed, "signatures": signatures}).encode()


def signed_part(data: bytes) -> dict[str, Any]:
    return json.loads(data)["signed"]


# ---- the device ----


def verdict(vendor: Vendor, server: Server | None = None) -> str:
    device = new_device(vendor)
    with pytest.raises(Rejected) as caught:
        device.power_on(server or Server(vendor, "1.1.0"))
    assert device.version == "1.0.0"
    return caught.value.reason


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda s: s.update(version=3), "rollback"),
        (lambda s: s.update(version="2"), "malformed"),
        (lambda s: s.update(version=True), "malformed"),
        (lambda s: s.update(version=2**31), "malformed"),
        (lambda s: s.update(_type="targets"), "wrong-type"),
        (lambda s: s["roles"].pop("snapshot"), "malformed"),
        (lambda s: s["roles"]["targets"].update(threshold=2), "malformed"),
        (lambda s: s["roles"]["timestamp"].update(threshold="1"), "malformed"),
        (lambda s: s["roles"]["timestamp"].update(keyids=["ab" * 32]), "malformed"),
        (lambda s: s["roles"]["root"].update(threshold=0), "malformed"),
        (lambda s: s["roles"]["root"].update(threshold="1"), "malformed"),
        (lambda s: s.pop("keys"), "malformed"),
        (lambda s: s.pop("x-issued"), "malformed"),
        (lambda s: s.update(expires="soon"), "malformed"),
    ],
)
def test_device_refuses_root(vendor, change: Change, reason):
    signed = copy.deepcopy(signed_part(vendor.files["1.root.json"]))
    signed["version"] = 2
    change(signed)
    vendor.files["2.root.json"] = sign_raw(signed, *vendor.root_keys[:2])
    device = new_device(vendor)
    with pytest.raises(Rejected) as caught:
        device.power_on(Server(vendor, "1.1.0"))
    assert caught.value.reason == reason
    # The unusable root was not stored, so a corrected one still gets through.
    del vendor.files["2.root.json"]
    vendor.rotate()
    device.power_on(Server(vendor, "1.1.0"))
    assert device.version == "1.1.0"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda s: s.pop("meta"), "malformed"),
        (lambda s: s["meta"]["snapshot.json"].update(version=0), "malformed"),
        (lambda s: s["meta"]["snapshot.json"].update(length="9"), "malformed"),
        (lambda s: s["meta"]["snapshot.json"].pop("hashes"), "malformed"),
        (lambda s: s["meta"]["snapshot.json"].update(length=10**6), "too-large"),
        (lambda s: s["meta"]["snapshot.json"].update(version=9), "missing"),
    ],
)
def test_device_refuses_timestamp(vendor, change: Change, reason):
    signed = signed_part(vendor.files["timestamp.json"])
    change(signed)
    vendor.files["timestamp.json"] = sign_raw(signed, vendor.online)
    assert verdict(vendor) == reason


def relist(vendor: Vendor, targets: bytes) -> None:
    """Let honest online metadata point to these bytes."""
    vendor.versions["snapshot"] += 1
    vendor.versions["timestamp"] += 1
    vendor.sign_online(targets, START + YEAR)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda s: s.update(version=8), "mix-and-match"),
        (lambda s: s.update(targets=[]), "malformed"),
        (lambda s: s["targets"]["node-1.1.0.bin"].update(length=0), "not-listed"),
        (lambda s: s["targets"]["node-1.1.0.bin"].update(length=True), "not-listed"),
        (lambda s: s["targets"]["node-1.1.0.bin"].update(length=5000), "bad-image"),
        (lambda s: s["targets"]["node-1.1.0.bin"].pop("custom"), "not-listed"),
        (
            lambda s: s["targets"]["node-1.1.0.bin"]["custom"].update(security_counter=-1),
            "not-listed",
        ),
        (lambda s: s["targets"]["node-1.1.0.bin"]["custom"].update(version="7.0.0"), "not-listed"),
    ],
)
def test_device_refuses_target_list(vendor, change: Change, reason):
    signed = signed_part(vendor.files["2.targets.json"])
    change(signed)
    relist(vendor, sign_raw(signed, vendor.release))
    assert verdict(vendor) == reason


@pytest.mark.parametrize(
    "damage",
    [
        lambda text: text.replace('"length":700', '"length":700.0'),
        lambda text: text.replace('"length":700', '"length":700,"length":700'),
        lambda text: text.replace('"length":700', '"length":NaN'),
        lambda text: "[" * 5000,
        lambda text: "[]",
        lambda text: "",
    ],
)
def test_device_refuses_ambiguous_json(vendor, damage: Callable[[str], str]):
    """Two parsers must never read one signed file in two ways."""
    text = vendor.files["2.targets.json"].decode()
    assert damage(text) != text
    relist(vendor, damage(text).encode())
    assert verdict(vendor) == "malformed"


def test_device_refuses_a_file_that_differs_in_one_byte(vendor):
    """The signature is still valid: only the listed hash gives it away."""
    text = vendor.files["2.targets.json"].decode()
    file = json.loads(text)
    signature = file["signatures"][0]["sig"]
    vendor.files["2.targets.json"] = text.replace(signature, signature.upper()).encode()
    assert verdict(vendor) == "mix-and-match"


def test_device_refuses_two_signatures_under_one_key_id(vendor):
    file = json.loads(vendor.files["2.targets.json"])
    file["signatures"] *= 2
    relist(vendor, json.dumps(file).encode())
    assert verdict(vendor) == "malformed"


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.update(timestamp_version="1"),
        lambda s: s.update(time="now"),
        lambda s: s.clear(),
    ],
)
def test_device_refuses_time_statement(vendor, change: Change):
    server = Server(vendor)
    honest = server.check

    def check(version, nonce):
        answer = honest(version, nonce)
        signed = answer["time"]["signed"]
        change(signed)
        return {**answer, "time": json.loads(sign_raw(signed, vendor.online))}

    server.check = check  # type: ignore[method-assign]
    assert verdict(vendor, server) == "malformed"


def test_device_refuses_offer_without_a_release_id(vendor):
    server = Server(vendor, "1.1.0")
    honest = server.check

    def check(version, nonce):
        answer = honest(version, nonce)
        answer["offer"]["release_id"] = "7"
        return answer

    server.check = check  # type: ignore[method-assign]
    assert verdict(vendor, server) == "malformed"


def test_device_without_a_trust_record(vendor):
    device = new_device(vendor)
    for sector in range(4):
        device.flash.erase(sector)
    with pytest.raises(Rejected, match="no-root"):
        device.power_on(Server(vendor, "1.1.0"))
    assert device.bootloader.boot()[0].version == "1.0.0"
    assert isinstance(device.trust, TrustStore)


def test_install_never_replaces_a_scheduled_trial(vendor):
    device = new_device(vendor)
    data = firmware("1.1.0")
    image = Image("1.1.0", "0" * 64, len(data), 0)
    device.bootloader.store.save({**device.bootloader.state, "trial": True})
    with pytest.raises(InstallError, match="already scheduled"):
        device.bootloader.install([data], image)


# ---- the profile, on the release machine and the server ----


def set_role(root, role: str, **values) -> None:
    for name, value in values.items():
        setattr(root.roles[role], name, value)


def share_key(root, source: str, target: str) -> None:
    root.roles[target].keyids.append(root.roles[source].keyids[0])


@pytest.mark.parametrize(
    ("change", "text"),
    [
        (lambda r: setattr(r, "consistent_snapshot", False), "consistent snapshots"),
        (lambda r: r.unrecognized_fields.update({"x-product": "other"}), "not for product"),
        (lambda r: r.unrecognized_fields.update({"x-issued": "yesterday"}), "invalid time"),
        (lambda r: setattr(r, "version", 2**31), "out of range"),
        (lambda r: set_role(r, "root", threshold=4), "threshold 4 of 3"),
        (lambda r: set_role(r, "targets", keyids=["ab" * 32]), "unknown key"),
        (lambda r: r.add_key(new_key().public_key, "snapshot"), "same online keys"),
        (lambda r: share_key(r, "root", "targets"), "must be different keys"),
        (lambda r: share_key(r, "targets", "root"), "must be different keys"),
        (lambda r: r.keys.update({"ab" * 32: new_key().public_key}), "wrong ID"),
    ],
)
def test_profile_refuses_root(vendor, change: Callable, text):
    root = copy.deepcopy(vendor.roots[0].signed)
    change(root)
    with pytest.raises(ProfileError, match=text):
        profile.check_root(root, "node")


def test_profile_refuses_two_online_signatures(vendor):
    root = copy.deepcopy(vendor.roots[0].signed)
    profile.set_role_keys(root, "online", [new_key().public_key for _ in range(2)], 2)
    with pytest.raises(ProfileError, match="online threshold"):
        profile.check_root(root, "node")


def test_profile_refuses_a_root_too_large_for_devices(vendor):
    root = copy.deepcopy(vendor.roots[0].signed)
    keys = [new_key() for _ in range(20)]
    profile.set_role_keys(root, "root", [k.public_key for k in keys], 1)
    with pytest.raises(ProfileError, match="4096 bytes"):
        profile.check_root_signed(Vendor.sign(root, *keys), None, "node")


NAME = "node-1.1.0.bin"


@pytest.mark.parametrize(
    ("change", "text"),
    [
        (lambda t: t.custom.update(version="1.1"), "invalid semantic version"),
        (lambda t: t.custom.update(version="1.2.0"), "does not match product"),
        (lambda t: t.custom.update(min_from_version="x"), "invalid semantic version"),
        (lambda t: t.custom.update(security_counter="1"), "security_counter"),
        (lambda t: t.custom.update(security_counter=True), "security_counter"),
        (lambda t: t.custom.update(hw_revisions=[]), "hw_revisions"),
        (lambda t: t.custom.update(hw_revisions="revA"), "hw_revisions"),
        (lambda t: t.hashes.update(md5="00"), "SHA-256"),
        (lambda t: t.unrecognized_fields.clear(), "custom fields"),
    ],
)
def test_profile_refuses_target(vendor, change: Callable, text):
    change(vendor.targets.targets[NAME])
    with pytest.raises(ProfileError, match=text):
        profile.check_targets(vendor.targets, "node")


def test_profile_remembers_the_counter_of_a_removed_target(vendor):
    vendor.add("1.2.0", counter=5)
    before = copy.deepcopy(vendor.targets)
    del vendor.targets.targets["node-1.2.0.bin"]
    assert profile.highest_counter(vendor.targets) == 5
    profile.check_successor(vendor.targets, before)  # 1.1.0 with counter 0 may stay

    forgetful = copy.deepcopy(vendor.targets)
    forgetful.unrecognized_fields["x-highest-counter"] = 0
    with pytest.raises(ProfileError, match="must not go below 5"):
        profile.check_successor(forgetful, before)
    vendor.add("1.3.0", counter=4)
    with pytest.raises(ProfileError, match="counter 4 is below 5"):
        profile.check_successor(vendor.targets, before)


@pytest.mark.parametrize("value", [None, True, "5", -1, 2**31])
def test_profile_refuses_highest_counter(vendor, value):
    vendor.targets.unrecognized_fields["x-highest-counter"] = value
    with pytest.raises(ProfileError, match="invalid x-highest-counter"):
        profile.check_targets(vendor.targets, "node")


def test_profile_refuses_a_target_above_the_highest_counter(vendor):
    vendor.targets.targets[NAME].custom["security_counter"] = 1
    with pytest.raises(ProfileError, match="above x-highest-counter"):
        profile.check_targets(vendor.targets, "node")


def test_profile_refuses_delegations(vendor):
    from tuf.api.metadata import Delegations

    vendor.targets.delegations = Delegations({}, {})
    with pytest.raises(ProfileError, match="delegated"):
        profile.check_targets(vendor.targets, "node")


def test_profile_refuses_unreadable_metadata(vendor):
    from tuf.api.metadata import Root

    with pytest.raises(ProfileError, match="exceeds"):
        profile.parse(Root, b" " * 70_000)
    with pytest.raises(ProfileError, match="invalid root"):
        profile.parse(Root, b"{}")
    with pytest.raises(ProfileError, match="expected root"):
        profile.parse(Root, vendor.files["timestamp.json"])


def test_profile_refuses_keys():
    good = profile.key_to_dict(new_key().public_key)
    assert profile.key_from_dict(good).keyid == good["keyid"]
    for change, text in (
        ({"keyid": "ab" * 32}, "does not match"),
        ({"scheme": "ecdsa-sha2-nistp256"}, "not an Ed25519 key"),
        ({"comment": "x"}, "unknown fields"),
        ({"keyval": {}}, "invalid public key"),
    ):
        with pytest.raises(ProfileError, match=text):
            profile.key_from_dict({**good, **change})
    for seed in ("", "short", "not base64!"):
        with pytest.raises(ProfileError, match="32-byte"):
            profile.signer_from_seed(seed)


# ---- the server's own rules ----


def test_server_refuses_incomplete_or_expired_trust(db, vendor, monkeypatch):
    import base64

    seed = base64.b64encode(vendor.online._private_key.private_bytes_raw()).decode()
    monkeypatch.setenv("OTA_ONLINE_KEYS", seed)
    get_settings.cache_clear()
    root = profile.to_dict(vendor.roots[0])
    empty = profile.new_targets("node", YEAR, START)
    empty.version = 1
    targets = profile.to_dict(vendor.sign(empty, vendor.release))

    def service(now=START) -> TrustService:
        return TrustService(db, get_settings(), now)

    for roots, listed, now, text in (
        ([], targets, START, "no root yet"),
        ([root], None, START, "together with the first root"),
        ([root], targets, START + 2 * YEAR, "root has expired"),
    ):
        with pytest.raises(TrustError, match=text):
            service(now).publish("node", roots, listed)
        assert not service().has_root("node")

    service().publish("node", [root], targets)
    vendor.now = START + YEAR / 2
    vendor.rotate()
    vendor.now = START + YEAR + YEAR / 4
    with pytest.raises(TrustError, match="target list has expired"):
        service(vendor.now).publish("node", [profile.to_dict(vendor.roots[1])], None)


def test_two_people_publish_at_once(db, vendor, monkeypatch):
    import base64

    seed = base64.b64encode(vendor.online._private_key.private_bytes_raw()).decode()
    monkeypatch.setenv("OTA_ONLINE_KEYS", seed)
    get_settings.cache_clear()
    root = profile.to_dict(vendor.roots[0])
    empty = profile.new_targets("node", YEAR, START)
    targets = profile.to_dict(vendor.sign(empty, vendor.release))
    late = TrustService(db, get_settings(), START)
    TrustService(db, get_settings(), START).publish("node", [root], targets)
    # The second one looked before the first one had stored anything.
    late.body = lambda *args: None  # type: ignore[method-assign]
    with pytest.raises(TrustConflictError, match="at the same time"):
        late.publish("node", [root], targets)
