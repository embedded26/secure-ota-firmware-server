"""The real server over HTTP: publishing, checks, rotation, the signing tool, and the move
of a v0.1.0 fleet to signed trust metadata."""

import base64
import datetime as dt
import hashlib
import json
import os
import sqlite3
import subprocess
import sys

import pytest
from sqlalchemy import delete, select

from ota_device.boot import Image
from ota_device.device import Device, ReportRefused
from ota_device.trust import Rejected
from ota_server.config import get_settings
from ota_server.db.models import TrustMetadata, UpdateEvent
from ota_server.services import signing
from ota_server.services.trust import TrustService
from ota_trust import cli, profile
from tests.test_api import activate, register, upload
from tests.test_attacks import ReferenceClient
from tests.trustkit import Vendor, firmware, new_key

BRIDGE = "1.1.0"


def seed_of(signer) -> str:
    raw = signer._private_key.private_bytes_raw()
    return base64.b64encode(raw).decode()


@pytest.fixture
def vendor(monkeypatch) -> Vendor:
    vendor = Vendor()
    vendor.now = profile.utcnow()
    vendor.roots, vendor.root_keys = [], [new_key() for _ in range(3)]
    root = profile.new_root(
        "node",
        {
            "root": [k.public_key for k in vendor.root_keys],
            "targets": [vendor.release.public_key],
            "online": [vendor.online.public_key],
        },
        {"root": 2},
        dt.timedelta(days=365),
    )
    vendor.roots = [vendor.sign(root.signed, *vendor.root_keys[:2])]
    vendor.targets = profile.new_targets("node", dt.timedelta(days=90))
    vendor.versions["targets"] = 0
    configure(monkeypatch, OTA_ONLINE_KEYS=seed_of(vendor.online))
    return vendor


def configure(monkeypatch, **env: str) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


def bundle(vendor: Vendor, first_root: int = 1, targets: bool = True) -> dict:
    if targets:
        vendor.versions["targets"] += 1
        vendor.targets.version = vendor.versions["targets"]
    return {
        "roots": [profile.to_dict(r) for r in vendor.roots[first_root - 1 :]],
        "targets": profile.to_dict(vendor.sign(vendor.targets, vendor.release))
        if targets
        else None,
    }


def publish(client, vendor: Vendor, status: int = 200, **kwargs):
    r = client.post("/api/v2/trust/node", json=bundle(vendor, **kwargs))
    assert r.status_code == status, r.text
    return r.json()


def release(client, vendor: Vendor, version: str, **kwargs) -> dict:
    data = vendor.add(version, **kwargs)
    r, _ = upload(client, version=version, data=data)
    assert r.status_code == 201, r.text
    activate(client, r.json()["id"])
    return r.json()


class Http:
    """Device transport over the test client."""

    def __init__(self, client, headers: dict[str, str]) -> None:
        self.client = client
        self.headers = headers

    def metadata(self, name, limit):
        r = self.client.get(f"/device/v2/metadata/{name}", headers=self.headers)
        return None if r.status_code == 404 else r.content[: limit + 1]

    def check(self, version, nonce):
        body = {"current_version": version, "nonce": nonce}
        r = self.client.post("/device/v2/check", json=body, headers=self.headers)
        assert r.status_code == 200, r.text
        return r.json()

    def firmware(self, offer):
        path = offer["url"].removeprefix(get_settings().public_base_url)
        r = self.client.get(path, headers=self.headers)
        assert r.status_code == 200, r.text
        yield r.content

    def report(self, release_id, status, detail):
        body = {"release_id": release_id, "status": status, "detail": detail}
        r = self.client.post("/device/v1/report", json=body, headers=self.headers)
        if r.status_code == 404:
            raise ReportRefused
        assert r.status_code == 202, r.text


def device(vendor: Vendor, version: str = "1.0.0") -> Device:
    data = firmware(version)
    made = Device("dev-0001", "node", "revA", slot_sectors=1)
    made.provision(
        profile.dump(vendor.roots[0]),
        data,
        Image(version, hashlib.sha256(data).hexdigest(), len(data), 0),
    )
    return made


# ---- updates over HTTP ----


def test_update_over_http(client, vendor):
    headers, _ = register(client)
    unit = device(vendor)
    release(client, vendor, "1.1.0", counter=3)
    publish(client, vendor)
    assert unit.power_on(Http(client, headers)) == "up-to-date"
    assert unit.version == "1.1.0" and unit.counter.value == 3
    known = client.get("/api/v1/devices").json()[0]
    assert known["current_version"] == "1.1.0" and known["update_protocol"] == "v2"


def test_a_refused_report_does_not_block_the_next_update(client, vendor, db):
    headers, _ = register(client)
    unit = device(vendor)
    release(client, vendor, "1.1.0")
    publish(client, vendor)

    class Restored(Http):
        """The server goes back to a backup from before the offer while the device restarts."""

        def firmware(self, offer):
            yield from super().firmware(offer)
            db.execute(delete(UpdateEvent))
            db.commit()

    assert unit.power_on(Restored(client, headers)) == "up-to-date"
    assert unit.version == "1.1.0"
    assert unit.bootloader.state["result"] is None

    release(client, vendor, "1.2.0")
    publish(client, vendor, first_root=2)
    assert unit.power_on(Http(client, headers)) == "up-to-date"
    assert unit.version == "1.2.0"


def test_a_report_that_failed_is_sent_after_the_next_reset(client, vendor):
    headers, _ = register(client)
    unit = device(vendor)
    release(client, vendor, "1.1.0")
    publish(client, vendor)

    class Lost(Http):
        def report(self, *args):
            raise ConnectionError

    assert unit.power_on(Lost(client, headers)) == "up-to-date"
    assert unit.bootloader.state["result"] is not None
    events = []

    class Recording(Http):
        def report(self, *args):
            events.append(args)
            super().report(*args)

    unit.power_on(Recording(client, headers))
    unit.power_on(Recording(client, headers))
    assert [status for _, status, _ in events] == ["installed"]


def test_reference_client_accepts_the_served_files(client, vendor):
    headers, _ = register(client)
    release(client, vendor, "1.1.0")
    publish(client, vendor)
    vendor.rotate(release=[new_key()])
    publish(client, vendor, first_root=2)
    transport = Http(client, headers)
    status = client.get("/api/v2/trust/node").json()["versions"]
    names = ["1.root.json", "2.root.json", "timestamp.json"]
    names += [f"{status[r]}.{r}.json" for r in ("snapshot", "targets")]
    files = {n: transport.metadata(n, 10**6) for n in names}
    reference = ReferenceClient(profile.dump(vendor.roots[0]))
    assert reference.accepts(files, dt.datetime.now(dt.UTC))


def test_only_signed_releases_are_offered(client, vendor):
    headers, _ = register(client)
    publish(client, vendor)
    r, _ = upload(client, version="1.1.0")
    activate(client, r.json()["id"])  # active on the server, but not in the signed list
    assert device(vendor).power_on(Http(client, headers)) == "up-to-date"


def test_rotation_of_every_key(client, vendor, monkeypatch):
    headers, _ = register(client)
    unit = device(vendor)
    release(client, vendor, "1.1.0")
    publish(client, vendor)
    unit.power_on(Http(client, headers))

    old = vendor.online
    vendor.rotate(root=[new_key(), new_key()], release=[new_key()], online=[new_key()])
    release(client, vendor, "1.2.0")
    # The server must be able to sign with the new online key before the root demands it.
    assert "OTA_ONLINE_KEYS" in publish(client, vendor, first_root=2, status=422)["detail"]
    vendor.versions["targets"] -= 1
    configure(monkeypatch, OTA_ONLINE_KEYS=f"{seed_of(old)},{seed_of(vendor.online)}")
    publish(client, vendor, first_root=2)
    unit.power_on(Http(client, headers))
    assert unit.version == "1.2.0"
    unit.trust.load()
    assert unit.trust.root["version"] == 2


def test_online_metadata_is_renewed_in_time(client, vendor, db):
    headers, _ = register(client)
    publish(client, vendor)
    settings, start = get_settings(), dt.datetime.now(dt.UTC).replace(microsecond=0)

    def version_at(hours: float) -> int:
        service = TrustService(db, settings, start + dt.timedelta(hours=hours))
        service.renew("node")
        return service.current("node")["timestamp"].signed.version

    first = version_at(0)
    assert version_at(20) == first
    second = version_at(30)
    assert second > first
    assert db.scalars(
        select(TrustMetadata.version).where(TrustMetadata.role == "timestamp")
    ).all() == [second]


def test_older_snapshots_stay_for_devices_in_the_middle_of_a_check(client, vendor, db):
    publish(client, vendor)
    start, versions = dt.datetime.now(dt.UTC).replace(microsecond=0), []
    for hours in range(0, 240, 30):
        service = TrustService(db, get_settings(), start + dt.timedelta(hours=hours))
        service.renew("node")
        versions.append(service.current("node")["snapshot"].signed.version)
    stored = select(TrustMetadata.version).where(TrustMetadata.role == "snapshot")
    assert sorted(db.scalars(stored)) == versions[-5:]


def test_versions_continue_after_a_restore_from_backup(client, vendor, db):
    """Devices have seen files that the restored database does not know."""
    publish(client, vendor)
    settings, now = get_settings(), dt.datetime.now(dt.UTC).replace(microsecond=0)
    backup = [(t.product, t.role, t.version, t.body) for t in db.scalars(select(TrustMetadata))]
    seen = TrustService(db, settings, now + dt.timedelta(days=5))
    seen.renew("node")
    newest = seen.current("node")["timestamp"].signed.version

    db.query(TrustMetadata).delete()
    db.add_all(TrustMetadata(product=p, role=r, version=v, body=b) for p, r, v, b in backup)
    db.commit()
    restored = TrustService(db, settings, now + dt.timedelta(days=6))
    restored.renew("node")
    assert restored.current("node")["timestamp"].signed.version > newest


def test_refuses_an_expired_target_list(client, vendor):
    headers, _ = register(client)
    publish(client, vendor)
    vendor.targets.expires = vendor.now - dt.timedelta(days=1)
    refuse(client, vendor, "expired", first_root=2)


def test_check_reports_expired_metadata_as_an_outage(client, vendor, db):
    """Not as "no update": the fleet is cut off from updates until someone signs."""
    headers, _ = register(client)
    publish(client, vendor)
    row = db.scalar(select(TrustMetadata).where(TrustMetadata.role == "targets"))
    vendor.targets.expires = vendor.now - dt.timedelta(days=1)
    row.body = profile.dump(vendor.sign(vendor.targets, vendor.release))
    db.commit()
    body = {"current_version": "1.0.0", "nonce": profile.new_nonce()}
    r = client.post("/device/v2/check", json=body, headers=headers)
    assert r.status_code == 503 and "expired" in r.json()["detail"]


def test_two_servers_that_renew_at_once(client, vendor, db):
    from ota_server.db.session import session_factory

    publish(client, vendor)
    later = dt.datetime.now(dt.UTC).replace(microsecond=0) + dt.timedelta(hours=40)
    one = TrustService(db, get_settings(), later)
    with session_factory()() as other_db:
        two = TrustService(other_db, get_settings(), later)
        stale = two.current("node")
        one.renew("node")
        two.current = lambda product: dict(stale)  # type: ignore[method-assign]
        two.renew("node")  # loses the race without an error
        del two.current
        assert two.body("node", "timestamp") == one.body("node", "timestamp")


# ---- what publishing refuses ----


def refuse(client, vendor, text: str, status: int = 422, **kwargs) -> None:
    before = client.get("/api/v2/trust/node").text
    detail = publish(client, vendor, status=status, **kwargs)["detail"]
    assert text in detail
    assert client.get("/api/v2/trust/node").text == before


def test_publishing_needs_the_api_key(client, vendor):
    client.headers["X-API-Key"] = "bad"
    assert client.post("/api/v2/trust/node", json=bundle(vendor)).status_code == 401
    assert client.get("/api/v2/online-keys").status_code == 401


@pytest.mark.parametrize("value", [1.5, 1e300, [[0.1]]])
def test_refuses_numbers_that_cannot_be_signed(client, value):
    r = client.post("/api/v2/trust/node", json={"roots": [{"signed": value}]})
    assert r.status_code == 422


def test_refuses_target_lists_that_devices_could_not_use(client, vendor):
    vendor.add("1.1.0")
    refuse(client, vendor, "upload the image")
    upload(client, version="1.1.0", data=b"something else")
    refuse(client, vendor, "differs from the uploaded release")
    vendor.targets.targets.clear()

    release(client, vendor, "1.2.0", counter=2)
    release(client, vendor, "1.3.0", counter=1)
    refuse(client, vendor, "lower security counter")
    vendor.targets.targets.clear()

    vendor.release = new_key()
    refuse(client, vendor, "signed by 0/1")


def test_fix_after_a_recall_reaches_devices_on_the_recalled_release(client, vendor):
    headers, _ = register(client)
    unit = device(vendor)
    release(client, vendor, "1.1.0", counter=5)
    publish(client, vendor)
    unit.power_on(Http(client, headers))
    assert unit.counter.value == 5

    del vendor.targets.targets["node-1.1.0.bin"]
    publish(client, vendor, first_root=2)
    release(client, vendor, "1.2.0", counter=0)
    refuse(client, vendor, "security counter 0 is below 5", first_root=2)
    vendor.targets.targets["node-1.2.0.bin"].custom["security_counter"] = 5
    publish(client, vendor, first_root=2)
    unit.power_on(Http(client, headers))
    assert unit.version == "1.2.0"


def test_counter_pushed_up_by_a_stolen_release_key_ends_with_the_key(client, vendor):
    vendor.targets.unrecognized_fields["x-highest-counter"] = profile.MAX_VERSION
    publish(client, vendor)
    vendor.targets.unrecognized_fields["x-highest-counter"] = 0
    release(client, vendor, "1.1.0", counter=1)
    refuse(client, vendor, "must not go below", first_root=2)
    vendor.rotate(release=[new_key()])
    publish(client, vendor, first_root=2)


def test_refuses_a_root_that_breaks_the_chain(client, vendor):
    publish(client, vendor)
    keys = vendor.root_keys
    vendor.rotate(root=[new_key(), new_key()], signers=keys[:2])
    refuse(client, vendor, "signed by 0/2", first_root=2)
    vendor.roots.pop()
    vendor.root_keys = keys
    vendor.rotate(release=[new_key()])
    # The stored list is signed by the old release key, so the root cannot come alone.
    refuse(client, vendor, "targets was signed by 0/1", first_root=2, targets=False)
    vendor.roots[-1].signed.version = 5
    refuse(client, vendor, "expected root version 2", first_root=2)


def test_refuses_repeated_versions_and_future_dates(client, vendor):
    publish(client, vendor)
    vendor.versions["targets"] -= 1
    refuse(client, vendor, "must be above 1", status=409, first_root=2)
    vendor.targets.unrecognized_fields[profile.ISSUED] = "2199-01-01T00:00:00Z"
    refuse(client, vendor, "in the future", first_root=2)


def test_metadata_download_needs_a_device_and_a_known_name(client, vendor):
    headers, _ = register(client)
    assert client.get("/device/v2/metadata/timestamp.json", headers=headers).status_code == 404
    publish(client, vendor)
    get = lambda name: client.get(f"/device/v2/metadata/{name}", headers=headers)  # noqa: E731
    assert get("timestamp.json").status_code == 200
    for name in ("root.json", "0.root.json", "2.root.json", "9999999999.root.json", "x.json"):
        assert get(name).status_code == 404, name
    assert client.get("/device/v2/metadata/timestamp.json").status_code in (401, 422)


# ---- the signing tool ----


def test_signing_tool_from_keys_to_update(client, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("OTA_KEY_PASSPHRASE", "correct horse battery")
    online = new_key()
    configure(monkeypatch, OTA_ONLINE_KEYS=seed_of(online))
    monkeypatch.setattr(
        cli, "_call", lambda args, method, path, body=None: _via(client, method, path, body)
    )
    repo, image = tmp_path / "node", tmp_path / "app.bin"
    image.write_bytes(firmware("1.1.0"))

    def run(command: str, *args, status: int = 0) -> str:
        where = [] if command in ("keygen", "sign-v1") else ["--dir", str(repo)]
        assert cli.main([command, *where, *map(str, args)]) == status, capsys.readouterr().err
        out = capsys.readouterr()
        return out.out + out.err

    for name in ("r1", "r2", "r3", "rel", "rel2"):
        run("keygen", tmp_path / f"{name}.pem")
        pem = tmp_path / f"{name}.pem"
        assert b"ENCRYPTED" in pem.read_bytes() and pem.stat().st_mode & 0o077 == 0
    run("keygen", tmp_path / "r1.pem", status=1)  # never overwrites a key
    pub = lambda name: tmp_path / f"{name}.pub.json"  # noqa: E731
    (tmp_path / "online.pub.json").write_text(
        json.dumps(client.get("/api/v2/online-keys").json()[0])
    )

    roots = [a for n in ("r1", "r2", "r3") for a in ("--root", pub(n))]
    out = run(
        "init", "--product", "node", *roots, "--root-threshold", 2,
        "--release", pub("rel"), "--online", pub("online"),
    )  # fmt: skip
    assert "needs 2 more" in out
    assert "needs 1 more" in run("sign", "root", "--key", tmp_path / "r1.pem")
    run("sign", "root", "--key", tmp_path / "rel.pem", status=1)  # the wrong kind of key
    run("publish", status=1)
    assert "fully signed" in run("sign", "root", "--key", tmp_path / "r3.pem")

    headers, _ = register(client)
    unit = Device("dev-0001", "node", "revA", slot_sectors=1)
    old = firmware("1.0.0")
    unit.provision(
        (repo / "1.root.json").read_bytes(),
        old,
        Image("1.0.0", hashlib.sha256(old).hexdigest(), len(old), 0),
    )
    # Uploaded without any v1 key, so this release is for v2 devices only.
    configure(monkeypatch, OTA_SIGNING_KEY="")
    run("add-target", "--image", image, "--version", "1.1.0", "--hw", "revA")
    run("sign", "targets", "--key", tmp_path / "rel.pem")
    assert upload(client, data=image.read_bytes())[0].status_code == 503  # no root yet
    configure(monkeypatch, OTA_SIGNING_KEY=SIGNING_KEY)
    r, _ = upload(client, data=image.read_bytes())
    activate(client, r.json()["id"])
    assert '"targets": 1' in run("publish")
    assert "already published" in run("publish")
    unit.power_on(Http(client, headers))
    assert unit.version == "1.1.0"

    out = run("rotate", "--release", pub("rel2"))
    assert "release key changed" in out
    for name in ("r1", "r2"):
        run("sign", "root", "--key", tmp_path / f"{name}.pem")
    run("verify", status=1)
    run("renew")
    run("sign", "targets", "--key", tmp_path / "rel2.pem")
    run("publish")
    assert unit.power_on(Http(client, headers)) == "up-to-date"
    fix = ("--image", image, "--hw", "revA", "--version")
    run("add-target", *fix, "1.2.0", "--security-counter", 5)
    run("sign", "targets", "--key", tmp_path / "rel2.pem")
    run("remove-target", "--version", "1.2.0")
    assert "1.2.0" not in run("show")
    assert "is below 5" in run("add-target", *fix, "1.3.0", "--security-counter", 4, status=1)
    assert "security counter 5" in run("add-target", *fix, "1.3.0")


SIGNING_KEY = os.environ["OTA_SIGNING_KEY"]


def _via(client, method, path, body):
    r = client.request(method, path, json=body)
    if r.status_code != 200:
        from urllib.error import HTTPError

        raise HTTPError(path, r.status_code, r.text, {}, None)  # type: ignore[arg-type]
    return r.json()


# ---- moving a v0.1.0 fleet ----


class OldDevice:
    """Firmware of the v0.1.0 generation: one pinned key and the v1 API, nothing else."""

    def __init__(self, client, headers, version="1.0.0") -> None:
        self.client, self.headers, self.version = client, headers, version
        self.pinned = client.get("/public-key").json()["public_key"]
        self.image = firmware(version)

    def update(self) -> bool:
        r = self.client.post(
            "/device/v1/check", json={"current_version": self.version}, headers=self.headers
        ).json()
        if not r["update_available"]:
            return False
        m = r["manifest"]
        assert signing.verify(self.pinned, m["signed_fields"], m["signature"])
        path = m["url"].removeprefix(get_settings().public_base_url)
        image = self.client.get(path, headers=self.headers).content
        assert hashlib.sha256(image).hexdigest() == m["signed_fields"]["sha256"]
        self.version, self.image = m["version"], image
        return True


def bridge_image(vendor: Vendor) -> bytes:
    return b"AGENT" + profile.dump(vendor.roots[0])


def start_bridge(old: OldDevice) -> Device:
    """What the bridge firmware does on its first boot: its built-in root becomes the trust."""
    assert old.image.startswith(b"AGENT")
    unit = Device("dev-0001", "node", "revA", slot_sectors=1)
    image = Image(old.version, hashlib.sha256(old.image).hexdigest(), len(old.image), 0)
    unit.provision(old.image.removeprefix(b"AGENT"), old.image, image)
    return unit


def test_moving_a_v1_device_to_v2(client, vendor, monkeypatch):
    headers, _ = register(client)
    old = OldDevice(client, headers)
    assert old.update() is False
    assert client.get("/api/v1/devices").json()[0]["update_protocol"] == "v1"

    vendor.add(BRIDGE, image=bridge_image(vendor))
    r, _ = upload(client, version=BRIDGE, data=bridge_image(vendor))
    activate(client, r.json()["id"])
    publish(client, vendor)
    assert old.update() and old.version == BRIDGE

    unit = start_bridge(old)
    # The v1 key leaves the server; the next release exists for v2 only.
    configure(monkeypatch, OTA_SIGNING_KEY="")
    assert release(client, vendor, "1.2.0", counter=1)["signature"] == ""
    publish(client, vendor, first_root=2)
    unit.power_on(Http(client, headers))
    assert unit.version == "1.2.0"
    assert client.get("/api/v1/devices").json()[0]["update_protocol"] == "v2"

    # A device that stayed behind still gets the bridge, never the unsigned release.
    late_headers, _ = register(client, "dev-0002")
    monkeypatch.setenv("OTA_V1_PUBLIC_KEY", old.pinned)
    get_settings.cache_clear()
    late = OldDevice(client, late_headers)
    assert late.update() and late.version == BRIDGE
    assert late.update() is False


def test_bridge_signed_offline(client, vendor, monkeypatch, tmp_path, capsys):
    """The v1 key can leave the server before the fleet has moved."""
    public = client.get("/public-key").json()["public_key"]
    (tmp_path / "v1.key").write_text(SIGNING_KEY)
    (tmp_path / "app.bin").write_bytes(b"image")
    args = ["--key", tmp_path / "v1.key", "--image", tmp_path / "app.bin"]
    args += ["--product", "node", "--version", "1.1.0", "--hw", "revA"]
    assert cli.main(["sign-v1", *map(str, args)]) == 0
    signature = capsys.readouterr().out.strip()

    configure(monkeypatch, OTA_SIGNING_KEY="")
    r, _ = upload(client, data=b"image", v1_signature=signature)
    assert r.status_code == 422 and "OTA_V1_PUBLIC_KEY" in r.json()["detail"]
    configure(monkeypatch, OTA_V1_PUBLIC_KEY=public)
    assert upload(client, data=b"other", v1_signature=signature)[0].status_code == 422
    r, _ = upload(client, data=b"image", v1_signature=signature)
    assert r.status_code == 201
    activate(client, r.json()["id"])
    headers, _ = register(client)
    old = OldDevice(client, headers)
    assert old.update() and old.version == "1.1.0"


def test_a_v1_manifest_means_nothing_to_a_v2_device(client, vendor):
    """The v1 key signs a release that the target list does not have."""
    headers, _ = register(client)
    publish(client, vendor)
    r, _ = upload(client, version="6.6.6")
    activate(client, r.json()["id"])

    class Pushy(Http):
        def check(self, version, nonce):
            answer = super().check(version, nonce)
            offer = {"release_id": 1, "target": "node-6.6.6.bin", "url": ""}
            return {**answer, "update_available": True, "offer": offer}

    with pytest.raises(Rejected, match="not-listed"):
        device(vendor).power_on(Pushy(client, headers))


def test_database_of_v0_1_0_keeps_its_data(tmp_path):
    path = tmp_path / "old.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{path}"}

    def alembic(*args: str) -> None:
        subprocess.run([sys.executable, "-m", "alembic", *args], env=env, check=True)

    alembic("upgrade", "0002")
    with sqlite3.connect(path) as con:
        con.execute(
            "INSERT INTO devices (id, device_uid, product, hw_revision, token_hash, created_at)"
            " VALUES (1, 'dev-1', 'node', 'revA', 'x', '2026-12-28')"
        )
    alembic("upgrade", "head")
    with sqlite3.connect(path) as con:
        row = con.execute("SELECT device_uid, update_protocol FROM devices").fetchone()
    assert row == ("dev-1", None)
    alembic("downgrade", "0002")
    alembic("upgrade", "head")
