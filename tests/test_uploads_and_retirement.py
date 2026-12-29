"""Large uploads, body limits, and switching the v1 protocol off."""

import errno
import os
import threading
import time
import tracemalloc
from pathlib import Path

import pytest
from sqlalchemy import select

from ota_server.config import get_settings
from ota_server.db.models import Device, Release
from ota_server.db.session import get_engine
from ota_server.services.releases import ReleaseService
from tests.test_api import activate, register, upload

MB = 1024 * 1024


class Zeros:
    """A file of `size` zero bytes that is never in memory as a whole."""

    def __init__(self, size):
        self.left = size

    def read(self, n):
        n = min(n, self.left)
        self.left -= n
        return bytes(n)


def configure(monkeypatch, **env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


def stored_files():
    return [p for p in Path("_test_blobs").rglob("*") if p.is_file()]


def test_memory_does_not_grow_with_the_image(db):
    tracemalloc.start()
    try:
        release = ReleaseService(db, get_settings()).create(
            "node", "1.1.0", ["revA"], Zeros(48 * MB)
        )
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert release.size_bytes == 48 * MB
    assert peak < 8 * MB


def test_refused_uploads_leave_nothing_behind(client, monkeypatch):
    configure(monkeypatch, MAX_FIRMWARE_MB="1")
    assert upload(client, data=b"")[0].status_code == 422
    r, _ = upload(client, data=bytes(MB + 1))
    assert r.status_code == 422 and "exceeds 1 MB" in r.json()["detail"]
    assert upload(client, v1_signature="wrong")[0].status_code == 422
    assert stored_files() == []
    assert upload(client, data=bytes(MB))[0].status_code == 201


def test_uploading_again_repairs_a_damaged_image(client):
    _, data = upload(client)
    (blob,) = stored_files()
    blob.write_bytes(b"damaged")
    assert upload(client, version="1.2.0", data=data)[0].status_code == 201
    assert blob.read_bytes() == data


def test_two_uploads_of_one_version_at_the_same_moment(client, monkeypatch, db):
    """The second passes the check for duplicates before the first is stored."""
    original = ReleaseService._v1_signature

    def slow(self, release, supplied):
        monkeypatch.setattr(ReleaseService, "_v1_signature", original)
        assert upload(client)[0].status_code == 201
        return original(self, release, supplied)

    monkeypatch.setattr(ReleaseService, "_v1_signature", slow)
    assert upload(client)[0].status_code == 409
    assert len(db.scalars(select(Release)).all()) == 1


def test_full_disk_is_reported_and_leaves_nothing_behind(client, monkeypatch):
    def full(fd):
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", full)
        r, _ = upload(client)
    assert r.status_code == 507
    assert stored_files() == []
    assert upload(client)[0].status_code == 201


def test_rest_of_an_upload_that_was_killed_is_removed_after_a_day(client):
    upload(client)
    old, recent = Path("_test_blobs/upload-old.tmp"), Path("_test_blobs/upload-recent.tmp")
    old.write_bytes(b"x")
    recent.write_bytes(b"x")
    os.utime(old, (time.time() - 90_000,) * 2)
    upload(client, version="1.2.0")
    assert not old.exists() and recent.exists()


def test_same_version_with_spaces_is_a_duplicate(client):
    assert upload(client, version=" 1.1.0 ")[0].json()["version"] == "1.1.0"
    assert upload(client, version="1.1.0")[0].status_code == 409


def test_versions_that_are_too_long_are_refused(client):
    long = "1.0.0-" + "x" * 100
    assert upload(client, min_from_version=long)[0].status_code == 422
    body = {"device_uid": "dev", "product": "node", "hw_revision": "a", "current_version": long}
    assert client.post("/api/v1/devices", json=body).status_code == 422
    headers, _ = register(client)
    check = {"current_version": long}
    assert client.post("/device/v1/check", json=check, headers=headers).status_code == 422


def test_automatic_halt_does_not_undo_a_revocation(client, monkeypatch, db):
    """Revoked is final. A paused release could be activated again."""
    configure(monkeypatch, AUTO_HALT_MIN_REPORTS="1")
    _, device = register(client)
    release_id = upload(client)[0].json()["id"]
    activate(client, release_id)
    release = db.get(Release, release_id)  # read by the report of a device ...
    client.patch(f"/api/v1/releases/{release_id}", json={"status": "revoked"})  # ... then revoked
    ReleaseService(db, get_settings()).record(db.get(Device, device["id"]), release, "failed", "")
    assert client.get(f"/api/v1/releases/{release_id}").json()["status"] == "revoked"


@pytest.mark.skipif(get_engine().dialect.name == "sqlite", reason="SQLite has no row locks")
def test_change_at_the_same_moment_does_not_undo_a_revocation(client, db):
    release_id = upload(client)[0].json()["id"]
    release = db.get(Release, release_id, with_for_update=True)
    answers = []

    def activate_it():
        r = client.patch(f"/api/v1/releases/{release_id}", json={"status": "active"})
        answers.append(r.status_code)

    thread = threading.Thread(target=activate_it)
    thread.start()
    thread.join(timeout=1)  # waits for the revocation
    release.status = "revoked"
    db.commit()
    thread.join(timeout=10)
    assert answers == [409]
    assert client.get(f"/api/v1/releases/{release_id}").json()["status"] == "revoked"


def chunks(size):
    """The start of a form with a file in it, sent without a Content-Length."""
    yield b'--x\r\nContent-Disposition: form-data; name="firmware"; filename="a"\r\n\r\n'
    for _ in range(size // 65536):
        yield bytes(65536)


@pytest.mark.parametrize("key", ["", "wrong-key", "\xe9"])
def test_a_large_body_needs_the_api_key(client, key):
    headers = {
        "X-API-Key": key.encode("latin-1"),
        "Content-Type": "multipart/form-data; boundary=x",
    }
    r = client.post("/api/v1/releases", content=bytes(2 * MB), headers=headers)
    assert r.status_code == 413
    r = client.post("/api/v1/releases", content=chunks(2 * MB), headers=headers)
    assert r.status_code == 413
    assert "X-Request-ID" in r.headers


def test_other_bodies_are_small(client, monkeypatch):
    headers, _ = register(client)
    r = client.post("/device/v1/check", content=chunks(2 * MB), headers=headers)
    assert r.status_code == 413
    configure(monkeypatch, MAX_FIRMWARE_MB="1")
    assert upload(client, data=bytes(3 * MB))[0].status_code == 413


def test_switching_v1_off(client, monkeypatch):
    headers, _ = register(client)
    register(client, "dev-0002")
    rel = upload(client)[0].json()
    activate(client, rel["id"])
    check = {"current_version": "1.0.0"}
    assert client.post("/device/v1/check", json=check, headers=headers).json()["update_available"]

    configure(monkeypatch, OTA_V1_ENABLED="false", OTA_SIGNING_KEY="")
    r = client.post("/device/v1/check", json=check, headers=headers)
    assert r.status_code == 410
    assert client.get("/public-key").status_code == 410
    # Both device generations download and report here, so these stay.
    assert client.get(f"/device/v1/firmware/{rel['id']}", headers=headers).status_code == 200
    body = {"release_id": rel["id"], "status": "installed"}
    assert client.post("/device/v1/report", json=body, headers=headers).status_code == 202

    # Releases need no v1 key any more, and an offline signature would be a mistake.
    assert upload(client, version="1.2.0")[0].json()["signature"] == ""
    assert upload(client, version="1.3.0", v1_signature="x")[0].status_code == 422

    counts = client.get("/api/v1/devices/protocols").json()
    assert {(c["product"], c["update_protocol"], c["devices"]) for c in counts} == {
        ("node", "v1", 1),
        ("node", None, 1),
    }


def test_inventory_pages_and_protocol_filter(client):
    for i in range(3):
        headers, _ = register(client, f"dev-{i:04d}")
    client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=headers)

    def uids(**params):
        return [d["device_uid"] for d in client.get("/api/v1/devices", params=params).json()]

    first = client.get("/api/v1/devices", params={"limit": 2}).json()
    assert [d["device_uid"] for d in first] == ["dev-0000", "dev-0001"]
    assert uids(limit=2, after_id=first[-1]["id"]) == ["dev-0002"]
    assert uids(protocol="v1") == ["dev-0002"]
    assert uids(protocol="none") == ["dev-0000", "dev-0001"]
    assert uids(protocol="v2") == []
