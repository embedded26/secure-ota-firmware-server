import base64
import io
import json
import logging
import os

import pytest

from ota_server.logging_config import JsonFormatter, log_extra
from ota_server.services import rollout, signing
from ota_server.services.semver import Version, is_valid
from ota_server.services.storage import BlobStore, BlobTooLargeError


@pytest.mark.parametrize(
    "lo,hi",
    [
        ("1.0.0", "1.0.1"),
        ("1.9.0", "1.10.0"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.0.0-alpha", "1.0.0-beta"),
        ("1.0.0-rc.2", "1.0.0-rc.10"),
        ("0.9.9", "1.0.0"),
    ],
)
def test_semver_ordering(lo, hi):
    assert Version(lo) < Version(hi)


@pytest.mark.parametrize("bad", ["1.0", "01.0.0", "v1.0.0", "1.0.0.0", ""])
def test_semver_invalid(bad):
    assert not is_valid(bad)


def test_sign_and_verify_roundtrip():
    key_b64 = base64.b64encode(os.urandom(32)).decode()
    key = signing.load_private_key(key_b64)
    manifest = {"product": "p", "version": "1.0.0", "sha256": "ab" * 32, "size_bytes": 10}
    sig = signing.sign(key, manifest)
    pub = signing.public_key_b64(key)
    assert signing.verify(pub, manifest, sig)
    assert not signing.verify(pub, dict(manifest, version="1.0.1"), sig)
    assert not signing.verify(pub, manifest, base64.b64encode(b"x" * 64).decode())


def test_canonical_is_order_independent():
    assert signing.canonical({"b": 1, "a": 2}) == signing.canonical({"a": 2, "b": 1})


@pytest.mark.parametrize("bad", ["", "not-base64!!", base64.b64encode(b"short").decode()])
def test_bad_private_key(bad):
    with pytest.raises(signing.SigningError):
        signing.load_private_key(bad)


def test_rollout_is_stable_and_monotonic():
    devices = [f"dev-{i}" for i in range(2000)]
    at10 = {d for d in devices if rollout.in_rollout(d, 7, 10)}
    at50 = {d for d in devices if rollout.in_rollout(d, 7, 50)}
    assert at10 <= at50  # raising the percentage never removes devices
    assert 150 < len(at10) < 250 and 900 < len(at50) < 1100
    assert not any(rollout.in_rollout(d, 7, 0) for d in devices)
    assert all(rollout.in_rollout(d, 7, 100) for d in devices)


def test_rollout_differs_per_release():
    devices = [f"dev-{i}" for i in range(500)]
    a = {d for d in devices if rollout.in_rollout(d, 1, 10)}
    b = {d for d in devices if rollout.in_rollout(d, 2, 10)}
    assert a != b


def test_should_halt():
    assert not rollout.should_halt(5, 0, 0.2, 10)  # not enough reports yet
    assert rollout.should_halt(3, 7, 0.2, 10)
    assert not rollout.should_halt(2, 8, 0.2, 10)


def test_blob_store(tmp_path):
    store = BlobStore(str(tmp_path))
    digest = signing.sha256_hex(b"firmware")
    with store.stage(io.BytesIO(b"firmware"), 8) as staged:
        assert (staged.sha256, staged.size) == (digest, 8)
        assert not store.exists(digest)
        path = staged.keep()
    assert path.read_bytes() == b"firmware" and store.exists(digest)
    with store.stage(io.BytesIO(b"abandoned"), 9):
        pass
    with pytest.raises(BlobTooLargeError):
        store.stage(io.BytesIO(b"firmware"), 7)
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == [path]
    with pytest.raises(ValueError):
        store.path_for("../../etc/passwd")


def test_a_logged_value_cannot_start_a_new_log_line():
    value = 'pump\r\n{"level": "INFO", "msg": "release revoked"}\u2028'
    record = logging.makeLogRecord({"msg": "release created", **log_extra(product=value)})

    line = JsonFormatter().format(record)

    assert len(line.splitlines()) == 1
    assert json.loads(line)["product"] == value
