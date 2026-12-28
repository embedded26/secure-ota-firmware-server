import hashlib
import os

from ota_server.services.signing import verify


def upload(client, version="1.1.0", product="node", revs="revA", data=None, **extra):
    data = os.urandom(4096) if data is None else data
    form = {"product": product, "version": version, "hw_revisions": revs, **extra}
    r = client.post(
        "/api/v1/releases",
        data=form,
        files={"firmware": ("fw.bin", data, "application/octet-stream")},
    )
    return r, data


def register(client, uid="dev-0001", product="node", hw="revA", version="1.0.0"):
    r = client.post(
        "/api/v1/devices",
        json={"device_uid": uid, "product": product, "hw_revision": hw, "current_version": version},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    return {"Authorization": f"Bearer {body['token']}", "X-Device-Id": uid}, body


def activate(client, release_id, percent=100):
    client.patch(f"/api/v1/releases/{release_id}", json={"status": "active"})
    client.patch(f"/api/v1/releases/{release_id}", json={"rollout_percent": percent})


def test_admin_auth(client):
    client.headers["X-API-Key"] = "bad"
    assert client.get("/api/v1/releases").status_code == 401


def test_upload_signs_and_hashes(client):
    r, data = upload(client)
    assert r.status_code == 201, r.text
    rel = r.json()
    assert rel["sha256"] == hashlib.sha256(data).hexdigest()
    assert rel["size_bytes"] == len(data) and rel["status"] == "draft"
    assert upload(client)[0].status_code == 409
    assert upload(client, version="1.2")[0].status_code == 422
    assert upload(client, version="2.0.0", data=b"")[0].status_code in (400, 422)


def test_full_device_flow(client):
    rel = upload(client)[0].json()
    hdr, _ = register(client)
    pub = client.get("/public-key").json()["public_key"]

    # draft releases are invisible
    assert (
        client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr).json()[
            "update_available"
        ]
        is False
    )

    activate(client, rel["id"])
    res = client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr).json()
    assert res["update_available"]
    m = res["manifest"]
    assert verify(pub, m["signed_fields"], m["signature"])

    image = client.get(f"/device/v1/firmware/{rel['id']}", headers=hdr)
    assert image.status_code == 200
    assert hashlib.sha256(image.content).hexdigest() == m["sha256"]

    r = client.post(
        "/device/v1/report", headers=hdr, json={"release_id": rel["id"], "status": "installed"}
    )
    assert r.status_code == 202
    devices = client.get("/api/v1/devices").json()
    assert devices[0]["current_version"] == "1.1.0"
    # up to date now
    assert (
        client.post("/device/v1/check", json={"current_version": "1.1.0"}, headers=hdr).json()[
            "update_available"
        ]
        is False
    )


def test_device_auth(client):
    hdr, _ = register(client)
    bad = dict(hdr, Authorization="Bearer wrong")
    assert (
        client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=bad).status_code
        == 401
    )
    other = dict(hdr, **{"X-Device-Id": "unknown"})
    assert (
        client.post(
            "/device/v1/check", json={"current_version": "1.0.0"}, headers=other
        ).status_code
        == 401
    )


def test_hardware_and_min_version_compatibility(client):
    rel = upload(client, revs="revB", min_from_version="1.0.5")[0].json()
    activate(client, rel["id"])
    hdr_a, _ = register(client, "dev-a", hw="revA")
    hdr_b, _ = register(client, "dev-b", hw="revB")

    def check(h, v):
        res = client.post("/device/v1/check", json={"current_version": v}, headers=h)
        return res.json()["update_available"]

    assert check(hdr_a, "1.0.6") is False  # wrong hardware
    assert check(hdr_b, "1.0.0") is False  # below min_from_version
    assert check(hdr_b, "1.0.6") is True
    # cannot download what you are not eligible for
    assert client.get(f"/device/v1/firmware/{rel['id']}", headers=hdr_a).status_code == 404


def test_picks_highest_eligible_version(client):
    for v in ("1.1.0", "1.2.0", "2.0.0-rc.1"):
        activate(client, upload(client, version=v)[0].json()["id"])
    hdr, _ = register(client)
    m = client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr).json()
    assert m["manifest"]["version"] == "2.0.0-rc.1"


def test_status_transitions(client):
    rel = upload(client)[0].json()
    rid = rel["id"]
    assert client.patch(f"/api/v1/releases/{rid}", json={"status": "paused"}).status_code == 409
    assert client.patch(f"/api/v1/releases/{rid}", json={"status": "active"}).status_code == 200
    assert client.patch(f"/api/v1/releases/{rid}", json={"status": "revoked"}).status_code == 200
    assert client.patch(f"/api/v1/releases/{rid}", json={"status": "active"}).status_code == 409
    assert client.patch(f"/api/v1/releases/{rid}", json={"rollout_percent": 50}).status_code == 409


def test_staged_rollout_share(client):
    rel = upload(client)[0].json()
    activate(client, rel["id"], percent=25)
    offered = 0
    for i in range(200):
        hdr, _ = register(client, f"dev-{i:04d}")
        res = client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr)
        offered += res.json()["update_available"]
    assert 30 < offered < 70


def test_auto_halt_on_failures(client):
    rel = upload(client)[0].json()
    activate(client, rel["id"])
    for i in range(10):
        hdr, _ = register(client, f"dev-{i:04d}")
        client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr)
        status = "failed" if i < 4 else "installed"
        client.post(
            "/device/v1/report", headers=hdr, json={"release_id": rel["id"], "status": status}
        )
    released = client.get(f"/api/v1/releases/{rel['id']}").json()
    assert released["status"] == "paused"
    assert "auto-halted" in released["status_reason"]
    stats = client.get(f"/api/v1/releases/{rel['id']}/stats").json()
    assert stats["counts"]["failed"] == 4 and stats["failure_rate"] == 0.4


def test_token_rotation(client):
    hdr, body = register(client)
    new = client.post(f"/api/v1/devices/{body['id']}/rotate-token").json()["token"]
    assert (
        client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr).status_code
        == 401
    )
    hdr["Authorization"] = f"Bearer {new}"
    assert (
        client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr).status_code
        == 200
    )


def test_duplicate_device_and_validation(client):
    register(client)
    assert (
        client.post(
            "/api/v1/devices",
            json={"device_uid": "dev-0001", "product": "node", "hw_revision": "revA"},
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/v1/devices", json={"device_uid": "x y", "product": "node", "hw_revision": "revA"}
        ).status_code
        == 422
    )


def test_report_needs_an_offer(client):
    rel = upload(client)[0].json()
    hdr, _ = register(client)
    installed = {"release_id": rel["id"], "status": "installed"}

    def report():
        return client.post("/device/v1/report", headers=hdr, json=installed).status_code

    def check():
        res = client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr)
        return res.json()["update_available"]

    assert report() == 404  # draft
    activate(client, rel["id"], percent=0)
    assert check() is False
    assert report() == 404  # active, but not rolled out to this device
    assert client.get("/api/v1/devices").json()[0]["current_version"] == "1.0.0"

    activate(client, rel["id"])
    assert check() is True
    client.patch(f"/api/v1/releases/{rel['id']}", json={"status": "paused"})
    assert report() == 202  # an install already under way can still finish


def test_check_ignores_claimed_hardware_revision(client):
    rel = upload(client, revs="revB")[0].json()
    activate(client, rel["id"])
    hdr, _ = register(client, hw="revA")
    body = {"current_version": "1.0.0", "hw_revision": "revB"}
    res = client.post("/device/v1/check", json=body, headers=hdr)
    assert res.json()["update_available"] is False


def test_each_device_counts_once_by_latest_status(client):
    rel = upload(client)[0].json()
    activate(client, rel["id"])

    def report(uid, *statuses):
        hdr, _ = register(client, uid)
        client.post("/device/v1/check", json={"current_version": "1.0.0"}, headers=hdr)
        for status in statuses:
            body = {"release_id": rel["id"], "status": status}
            assert client.post("/device/v1/report", headers=hdr, json=body).status_code == 202

    report("dev-retried", "failed", "installed")
    report("dev-broken", "failed", "failed", "failed")
    stats = client.get(f"/api/v1/releases/{rel['id']}/stats").json()
    assert stats["counts"] == {"installed": 1, "failed": 1}
    assert stats["failure_rate"] == 0.5
