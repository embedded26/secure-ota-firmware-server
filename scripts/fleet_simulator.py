"""Simulated device fleet exercising the full OTA flow.

1. Uploads two firmware versions (1.0.0 baseline is assumed on devices, 1.1.0 is new).
2. Registers N devices (if needed) and stores their tokens in .fleet_tokens.json.
3. Activates 1.1.0 at the requested rollout percentage.
4. Each device: check -> verify signature with the pinned public key -> download ->
   verify SHA-256 and size -> report installed (or failed for a configurable share).

Usage:
  API_URL=http://localhost:8000 API_KEY=... python scripts/fleet_simulator.py \
      --devices 50 --rollout 30 --failure-rate 0.0
"""

import argparse
import hashlib
import json
import os
import random
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ota_server.services.signing import verify  # noqa: E402

API_URL = os.environ.get("API_URL", "http://localhost:8000").rstrip("/")
API_KEY = os.environ.get("API_KEY", "")
TOKENS = Path(".fleet_tokens.json")
PRODUCT = "sensor-node"


def request(method, path, body=None, headers=None, raw=False, form=None):
    hdrs = dict(headers or {})
    data = None
    if form is not None:
        boundary = uuid.uuid4().hex
        parts = []
        for name, value in form.items():
            if isinstance(value, tuple):
                filename, content = value
                parts.append(
                    f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; '
                    f'filename="{filename}"\r\n'
                    "Content-Type: application/octet-stream\r\n\r\n".encode()
                    + content
                    + b"\r\n"
                )
            else:
                parts.append(
                    f"--{boundary}\r\nContent-Disposition: form-data; "
                    f'name="{name}"\r\n\r\n{value}\r\n'.encode()
                )
        data = b"".join(parts) + f"--{boundary}--\r\n".encode()
        hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(API_URL + path, method=method, data=data, headers=hdrs)
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = resp.read()
        return payload if raw else json.loads(payload or b"null")


def admin(method, path, **kw):
    return request(method, path, headers={"X-API-Key": API_KEY}, **kw)


def ensure_release(version, image):
    for r in admin("GET", f"/api/v1/releases?product={PRODUCT}"):
        if r["version"] == version:
            return r
    return admin(
        "POST",
        "/api/v1/releases",
        form={
            "product": PRODUCT,
            "version": version,
            "hw_revisions": "revA,revB",
            "notes": f"demo release {version}",
            "firmware": (f"{version}.bin", image),
        },
    )


def ensure_devices(n):
    tokens = json.loads(TOKENS.read_text()) if TOKENS.exists() else {}
    for i in range(n):
        uid = f"node-{i:04d}"
        if uid not in tokens:
            d = admin(
                "POST",
                "/api/v1/devices",
                body={
                    "device_uid": uid,
                    "product": PRODUCT,
                    "hw_revision": "revA" if i % 3 else "revB",
                    "current_version": "1.0.0",
                },
            )
            tokens[uid] = d["token"]
    TOKENS.write_text(json.dumps(tokens, indent=2))
    return tokens


def device_cycle(uid, token, public_key, fail_rate):
    hdr = {"Authorization": f"Bearer {token}", "X-Device-Id": uid}
    res = request("POST", "/device/v1/check", body={"current_version": "1.0.0"}, headers=hdr)
    if not res["update_available"]:
        return "no-update"
    m = res["manifest"]
    if not verify(public_key, m["signed_fields"], m["signature"]):
        return "bad-signature"
    path = (
        m["url"].split(API_URL, 1)[-1]
        if m["url"].startswith(API_URL)
        else "/device/v1/firmware/" + str(m["release_id"])
    )
    image = request("GET", path, headers=hdr, raw=True)
    ok = (
        hashlib.sha256(image).hexdigest() == m["signed_fields"]["sha256"]
        and len(image) == m["signed_fields"]["size_bytes"]
    )
    status = "installed" if ok and random.random() >= fail_rate else "failed"
    request(
        "POST",
        "/device/v1/report",
        headers=hdr,
        body={
            "release_id": m["release_id"],
            "status": status,
            "detail": "" if status == "installed" else "simulated boot failure",
        },
    )
    return status


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--devices", type=int, default=50)
    p.add_argument("--rollout", type=int, default=30)
    p.add_argument("--failure-rate", type=float, default=0.0)
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    random.seed(a.seed)

    public_key = request("GET", "/public-key")["public_key"]
    ensure_release("1.0.0", os.urandom(64 * 1024))
    new = ensure_release("1.1.0", os.urandom(96 * 1024))
    tokens = ensure_devices(a.devices)
    if new["status"] == "draft":
        admin("PATCH", f"/api/v1/releases/{new['id']}", body={"status": "active"})
    admin("PATCH", f"/api/v1/releases/{new['id']}", body={"rollout_percent": a.rollout})

    results = {}
    for uid, token in tokens.items():
        try:
            r = device_cycle(uid, token, public_key, a.failure_rate)
        except urllib.error.HTTPError as exc:
            r = f"http-{exc.code}"
        results[r] = results.get(r, 0) + 1
    stats = admin("GET", f"/api/v1/releases/{new['id']}/stats")
    release = admin("GET", f"/api/v1/releases/{new['id']}")
    print(
        json.dumps(
            {
                "device_results": results,
                "release_stats": stats,
                "release_status": release["status"],
                "status_reason": release["status_reason"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
