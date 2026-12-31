"""Simulated fleet that uses signed trust metadata (v2). See docs/update-trust.md.

Creates demo keys and metadata in .fleet_trust/, publishes a release, and runs the reference
device from `ota_device` against the server over HTTP. The demo keys are not encrypted and
all roles are on one machine: never use them for real devices.

Usage:
  API_URL=http://localhost:8000 API_KEY=... python scripts/trust_fleet.py \
      --devices 20 --rollout 50 --failure-rate 0.0
"""

import argparse
import hashlib
import json
import os
import random
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from fleet_simulator import API_KEY, API_URL, admin, request  # noqa: E402

from ota_device.boot import Image  # noqa: E402
from ota_device.device import Device, ReportRefused  # noqa: E402
from ota_device.trust import Rejected  # noqa: E402
from ota_trust import cli  # noqa: E402

PRODUCT = "sensor-node-v2"
HOME = Path(".fleet_trust")
REPO = HOME / PRODUCT
FACTORY = b"factory image 1.0.0"


class Http:
    """Transport of the reference device over urllib."""

    def __init__(self, uid: str, token: str) -> None:
        self.headers = {"Authorization": f"Bearer {token}", "X-Device-Id": uid}

    def metadata(self, name, limit):
        req = urllib.request.Request(f"{API_URL}/device/v2/metadata/{name}", headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read(limit + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise

    def check(self, version, nonce):
        body = {"current_version": version, "nonce": nonce}
        return request("POST", "/device/v2/check", body=body, headers=self.headers)

    def firmware(self, offer):
        path = f"/device/v1/firmware/{int(offer['release_id'])}"
        req = urllib.request.Request(API_URL + path, headers=self.headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            while chunk := resp.read(4096):
                yield chunk

    def report(self, release_id, status, detail):
        body = {"release_id": release_id, "status": status, "detail": detail}
        try:
            request("POST", "/device/v1/report", body=body, headers=self.headers)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise ReportRefused from None
            raise


def tool(command, *args):
    where = [] if command == "keygen" else ["--dir", str(REPO)]
    if cli.main([command, *where, *map(str, args)]) != 0:
        sys.exit(f"ota_trust {command} failed")


def publish_release(version: str) -> dict:
    """What a release engineer does, with all keys in one place."""
    HOME.mkdir(exist_ok=True)
    os.environ.setdefault("API_KEY", API_KEY)
    if not (REPO / "1.root.json").exists():
        for name in ("root-1", "root-2", "release"):
            if not (HOME / f"{name}.pem").exists():
                tool("keygen", HOME / f"{name}.pem", "--no-passphrase")
        online = admin("GET", "/api/v2/online-keys")
        if not online:
            sys.exit("OTA_ONLINE_KEYS is not set on the server")
        (HOME / "online.pub.json").write_text(json.dumps(online[0]))
        tool(
            "init", "--product", PRODUCT,
            "--root", HOME / "root-1.pub.json", "--root", HOME / "root-2.pub.json",
            "--root-threshold", 2,
            "--release", HOME / "release.pub.json", "--online", HOME / "online.pub.json",
        )  # fmt: skip
        tool("sign", "root", "--key", HOME / "root-1.pem")
        tool("sign", "root", "--key", HOME / "root-2.pem")

    image = HOME / f"{version}.bin"
    if not image.exists():
        image.write_bytes(os.urandom(96 * 1024))
    found = [
        r for r in admin("GET", f"/api/v1/releases?product={PRODUCT}") if r["version"] == version
    ]
    release = (
        found[0]
        if found
        else admin(
            "POST",
            "/api/v1/releases",
            form={
                "product": PRODUCT,
                "version": version,
                "hw_revisions": "revA",
                "firmware": (image.name, image.read_bytes()),
            },
        )
    )
    targets = REPO / "targets.json"
    if not targets.exists() or f"{PRODUCT}-{version}.bin" not in targets.read_text():
        tool(
            "add-target", "--image", image, "--version", version,
            "--hw", "revA", "--security-counter", 1,
        )  # fmt: skip
        tool("sign", "targets", "--key", HOME / "release.pem")
    tool("publish", "--url", API_URL)
    return release


def tokens(count: int) -> dict[str, str]:
    path = HOME / "tokens.json"
    known = json.loads(path.read_text()) if path.exists() else {}
    for i in range(count):
        uid = f"trust-node-{i:04d}"
        if uid not in known:
            body = {"device_uid": uid, "product": PRODUCT, "hw_revision": "revA"}
            known[uid] = admin("POST", "/api/v1/devices", body=body)["token"]
    path.write_text(json.dumps(known))
    return dict(list(known.items())[:count])


def run_device(uid: str, token: str, fails: bool) -> str:
    device = Device(uid, PRODUCT, "revA", slot_sectors=32, self_test=lambda image: not fails)
    digest = hashlib.sha256(FACTORY).hexdigest()
    device.provision(
        (REPO / "1.root.json").read_bytes(), FACTORY, Image("1.0.0", digest, len(FACTORY), 0)
    )
    try:
        outcome = device.power_on(Http(uid, token))
    except Rejected as exc:
        return f"refused: {exc.reason}"
    except urllib.error.HTTPError as exc:
        return f"http-{exc.code}"
    return f"{outcome}, runs {device.version}"


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--devices", type=int, default=20)
    p.add_argument("--rollout", type=int, default=50)
    p.add_argument("--failure-rate", type=float, default=0.0)
    p.add_argument("--version", default="1.1.0")
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    rng = random.Random(a.seed)

    release = publish_release(a.version)
    path = f"/api/v1/releases/{release['id']}"
    if release["status"] == "draft":
        admin("PATCH", path, body={"status": "active"})
    admin("PATCH", path, body={"rollout_percent": a.rollout})
    results: dict[str, int] = {}
    for uid, token in tokens(a.devices).items():
        result = run_device(uid, token, rng.random() < a.failure_rate)
        results[result] = results.get(result, 0) + 1
    release = admin("GET", path)
    summary = {
        "devices": results,
        "release_status": release["status"],
        "status_reason": release["status_reason"],
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
