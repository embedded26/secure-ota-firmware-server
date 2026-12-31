# Secure OTA Firmware Server

[![CI](https://github.com/embedded26/secure-ota-firmware-server/actions/workflows/ci.yml/badge.svg)](https://github.com/embedded26/secure-ota-firmware-server/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/embedded26/secure-ota-firmware-server/badge)](https://scorecard.dev/viewer/?uri=github.com/embedded26/secure-ota-firmware-server)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Over-the-air firmware update server for embedded device fleets: **signing keys that never
touch the server**, **staged rollouts**, **hardware-revision compatibility**, **automatic halt**
on failures and a **device inventory**.

## The problem

Firmware updates are essential for security, but done badly they brick devices. Plain file
servers give no authenticity guarantee, "push to all" releases spread a bad build to the
whole fleet, and images reach the wrong hardware variant. Secure, staged updates are
expected by IoT security baselines such as ETSI EN 303 645.

## Features

- Upload images with product, SemVer version, hardware revisions, minimum source version
- v1 API for devices already in the field: Ed25519 signature over a canonical manifest
- **Offline root of trust** (a [TUF](https://theupdateframework.io) profile): root and release
  keys stay off the server, every key can be replaced, metadata expires
- Rollback protection on the device, and a signed time for devices without a clock
- Simulated device tested against attacks and against power loss at every flash operation
- Release lifecycle `draft → active ⇄ paused → revoked`
- Deterministic percentage rollouts (stable, monotonic)
- Per-device bearer tokens (hashed at rest, rotatable)
- Eligibility: product, hardware revision, newer version, min-from version, rollout bucket
- Outcome reporting and **auto-halt** when the failure rate crosses a threshold
- Content-addressed image storage on a Docker volume
- Reference **fleet simulator** that verifies signatures and digests like real firmware

```mermaid
sequenceDiagram
    participant R as Release machine
    participant S as OTA server
    participant D as Device
    R->>S: image + target list signed offline
    D->>S: check(current_version, nonce)
    S-->>D: offer + signed time
    D->>S: metadata, image
    D->>D: verify from the built-in root, write spare slot
    D->>D: trial boot, confirm or return to the old image
    D->>S: report installed / rolled back
```

How this works, and what it does not protect against: [docs/update-trust.md](docs/update-trust.md).
Upgrading from v0.1.0: [docs/deployment.md](docs/deployment.md#upgrading-from-v010).

## Quick start

```bash
git clone https://github.com/embedded26/secure-ota-firmware-server.git
cd secure-ota-firmware-server
./entry.sh up                                   # generates API key and signing key
./entry.sh fleet-sim --devices 60 --rollout 30  # ~30 % of devices update
./entry.sh fleet-sim --rollout 100 --failure-rate 0.5   # release auto-halts
./entry.sh trust-fleet --devices 20 --rollout 50        # same with offline-signed metadata
```

## entry.sh

| Command | Description |
|---|---|
| `setup`, `up`, `down`, `logs`, `ps`, `health` | Environment and stack |
| `trust` | Offline signing tool for root and release keys |
| `keygen` | Generate a new v1 signing key |
| `fleet-sim`, `trust-fleet` | Run a simulated device fleet on v1 or v2 |
| `backup`, `restore` | Write the database and images to a file, or replace them with one |
| `dev`, `test`, `lint`, `format`, `lock` | Development |
| `clean` | Remove containers, stored data and caches |

## Documentation

[docs/README.md](docs/README.md): requirements, architecture, update trust, low-level design,
database, API, deployment, testing, security (threat model, key management), runbook, ADRs.

## Tech stack

Python 3.15, FastAPI, cryptography (Ed25519), python-tuf, SQLAlchemy 2, Alembic, PostgreSQL 16,
Docker, GitHub Actions, pytest, ruff.

## License

MIT
