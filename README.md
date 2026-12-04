# Secure OTA Firmware Server

[![CI](https://github.com/embedded26/secure-ota-firmware-server/actions/workflows/ci.yml/badge.svg)](https://github.com/embedded26/secure-ota-firmware-server/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Over-the-air firmware update server for embedded device fleets: **Ed25519-signed
manifests**, **staged rollouts**, **hardware-revision compatibility**, **automatic halt**
on failures and a **device inventory**.

## The problem

Firmware updates are essential for security, but done badly they brick devices. Plain file
servers give no authenticity guarantee, "push to all" releases spread a bad build to the
whole fleet, and images reach the wrong hardware variant. Secure, staged updates are
expected by IoT security baselines such as ETSI EN 303 645.

## Features

- Upload images with product, SemVer version, hardware revisions, minimum source version
- SHA-256 + Ed25519 signature over a canonical manifest; public key endpoint
- Release lifecycle `draft → active ⇄ paused → revoked`
- Deterministic percentage rollouts (stable, monotonic)
- Per-device bearer tokens (hashed at rest, rotatable)
- Eligibility: product, hardware revision, newer version, min-from version, rollout bucket
- Outcome reporting and **auto-halt** when the failure rate crosses a threshold
- Content-addressed image storage on a Docker volume
- Reference **fleet simulator** that verifies signatures and digests like real firmware

```mermaid
sequenceDiagram
    participant D as Device
    participant S as OTA server
    D->>S: check(current_version)
    S-->>D: signed manifest
    D->>D: verify signature (pinned key)
    D->>S: download
    D->>D: verify SHA-256, install
    D->>S: report installed / failed
```

## Quick start

```bash
git clone https://github.com/embedded26/secure-ota-firmware-server.git
cd secure-ota-firmware-server
./entry.sh up                                   # generates API key and signing key
./entry.sh fleet-sim --devices 60 --rollout 30  # ~30 % of devices update
./entry.sh fleet-sim --rollout 100 --failure-rate 0.5   # release auto-halts
```

## entry.sh

| Command | Description |
|---|---|
| `setup`, `up`, `down`, `logs`, `ps`, `health` | Environment and stack |
| `keygen` | Generate a new Ed25519 signing key |
| `fleet-sim` | Run the simulated device fleet |
| `dev`, `test`, `lint`, `format`, `clean` | Development |

## Documentation

[docs/README.md](docs/README.md): requirements, architecture, low-level design, database,
API, deployment, testing, security (threat model, key management), runbook, ADRs.

## Tech stack

Python 3.12, FastAPI, cryptography (Ed25519), SQLAlchemy 2, Alembic, PostgreSQL 16,
Docker, GitHub Actions, pytest, ruff.

## License

MIT
