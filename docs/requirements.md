# Requirements and Problem Statement

## Problem

Connected embedded products (sensors, controllers, gateways) need firmware updates for
security fixes and features long after they leave the factory. Common failure modes in
the field:

- Firmware is served from a plain file share or web server: devices cannot prove that an
  image is **authentic** and **unmodified**.
- A new version is pushed to the **whole fleet at once**; one bad build bricks or degrades
  every device before anyone notices.
- Images built for one **hardware revision** are installed on another.
- Devices skip mandatory intermediate versions (e.g. a bootloader migration).
- Nobody knows which device runs which version, or how an update went.

These risks are addressed by guidance such as the IoT security baseline ETSI EN 303 645
(secure updates) and NIST SP 800-193 (firmware resiliency).

## Goal

A server that publishes **signed** firmware manifests, delivers images only to
**eligible** devices, rolls out **gradually**, **halts automatically** on high failure
rates and keeps an **inventory** of device versions and update outcomes.

## Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Upload a firmware image with product, semantic version, compatible hardware revisions, optional minimum source version and release notes. |
| FR-2 | Compute SHA-256 and size, store the image content-addressed, sign a canonical manifest with Ed25519. |
| FR-3 | Release lifecycle: draft → active ⇄ paused → revoked (revoked is final). |
| FR-4 | Rollout percentage 0-100 with stable per-device bucketing (increasing the percentage only adds devices). |
| FR-5 | Register devices and issue a per-device secret token (shown once, stored hashed); rotate tokens. |
| FR-6 | Device check: return the highest active, compatible, newer release the device is in the rollout for. |
| FR-7 | Device download only for releases the device is eligible for. |
| FR-8 | Device reports: downloading, verified, installed, failed, rolled_back. |
| FR-9 | Auto-pause an active release when failures exceed a configured rate after a minimum number of reports. |
| FR-10 | Release statistics and device inventory filters (product, version). |
| FR-11 | Publish the verification public key. |
| FR-12 | Accept trust metadata signed offline, check it, and serve it to devices with a signed time. |
| FR-13 | Replace any signing key without touching devices. |

## Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-1 | Keys that can approve firmware are never on the server (v2). The v1 key may be, until the fleet has moved. |
| NFR-2 | Device tokens are 256-bit random values; only SHA-256 hashes are stored. |
| NFR-3 | Image storage is atomic (temporary file + rename) and deduplicated by digest. |
| NFR-4 | Upload size limit (default 64 MB). |
| NFR-5 | Containerised with persistent volumes for database and images; health checks; migrations. |

## Out of scope

Delta updates and production firmware for the device. `ota_device` is a model of the update
agent and boot loader; the contract is in [update-trust.md](update-trust.md) for v2 and in
[architecture.md](architecture.md#device-side-contract-v1) for v1. Also out of scope:
hardware security modules and multi-tenant organisations.
