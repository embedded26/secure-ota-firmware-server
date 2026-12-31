# System Architecture (High-Level Design)

## Context

```mermaid
flowchart LR
    CI[Firmware build pipeline] -- "upload image (API key)" --> OTA
    OPS[Release manager] -- "activate, rollout %, pause" --> OTA
    subgraph OTA["OTA server (this project)"]
        API[FastAPI] --> DB[(PostgreSQL)]
        API --> BLOB[(Firmware volume)]
    end
    DEV1[Device fleet] -- "check / download / report (device token)" --> API
```

## Containers

```mermaid
flowchart TB
    subgraph compose
        api["api<br/>FastAPI :8000"]
        db[("db<br/>PostgreSQL 16")]
        vol[("firmware volume<br/>/data/firmware")]
    end
    api --> db
    api --> vol
```

## Update sequence (v1)

The v2 sequence is in [update-trust.md](update-trust.md#update-check).

```mermaid
sequenceDiagram
    autonumber
    participant D as Device
    participant S as OTA server
    D->>S: POST /device/v1/check {current_version} (Bearer token, X-Device-Id)
    S->>S: authenticate, select highest eligible release
    S-->>D: manifest {version, sha256, size, url, signed_fields, signature}
    D->>D: verify Ed25519 signature with pinned public key
    D->>S: GET /device/v1/firmware/{id}
    S-->>D: image bytes
    D->>D: verify SHA-256 and size == signed manifest
    D->>D: write to inactive slot, reboot, self-test
    D->>S: POST /device/v1/report {installed | failed | rolled_back}
    S->>S: update inventory, auto-halt check
```

## Release lifecycle

```mermaid
stateDiagram-v2
    [*] --> draft: upload
    draft --> active
    draft --> revoked
    active --> paused: manual or auto-halt
    paused --> active
    active --> revoked
    paused --> revoked
    revoked --> [*]
```

## Eligibility rules

A device is offered release *R* when all hold:

1. `R.product == device.product` and `R.status == active`
2. `R.version > current_version` (semantic version ordering, prerelease < release)
3. device hardware revision ∈ `R.hw_revisions`
4. `current_version ≥ R.min_from_version` (if set)
5. `bucket(device_uid, R.id) < R.rollout_percent`

Among eligible releases the highest version wins.

## Device-side contract (v1)

Devices must:

1. Pin the server's Ed25519 public key in read-only storage at manufacturing.
2. Rebuild nothing: verify the signature over `signed_fields` exactly as received
   (canonical JSON: sorted keys, no whitespace).
3. Refuse the image if SHA-256 or size differ from the signed fields.
4. Refuse downgrades (compare versions locally too).
5. Install into an inactive slot and keep the previous image for rollback.
6. Report the outcome. A report that fails must never hold up the next check. Send it again later,
   and drop it on 404: a server restored from a backup does not know older offers.

## Key decisions

- Ed25519 signatures over a manifest ([ADR-0001](adr/0001-ed25519-signed-manifests.md))
- Deterministic hash bucketing for staged rollouts ([ADR-0002](adr/0002-hash-bucket-rollouts.md))
- Automatic halting on failure rate ([ADR-0003](adr/0003-automatic-rollout-halt.md))
- Offline root of trust as a TUF profile ([ADR-0004](adr/0004-offline-root-of-trust.md))
