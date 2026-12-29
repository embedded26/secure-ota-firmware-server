# Low-Level Design

## Package layout

```
src/ota_server/
├── main.py               App factory, logging middleware
├── config.py             Settings
├── schemas.py            API models, semantic version validation
├── api/
│   ├── deps.py           require_api_key, current_device (bearer token + X-Device-Id)
│   └── routes/           admin.py, device.py, public.py, health.py
├── db/models.py          Release, Device, UpdateEvent
└── services/
    ├── semver.py         Version parsing and ordering
    ├── signing.py        Canonical JSON, Ed25519 sign/verify, SHA-256
    ├── rollout.py        Bucketing, halt rule
    ├── storage.py        Content-addressed blob store
    ├── releases.py       ReleaseService: create, candidate_for, record, stats
    └── trust.py          TrustService: publish, renew, attest_time
src/ota_trust/            TUF profile, key files, offline signing tool
src/ota_device/           Simulated device: flash, store, boot, trust, device
```

## Class diagram

```mermaid
classDiagram
    class ReleaseService {
        +create(product, version, hw_revisions, data, notes, min_from) Release
        +candidate_for(device, current, deliverable) Release
        +record(device, release, status, detail)
        +stats(release_id) dict
        -_maybe_halt(release)
    }
    class BlobStore {
        +put(sha256, data) Path
        +path_for(sha256) Path
        +exists(sha256) bool
    }
    class Version {
        +major
        +minor
        +patch
        +pre
    }
    ReleaseService --> BlobStore
    ReleaseService --> Version
    ReleaseService ..> signing
    ReleaseService ..> rollout
```

## Signed fields (v1)

The v2 metadata is described in [update-trust.md](update-trust.md).

```json
{"hw_revisions":["revA","revB"],"min_from_version":null,"product":"sensor-node",
 "sha256":"9f2c...","size_bytes":98304,"version":"1.1.0"}
```

Encoded with `json.dumps(sort_keys=True, separators=(",", ":"))` and signed with Ed25519
(64-byte signature, base64). Hardware revisions are sorted so the encoding is stable.

## Semantic versions

`MAJOR.MINOR.PATCH[-PRERELEASE]`, no leading zeros. Ordering key:
`(major, minor, patch, is_release, prerelease identifiers)` where numeric identifiers
compare numerically and rank below alphanumeric ones (SemVer 2.0 rules).

## Bucketing

`bucket = uint32(sha256(f"{device_uid}:{release_id}")[0:4]) mod 100`. A device is in the
rollout when `bucket < percent`. Properties: uniform, stable, monotonic in percent, and a
different early-adopter group per release.

## Auto-halt

Counted per release over **distinct devices** per status. After every `installed`,
`failed` or `rolled_back` report:

```
failures = failed + rolled_back
if failures + installed >= AUTO_HALT_MIN_REPORTS and failures / total > AUTO_HALT_FAILURE_RATE:
    status = paused; status_reason = "auto-halted: ..."
```

## Authentication

| Caller | Mechanism | Storage |
|---|---|---|
| Admin / CI | `X-API-Key` header, constant-time compare | env var |
| Device | `Authorization: Bearer <token>` + `X-Device-Id` | SHA-256 of token in `devices.token_hash` |

`current_device` also updates `last_seen`.
