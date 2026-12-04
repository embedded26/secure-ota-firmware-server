# Deployment and Infrastructure

```mermaid
flowchart LR
    dev[Devices] -- HTTPS 443 --> lb[TLS reverse proxy / CDN for downloads]
    ci[CI pipeline] -- HTTPS + API key --> lb
    lb --> api[api replicas]
    api --> db[(PostgreSQL)]
    api --> vol[(Shared firmware storage)]
```

## Steps

1. `./entry.sh setup`; set `PUBLIC_BASE_URL=https://ota.example.com`, `APP_ENV=production`.
2. Store `OTA_SIGNING_KEY` in a secret manager and inject it at runtime; keep an offline
   backup. Export the public key (`GET /public-key`) into the device build.
3. Terminate TLS at the proxy; set a request body limit ≥ `MAX_FIRMWARE_MB`.
4. `./entry.sh up && ./entry.sh health`.
5. In CI, upload each release build with the API key; activation stays a manual step.

## Rollout playbook

| Stage | Rollout | Gate |
|---|---|---|
| Canary | 1-5 % | 24 h, failure rate 0, telemetry normal |
| Early | 25 % | 48 h |
| Broad | 100 % | – |

Auto-halt protects every stage; resume with `PATCH {"status":"active"}` after analysis.

## Scaling

Downloads dominate traffic. Multiple API replicas need **shared** storage for
`STORAGE_DIR` (NFS, or replace `BlobStore` with S3-compatible storage and pre-signed URLs).

## Backups

`pg_dump` plus a copy of the firmware volume. Without the volume, releases cannot be
served; without the database, signatures and inventory are lost.
