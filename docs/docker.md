# Docker and Environment Setup

```bash
./entry.sh up          # creates .env with API key, DB password and Ed25519 signing key
./entry.sh fleet-sim --devices 50 --rollout 30
./entry.sh fleet-sim --rollout 100 --failure-rate 0.5   # watch the auto-halt
```

## Services and volumes

| Service | Notes |
|---|---|
| db | PostgreSQL 16, volume `pgdata` |
| api | Port 8000, volume `firmware` mounted at `/data/firmware` |

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `API_KEY` | generated | Admin key |
| `OTA_SIGNING_KEY` | generated | base64 32-byte Ed25519 private key; **back it up securely** |
| `STORAGE_DIR` | /data/firmware | Image storage path |
| `MAX_FIRMWARE_MB` | 64 | Upload limit |
| `PUBLIC_BASE_URL` | http://localhost:8000 | Base for download URLs in manifests |
| `AUTO_HALT_FAILURE_RATE` | 0.2 | Pause above this failure share |
| `AUTO_HALT_MIN_REPORTS` | 10 | Minimum reports before the rule applies |
| `DATABASE_URL`, `POSTGRES_*`, `LOG_LEVEL`, `API_PORT` | | As usual |

`./entry.sh keygen` replaces the signing key. Devices that pinned the old public key will
reject new manifests, so key rotation must be planned (see [security.md](security.md)).
