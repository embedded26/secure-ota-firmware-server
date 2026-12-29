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
| `OTA_SIGNING_KEY` | generated | v1: base64 32-byte Ed25519 private key; **back it up securely**. Empty once all devices use v2 |
| `OTA_V1_ENABLED` | true | `false` once all devices use v2: v1 update checks answer 410, uploads need no v1 key |
| `OTA_V1_PUBLIC_KEY` | empty | v1: public key, when manifests are signed offline |
| `OTA_ONLINE_KEYS` | generated | v2: base64 Ed25519 private keys, comma-separated. Sign freshness and time, never firmware |
| `ONLINE_METADATA_HOURS` | 48 | v2: lifetime of `snapshot` and `timestamp`, renewed after half of it |
| `STORAGE_DIR` | /data/firmware | Image storage path |
| `MAX_FIRMWARE_MB` | 64 | Upload limit, at most 2047. Other request bodies are limited to 1 MB |
| `PUBLIC_BASE_URL` | http://localhost:8000 | Base for download URLs in manifests |
| `AUTO_HALT_FAILURE_RATE` | 0.2 | Pause above this failure share |
| `AUTO_HALT_MIN_REPORTS` | 10 | Minimum reports before the rule applies |
| `DATABASE_URL`, `POSTGRES_*`, `LOG_LEVEL`, `API_PORT` | | As usual |

`./entry.sh keygen` replaces the v1 signing key. Devices that pinned the old public key will
reject new manifests, so it is for new installations only. v2 keys can be replaced at any time, see
[runbook.md](runbook.md).
