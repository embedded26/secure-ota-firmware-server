# Operations Runbook

## Daily checks

```bash
./entry.sh health
curl -s -H "X-API-Key: $API_KEY" localhost:8000/api/v1/releases | jq '.[] | {id,version,status,rollout_percent,status_reason}'
```

## Incidents

| Situation | Action |
|---|---|
| Release auto-halted | `GET /stats`; collect `detail` messages from events; fix and upload a new version, or resume with `PATCH {"status":"active"}` if the cause was external |
| Critical bug in an active release | `PATCH {"status":"revoked"}` immediately; publish a fixed higher version |
| Devices get no update | Check status `active`, `rollout_percent`, `hw_revisions`, `min_from_version`, device `product` and reported `current_version` |
| 503 on upload or `/public-key` | `OTA_SIGNING_KEY` missing/invalid |
| 410 on download | Firmware volume lost or not mounted; restore volume backup |
| Device lost its token | `POST /api/v1/devices/{id}/rotate-token`, provision new token |
| Compromised device | Delete the device or rotate its token |

## Procedures

**Ship a release:** upload (draft) → test on lab devices with a dedicated product name or
1 % rollout → activate → increase rollout per the playbook in [deployment.md](deployment.md).

**Signing key compromise:** stop the service, generate a new key, re-sign active releases
(re-upload), and deliver the new public key through the second pinned key slot.
