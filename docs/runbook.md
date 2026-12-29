# Operations Runbook

## Daily checks

```bash
./entry.sh health
curl -s -H "X-API-Key: $API_KEY" localhost:8000/api/v1/releases | jq '.[] | {id,version,status,rollout_percent,status_reason}'
```

## Metrics

`/metrics` counts requests by route and status, and measures how long they take. A crash counts as
status 500. It needs the API key, so tell Prometheus to send it:

```yaml
scrape_configs:
  - job_name: ota-server
    http_headers:
      X-API-Key: { files: [/etc/prometheus/ota-server.key] }
    static_configs:
      - targets: ["ota-server:8000"]
```

Two alerts to start with:

```yaml
- alert: ServerErrors
  expr: sum(rate(http_requests_total{job="ota-server",status=~"5.."}[5m])) > 0
  for: 5m
- alert: ServiceDown
  expr: up{job="ota-server"} == 0
  for: 2m
```

The figures describe one API process and start at zero when it restarts.

## Incidents

| Situation | Action |
|---|---|
| Release auto-halted | `GET /stats`; collect `detail` messages from events; fix and upload a new version, or resume with `PATCH {"status":"active"}` if the cause was external |
| Critical bug in an active release | `PATCH {"status":"revoked"}` immediately; publish a fixed higher version |
| 503 on `/device/v2/check` | The root or target list has expired: no v2 device can update. `trust renew` or `trust rotate`, sign, publish |
| v2 devices report nothing after a check | They refused the metadata. Compare `GET /api/v2/trust/{product}` with the files in `trust/` |
| Devices get no update | Check status `active`, `rollout_percent`, `hw_revisions`, `min_from_version`, device `product` and reported `current_version` |
| 503 on upload or `/public-key` | `OTA_SIGNING_KEY` missing/invalid |
| 410 on `/device/v1/check` | A device with v1 firmware after `OTA_V1_ENABLED=false`. List them with `GET /api/v1/devices?protocol=v1`, switch v1 on until they have installed a bridge release |
| 413 on upload | Image larger than `MAX_FIRMWARE_MB`, or a wrong API key |
| `upload-*.tmp` files on the firmware volume | The server was killed during an upload. Delete those older than a day |
| 410 on download | Firmware volume lost or not mounted; restore volume backup |
| Device lost its token | `POST /api/v1/devices/{id}/rotate-token`, provision new token |
| Compromised device | Delete the device or rotate its token |

## Procedures

**Ship a release:** upload (draft) → test on lab devices with a dedicated product name or
1 % rollout → activate → increase rollout per the playbook in [deployment.md](deployment.md).

**Renew before expiry:** the target list lasts 90 days and the root a year by default. Expiry
stops updates, never running devices. Check `expires` in `GET /api/v2/trust` weekly.

**Revoke a release for good:** set it to `revoked`, then `trust remove-target`, sign and
publish. The first stops the server at once. The second makes devices refuse the release as
soon as they have seen the new list. If the version is already installed somewhere, ship a
fixed release with a higher `--security-counter`. A later release never needs less than the
highest counter listed so far: the tool uses it by default, and tool and server refuse a lower
one. If you mistyped a counter and have not published it, restore `targets.json` from version
control.

**Replace a key:** `trust rotate` with the new public key, sign the root, publish.

| Key | Command | Then |
|---|---|---|
| Online | `rotate --online new.pub.json` | First set `OTA_ONLINE_KEYS=new,old` and restart. Remove the old key after publishing |
| Release | `rotate --release new.pub.json` | `renew`, sign the targets with the new key, publish both together |
| Root | `rotate --root a --root b --root c` (the full new list) | Sign with the old threshold *and* the new one |

If a key was stolen, do this at once and check that the target list holds only your releases.
A device is safe from the stolen key only once it has received the new root. An attacker who
controls its connection can hide the root, see the
[known limits](update-trust.md#known-limits). So look in `GET /api/v1/devices` for devices whose
`last_seen` is older than the new root, and treat them as exposed. Values that the thief pushed
too high are forgotten together with the key.

**v1 signing key compromise:** devices still on v1 cannot be protected remotely. Move the
rest of the fleet to v2 as fast as the rollout playbook allows, and revoke v1 releases that
are not yours.
