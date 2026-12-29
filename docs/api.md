# API Reference

OpenAPI UI at `/docs`.

## Admin (header `X-API-Key`)

| Method | Path | Description |
|---|---|---|
| POST | `/api/v1/releases` | Multipart upload: `product`, `version`, `hw_revisions` (comma list), `notes`, `min_from_version`, `v1_signature` (made offline), `firmware` (file) |
| GET | `/api/v1/releases?product=` | List releases |
| GET | `/api/v1/releases/{id}` | Release detail |
| PATCH | `/api/v1/releases/{id}` | `status`, `rollout_percent`, `notes` |
| GET | `/api/v1/releases/{id}/stats` | Distinct devices per status and failure rate |
| POST | `/api/v1/devices` | Register device → returns `token` once |
| GET | `/api/v1/devices?product&version&protocol&after_id&limit` | Inventory, 500 devices per page by default, at most 10,000. For the next page pass the last `id` as `after_id`. `protocol` is `v1`, `v2` or `none` (never checked for an update) |
| GET | `/api/v1/devices/protocols` | Devices and latest contact per product and update protocol |
| POST | `/api/v1/devices/{id}/rotate-token` | Issue a new token, old one stops working |
| DELETE | `/api/v1/devices/{id}` | Remove device |

```bash
curl -X POST localhost:8000/api/v1/releases -H "X-API-Key: $API_KEY" \
  -F product=sensor-node -F version=1.1.0 -F hw_revisions=revA,revB \
  -F notes="Fixes watchdog reset" -F firmware=@build/app.bin

curl -X PATCH localhost:8000/api/v1/releases/2 -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" -d '{"status":"active"}'
curl -X PATCH localhost:8000/api/v1/releases/2 -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" -d '{"rollout_percent":10}'
```

## Device (headers `Authorization: Bearer <token>`, `X-Device-Id: <uid>`)

| Method | Path | Description |
|---|---|---|
| POST | `/device/v1/check` | `{"current_version":"1.0.0"}`; the server uses the registered `hw_revision` |
| GET | `/device/v1/firmware/{release_id}` | Image (header `X-Firmware-SHA256`) |
| POST | `/device/v1/report` | `{"release_id":2,"status":"installed","detail":""}`; 404 unless `/check` offered this release to the device |

Check response:

```json
{
  "update_available": true,
  "manifest": {
    "release_id": 2, "product": "sensor-node", "version": "1.1.0",
    "sha256": "9f2c...", "size_bytes": 98304,
    "url": "https://ota.example.com/device/v1/firmware/2",
    "signature": "base64...",
    "signed_fields": {"product": "sensor-node", "version": "1.1.0", "sha256": "9f2c...",
                      "size_bytes": 98304, "hw_revisions": ["revA", "revB"],
                      "min_from_version": null}
  }
}
```

## Trust metadata (v2)

Design: [update-trust.md](update-trust.md).

| Method | Path | Description |
|---|---|---|
| GET | `/api/v2/online-keys` | Admin. Public halves of `OTA_ONLINE_KEYS`, to be listed in the root |
| POST | `/api/v2/trust/{product}` | Admin. `{"roots":[...],"targets":{...}}`: new root versions and the target list, stored together or not at all |
| GET | `/api/v2/trust`, `/api/v2/trust/{product}` | Admin. Versions, expiry dates and listed targets |
| GET | `/device/v2/metadata/{file}` | Device. `timestamp.json`, `{n}.root.json`, `{n}.snapshot.json`, `{n}.targets.json` |
| POST | `/device/v2/check` | Device. `{"current_version":"1.0.0","nonce":"<32-64 hex digits>"}` |

v2 devices download and report through the v1 endpoints above, also when `OTA_V1_ENABLED` is off.

```json
{
  "update_available": true,
  "offer": {"release_id": 2, "target": "sensor-node-1.1.0.bin", "url": "https://ota.example.com/device/v1/firmware/2"},
  "time": {
    "signed": {"_type": "x-ota-time", "x-product": "sensor-node", "device": "node-0001",
               "nonce": "5f0c...", "time": "2027-01-01T08:00:00Z", "timestamp_version": 29980800},
    "signatures": [{"keyid": "d1fb...", "sig": "9a41..."}]
  }
}
```

The offer is a hint. A device acts on it only if the signed target list contains the entry.

## Public

| Method | Path | Description |
|---|---|---|
| GET | `/public-key` | Key of v1 manifests: `{"algorithm":"Ed25519","public_key":"base64"}` |
| GET | `/health/live`, `/health/ready` | Health |
| GET | `/metrics` | Request counts, durations and process figures in the Prometheus format; needs the API key |

## Errors

| Status | When |
|---|---|
| 401 | Wrong API key or device credentials |
| 404 | Unknown resource, or firmware not available to this device |
| 409 | Duplicate release/device, invalid status transition, rollout change on revoked release, repeated target list version |
| 410 | Blob missing on disk (storage problem); `/device/v1/check` and `/public-key` when `OTA_V1_ENABLED` is off |
| 413 | Request body larger than 1 MB, or than `MAX_FIRMWARE_MB` for an upload with a valid API key |
| 422 | Invalid version, empty or oversized image, validation errors, trust metadata that breaks a rule |
| 503 | Signing key missing or invalid; root or target list expired |
