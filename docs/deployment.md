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
   An upload is written to `/tmp` first and then copied to the firmware volume, so both need
   room for one image. Memory use does not depend on its size.
4. `./entry.sh up && ./entry.sh health`.
5. In CI, upload each release build with the API key; activation stays a manual step.

## Signed trust metadata

One time per product, on a machine that is not the server. Collect each public key file from
the person who made the key.

```bash
./entry.sh trust keygen ~/keys/root-1.pem      # repeat for root-2, root-3 and release
curl -s -H "X-API-Key: $API_KEY" $URL/api/v2/online-keys | jq '.[0]' > online.pub.json

./entry.sh trust init --dir trust/sensor-node --product sensor-node \
  --root root-1.pub.json --root root-2.pub.json --root root-3.pub.json --root-threshold 2 \
  --release release.pub.json --online online.pub.json
./entry.sh trust sign root --dir trust/sensor-node --key ~/keys/root-1.pem
./entry.sh trust sign root --dir trust/sensor-node --key ~/keys/root-2.pem
```

`online-keys` comes from the server, so compare its key ID with the server's operator before
signing. Compile `trust/sensor-node/1.root.json` into the firmware.

For each release, after uploading the image:

```bash
./entry.sh trust add-target --dir trust/sensor-node --image build/app.bin \
  --version 1.2.0 --hw revA,revB        # --security-counter N when old firmware must not return
./entry.sh trust sign targets --dir trust/sensor-node --key ~/keys/release.pem
API_KEY=... ./entry.sh trust publish --dir trust/sensor-node --url https://ota.example.com
```

The files in `trust/` are public. Keep them in version control: they are also the backup.

## Upgrading from v0.1.0

Devices need no change when the server is upgraded, and the database migration keeps all
data. `.env` needs `OTA_ONLINE_KEYS`; `./entry.sh up` adds it.

Then move the fleet:

1. Set up the metadata as above.
2. Build a bridge release: firmware with the new update agent and `1.root.json`. Upload it
   while `OTA_SIGNING_KEY` is set, or sign it with `./entry.sh trust sign-v1` elsewhere, set
   `OTA_V1_PUBLIC_KEY`, and pass the result as `v1_signature`.
3. Roll it out with the playbook below. Later releases must contain the agent as well,
   because a late device may skip the bridge.
4. `GET /api/v1/devices/protocols` counts the devices on each protocol. Devices listed under
   `null` have never checked for an update: find out which firmware they run. When none is on
   `v1`, set `OTA_V1_ENABLED=false`, remove `OTA_SIGNING_KEY` and `OTA_V1_PUBLIC_KEY`, and
   restart.

To go back to v0.1.0, run `alembic downgrade 0002` first. That deletes the stored metadata;
devices that already moved to v2 get no updates until the server is upgraded again.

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

```bash
./entry.sh backup                # writes the database and the firmware images to backups/<time>.tar
./entry.sh restore <file>        # stops the services, loads the file, starts them again
```

Run `backup` from cron and copy the files to another machine, together with `.env`: it holds the
passwords and signing keys, and the backup does not. `restore` keeps the data it replaces in a second database and says
how to delete it. If the backup cannot be loaded, the current database stays as it is, and `./entry.sh up` starts the services
again. CI runs both commands on every change.

Without the images, releases cannot be served; without the database, signatures and inventory
are lost.

After restoring an older backup, publish the newest files from `trust/` again. Devices refuse
a target list older than one they have seen. The online files correct themselves.
