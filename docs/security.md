# Security Considerations

## Threat model

| Threat | Mitigation |
|---|---|
| Malicious image injected in transit | v2: target list signed by the offline release key. v1: manifest signed by the server's key |
| **Server taken over** | v2: the server holds no key that can sign firmware. v1: not covered, its key is on the server |
| Signing key stolen | v2: replaced through a new root, see [runbook.md](runbook.md). v1: not recoverable remotely |
| Old answers replayed, or updates withheld | v2: signed time bound to the device's nonce, and expiry. v1: not covered |
| Image swapped on storage | Digest in signed manifest; blob path derived from digest |
| Rogue device downloads firmware for reverse engineering | Download requires device token and eligibility |
| Stolen device token | Per-device tokens, revocable by rotation; only hashes stored |
| Downgrade to a vulnerable version | Server never offers older versions. v2 devices also refuse them, by version and by security counter |
| Wrong hardware variant bricked | `hw_revisions` check on server; v2 devices check the signed list too |
| Bad release damages fleet | Staged rollout and auto-halt |
| Admin key leak | Long random key, TLS only, restrict by network; rotate |
| Disk filled by large requests | Bodies above 1 MB are refused while they arrive, unless they are uploads with a valid API key |
| Path traversal via digest | Strict hex/length validation in `BlobStore` |

## Key management

The design, with the consequences of losing each key, is in
[update-trust.md](update-trust.md).

- **Root keys:** make at least two or three on different machines, require two, and store
  them offline. They are used about once a year and in an emergency.
- **Release key:** on the machine that signs releases, never on the server. A CI job that
  holds it can release firmware, so protect that job like the key.
- **Online key** (`OTA_ONLINE_KEYS`): in the server's secret store.
- **v1 key** (`OTA_SIGNING_KEY`): the only protection of devices that have not moved to v2.
  Take it off the server as soon as the bridge release is signed.
- Key files from `./entry.sh trust keygen` are encrypted. Keep them out of the repository;
  `.gitignore` excludes `*.pem` as a second line of defence.

## Hardening checklist

- [ ] TLS everywhere (devices should validate the server certificate)
- [ ] Secret store for `OTA_ONLINE_KEYS`, `OTA_SIGNING_KEY` and `API_KEY`
- [ ] Root keys offline, with a threshold of at least two
- [ ] An alert on 503 answers from `/device/v2/check` and on `expires` in `/api/v2/trust`
- [ ] Database and storage not publicly reachable
- [ ] Logs monitored for 401 bursts (credential stuffing)
- [ ] Secure boot on devices verifying the installed image at every boot
