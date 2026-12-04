# Security Considerations

## Threat model

| Threat | Mitigation |
|---|---|
| Malicious image injected on the server or in transit | Ed25519 signature over manifest (incl. SHA-256 and size); devices verify with a pinned key |
| Image swapped on storage | Digest in signed manifest; blob path derived from digest |
| Rogue device downloads firmware for reverse engineering | Download requires device token and eligibility |
| Stolen device token | Per-device tokens, revocable by rotation; only hashes stored |
| Downgrade to a vulnerable version | Server never offers older versions; devices must also refuse downgrades |
| Wrong hardware variant bricked | `hw_revisions` check on server; device should check too |
| Bad release damages fleet | Staged rollout and auto-halt |
| Admin key leak | Long random key, TLS only, restrict by network; rotate |
| Path traversal via digest | Strict hex/length validation in `BlobStore` |

## Key management

- The private key is the root of trust. Keep it out of the repository and images; inject
  from a secret store; restrict who can read it.
- For high-assurance products move signing to an HSM or a separate offline signing step;
  `signing.sign` is the single place to change.
- Plan key rotation: ship devices with two public keys (current and next) so the server
  can switch without bricking devices.

## Hardening checklist

- [ ] TLS everywhere (devices should validate the server certificate)
- [ ] Secret store for `OTA_SIGNING_KEY` and `API_KEY`
- [ ] Database and storage not publicly reachable
- [ ] Logs monitored for 401 bursts (credential stuffing)
- [ ] Secure boot on devices verifying the installed image at every boot
