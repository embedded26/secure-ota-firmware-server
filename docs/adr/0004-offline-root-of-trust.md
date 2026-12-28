# ADR-0004: Offline root of trust, as a profile of TUF

- Status: Proposed
- Date: 2026-12-28
- Extends: [ADR-0001](0001-ed25519-signed-manifests.md)

## Context
In v0.1.0 one Ed25519 key signs every manifest, and that key lives in the server's
environment. Four gaps follow:

1. Whoever controls the server controls every device, because the server can sign.
2. The key has no identifier and no successor. Replacing it means a firmware update signed
   by the key that is no longer trusted.
3. A manifest never expires. A captured one is valid forever.
4. Only the server refuses downgrades. A device sees a valid signature on an old image.

## Options

| Option | For | Against |
|---|---|---|
| Add `key_id`, `expires` and a counter to the v1 manifest | Small change | Re-invents root rotation, freeze protection and threshold signing, with no outside review |
| **The Update Framework (TUF)** | Reviewed specification covering exactly these attacks; a reference client exists to test against | Four signed files; assumes the client knows the time |
| Uptane | TUF for vehicles, with a per-vehicle director and a time server | A second repository and a director key that must be online; its weaker ECU class cannot rotate keys |
| SUIT (RFC 9019, RFC 9124) | Compact CBOR, made for constrained devices | Describes one update; key rotation and repository freshness are left to the deployer |
| MCUboot image signing | Verifies the image at every boot | Works below this layer. It complements a repository design and does not replace one |

## Decision
Use TUF metadata without changes to its format, one repository per product, and add only
what an MCU without a clock needs:

- **Root and release keys are never on the server.** The server holds one online key, for
  the `snapshot` and `timestamp` roles. It cannot sign firmware.
- **Every file names its product** (`x-product`). Without this, one root key used for two
  products would let metadata of one be replayed to the other.
- **A nonce-bound time statement** gives a device without a clock a trusted time, following
  the time server that Uptane described.
- **A security counter per image**, following MCUboot and Uptane, stops old firmware even
  when old metadata would still verify.
- **Every monotonic value a device stores is tagged with the keys that signed it.** It binds
  only while those keys are still trusted, so rotating a stolen key also undoes any damage
  done with it, such as a version number pushed to the maximum.

The v1 endpoint and manifest stay unchanged for devices already in the field.

## Consequences
- Publishing a release needs a signing step away from the server.
- Metadata must be renewed before it expires. Expiry stops *installing*; it never stops a
  device from *booting*.
- The server gains one dependency, `tuf`. The simulated device does not use it: it verifies
  metadata with its own code, and tests compare its verdicts with those of the TUF client.
