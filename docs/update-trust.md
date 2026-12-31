# Update Trust Design

How a device decides that a firmware image is authentic, current and safe to install, and
how it survives losing power while doing so. The reasons for choosing TUF are in
[ADR-0004](adr/0004-offline-root-of-trust.md).

## Goals

An attacker is assumed to control the network, and may also steal some of the keys.

| # | Property |
|---|---|
| P1 | A device installs only images listed in metadata signed by the release key |
| P2 | Control of the server alone never leads to new firmware on a device |
| P3 | Any key except a threshold of root keys can be replaced without touching devices, for every device that receives the new root |
| P4 | A device never installs firmware older than what it has already confirmed |
| P5 | A recorded answer cannot be replayed, even to a device without a clock |
| P6 | A power cut at any point leaves a device that boots authentic firmware and can finish the update later |
| P7 | Expired or missing metadata never stops a device from booting |

Not covered: an attacker who can write the device's flash directly (that needs secure boot,
for example MCUboot), confidentiality of images, and denial of service by dropping traffic.

## Keys

| Role | Signs | Kept | If stolen |
|---|---|---|---|
| `root` | The list of keys, thresholds and their successors | Offline, several people | Threshold stolen: the product is lost. Fewer: nothing, replace it |
| `targets` (release key) | Which images exist, for which hardware, with which counter | Release machine or hardware token | Attacker also needs the server to deliver. Replace through a new root |
| `snapshot`, `timestamp` (online key) | "This is the latest", every few hours, and the time | Server | Attacker can withhold updates or offer a recalled release, not forge one. Replace through a new root |
| v1 key | v0.1.0 manifests | Server, until the fleet has migrated | Devices still on v1 are exposed, as in v0.1.0 |

A key ID is the SHA-256 of the canonical form of the public key, as in TUF. The profile
recomputes it, so one key listed under two IDs cannot satisfy a threshold of two.

## Metadata

Standard TUF 1.0 files with Ed25519 keys and consistent snapshots, plus these fields:

| Field | Where | Meaning |
|---|---|---|
| `x-product` | every file | The product the file belongs to |
| `x-issued` | `root`, `targets` | Signing time. Proves that time is at least this late |
| `custom.version`, `custom.hw_revisions`, `custom.min_from_version` | each target | Same rules as v1 |
| `custom.security_counter` | each target | Raised when a release fixes a vulnerability that must not come back |
| `x-highest-counter` | `targets` | Highest counter ever listed, kept when a target is removed. New targets must reach it, or devices on the removed release would refuse them |

## Update check

```mermaid
sequenceDiagram
    autonumber
    participant D as Device
    participant S as Server
    D->>S: GET metadata/{N+1}.root.json, until 404
    D->>D: verify with root N and root N+1, store
    D->>S: POST /device/v2/check {current_version, nonce}
    S-->>D: signed time statement, offered release
    D->>D: verify nonce, device ID, product, timestamp version
    D->>S: GET timestamp, snapshot, targets
    D->>D: signatures, versions, hashes, expiry
    D->>D: hardware, version and security counter of the offered target
    D->>S: GET /device/v1/firmware/{id}
    D->>D: write spare slot, read it back, compare SHA-256
    D->>D: schedule a trial boot
```

The server chooses *whether* a device gets an update, which is what staged rollout needs.
It cannot choose *what*: the offer only names an entry in the signed target list.

### Time without a clock

The device sends a random nonce. The server answers with a statement signed by the
`timestamp` key that contains the nonce, the device ID, the product, the current time and the
latest `timestamp.json` version. A recorded answer has the wrong nonce.

The device computes `now` as the latest of: the attested time, the stored time floors, the
`x-issued` values it has verified, and its own clock if it has one. Time never moves back.

### Stored values belong to keys

A device stores versions and time floors so that they cannot go back. That creates another
risk: a thief of the online key can sign version 2147483647 or the year 2100, and after the
key is replaced the device would reject every honest file.

Each stored value therefore carries the IDs of the keys that signed it, and is ignored when
those keys can no longer reach the role's threshold under the current root. The comparison
is with the *signers*, not with "did the role's key list change": adding a second key must
not reset anything, because files signed by the first one are still valid and could be
replayed.

Root files come first, and their expiry is judged only after this step. Otherwise a stolen online
key could make the very root that revokes it look expired.

## Surviving power loss

Flash is modelled as NOR flash: a sector is erased to `0xFF`, and programming only clears
bits. A cut can leave a page half programmed or a sector half erased.

| Data | Method |
|---|---|
| Trust state, boot state | Two copies. A record is written over the older one with a sequence number and a CRC, so the previous record stays intact until the new one is complete |
| Image | Written to the spare slot; the hash is taken by reading flash back, not from the network buffer |
| Trial boot | Attempts are counted *before* jumping to the new image, so a crash loop ends in a return to the old one |
| Security counter | Raised only *after* the new image is confirmed. The other order can brick: a cut in between would leave the old image below the counter and the new one unconfirmed |
| Outcome report | Kept until the server has it, and sent again after a reset. It never holds up the next check, and a 404 drops it |

## Known limits

- **Revocation works only on devices that see it.** A device learns of a new root by asking
  for it. An attacker who controls its connection can answer that there is none, and the old
  keys stay valid for that device. With its own clock it is safe once the root it knows
  expires, a year by default. Without a clock, a thief of the online key can stop the time,
  and there is no end. TUF has the same limit. Protection: TLS with a verified server
  certificate, a device clock, and shorter root lifetimes (`--days`) at the price of signing
  the root more often.
- **Online key stolen:** the thief can hide updates, and can show a device an older target
  list it has not yet replaced, so a recalled release may still be installed. They cannot
  add firmware. A device with its own clock is safe once that list expires.
- **Release key and online key stolen:** the thief can install firmware on every device that
  has not seen a new root, see above. That firmware can also raise the security counter for
  good, because fuses do not go back.
- **The first root is trusted because it was built in.** Protect the build that embeds it.
- **An interrupted download starts again** from the beginning.
- **The device is a model.** See the limits in [testing.md](testing.md#limits).

## Moving a v0.1.0 fleet

A v0.1.0 device pins one public key and knows only `/device/v1/check`. It cannot verify a
root, so the first root must arrive inside firmware that the old key signs.

1. Upgrade the server. Nothing changes for devices.
2. Create root and release keys offline and publish the first metadata.
3. Build a **bridge release**: firmware with the new update agent and `1.root.json` compiled
   in. Upload it with a v1 signature, and roll it out in stages as usual.
4. Each device installs it over v1, then uses only v2 and never accepts a v1 manifest again.
5. Watch `GET /api/v1/devices/protocols`. When no device is left on `v1`, set
   `OTA_V1_ENABLED=false` and remove `OTA_SIGNING_KEY`.

A device that comes back later with old firmware gets 410 from `/device/v1/check` and appears
as `v1` in that list again. To let it move, switch v1 on until it has installed a bridge
release. The bridge keeps the signature it was uploaded with, so the key is not needed.

Between steps 2 and 5 the v1 key can move off the server too: sign the bridge offline and
upload the signature with it.

This cannot repair a v1 key that is already stolen. Its holder can sign a bridge of their own
for any device that has not moved yet.

## Prior work

None of the parts is new. Roles, rotation and recovery come from
[TUF](https://theupdateframework.io/specification/); release counters, the signed time and
resetting it with its key from [Uptane](https://uptane.org/docs/2.1.0/deployment/best-practices);
counters and trial boots from [MCUboot](https://docs.mcuboot.com/design.html), whose simulator
also interrupts flash operations one by one.
[libtufnano](https://foundries.io/insights/blog/foundriesfactory-updating-microcontrollers) is
a TUF client in C for microcontrollers.

What this project adds is the combination in one small system, and the evidence for it in
[testing.md](testing.md): one harness that interrupts metadata and image storage together,
and verdicts compared with the TUF client.
