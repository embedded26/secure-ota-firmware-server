# Testing Strategy

| File | Level | Coverage |
|---|---|---|
| `test_units.py` | Unit | SemVer ordering incl. prereleases, invalid versions, sign/verify, tamper detection, canonical encoding, bad keys, rollout stability/monotonicity/distribution, per-release spread, halt rule, blob store + path traversal |
| `test_api.py` | Integration | Admin auth, upload hashing/signing, duplicate/invalid uploads, full device flow (draft invisible → active → verify signature → download → digest → report → inventory updated), device auth, hardware + min version rules, highest eligible version, lifecycle transitions, 25 % rollout share over 200 devices, auto-halt, token rotation |
| `test_uploads_and_retirement.py` | Integration | Memory during a 48 MB upload, refused uploads leave no files, simultaneous uploads, body limits with and without API key, switching v1 off, inventory pages |
| `test_attacks.py` | Attack | Replay, freeze, rollback, mixed files, endless data, harmful offers, each stolen key and what ends the damage, rotations; verdicts compared with the TUF reference client |
| `test_power_cuts.py` | Fault injection | Power lost during every flash and fuse operation, singly and in pairs |
| `test_trust_rules.py` | Unit | Each metadata rule broken on its own and signed with the right keys |
| `test_trust_api.py` | Integration | Publishing, renewal, rotation and restore over HTTP; the signing tool; moving a v0.1.0 device and database |

```bash
./entry.sh test
./entry.sh lint
```

## Power cuts

`test_power_cuts.py` runs an update once, counts the operations that change stored state,
and repeats it with the power failing at each one: after the operation, with half of the
bytes changed, or with random bits changed. After every cut the device must boot authentic
firmware, no version or counter may have gone back, and the update must still finish.

| Scenario | Runs |
|---|---|
| Update with a key rotation, one cut | about 120 |
| Update, then a second cut at every point of the recovery | about 5,100 |

Four tests break the device on purpose (counter raised too early, one copy of a record, no
checksum, attempts not counted) and require the harness to fail.

## Comparison with the TUF client

`tuf.ngclient` and the simulated device, which share no verification code, follow the same
40 random histories of 25 states: honest ones, replayed or damaged files, wrong keys,
rotations. The device must never accept what the reference client refuses. It is stricter in
one case, a changed timestamp under a version it already has.

## Limits

The device is a model in Python. It says nothing about timing, memory use or the flash of a
particular chip, for example bits that read differently each time after an interrupted
erase. Firmware that implements the protocol needs its own tests on hardware.

## End-to-end

`./entry.sh up`, then:

1. `./entry.sh fleet-sim --devices 60 --rollout 30` → about 30 % of devices install.
2. `./entry.sh fleet-sim --devices 60 --rollout 100 --failure-rate 0.5` → release status
   becomes `paused` with reason `auto-halted: ...`.

3. `./entry.sh trust-fleet --devices 20 --rollout 50` → the same with signed trust metadata
   and the reference device, including trial boots and returns to the old image.

The simulator implements the device-side verification sequence, so it doubles as a
reference for firmware developers.

## Simulated equipment

CI also updates two simulated fleets over HTTP, one with signed metadata, and expects the server to stop a
release that most devices cannot start.

## PostgreSQL

The suite uses SQLite by default. CI also runs it on PostgreSQL 16, the deployed database,
and checks that the migrations match the models. To do the same locally, point
`TEST_DATABASE_URL` at an empty throwaway database, because the tests drop every table:

```bash
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/scratch ./entry.sh test
```
