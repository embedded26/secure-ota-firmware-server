# Testing Strategy

| File | Level | Coverage |
|---|---|---|
| `test_units.py` | Unit | SemVer ordering incl. prereleases, invalid versions, sign/verify, tamper detection, canonical encoding, bad keys, rollout stability/monotonicity/distribution, per-release spread, halt rule, blob store + path traversal |
| `test_api.py` | Integration | Admin auth, upload hashing/signing, duplicate/invalid uploads, full device flow (draft invisible → active → verify signature → download → digest → report → inventory updated), device auth, hardware + min version rules, highest eligible version, lifecycle transitions, 25 % rollout share over 200 devices, auto-halt, token rotation |

```bash
./entry.sh test
./entry.sh lint
```

## End-to-end

`./entry.sh up`, then:

1. `./entry.sh fleet-sim --devices 60 --rollout 30` → about 30 % of devices install.
2. `./entry.sh fleet-sim --devices 60 --rollout 100 --failure-rate 0.5` → release status
   becomes `paused` with reason `auto-halted: ...`.

The simulator implements the device-side verification sequence, so it doubles as a
reference for firmware developers.

## PostgreSQL

The suite uses SQLite by default. CI also runs it on PostgreSQL 16, the deployed database,
and checks that the migrations match the models. To do the same locally, point
`TEST_DATABASE_URL` at an empty throwaway database, because the tests drop every table:

```bash
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/scratch ./entry.sh test
```
