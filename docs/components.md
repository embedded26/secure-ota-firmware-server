# Components and Modules

```mermaid
flowchart LR
    admin_routes[routes/admin] --> releases
    device_routes[routes/device] --> releases
    device_routes --> deps
    public_routes[routes/public] --> signing
    releases --> signing
    releases --> rollout
    releases --> storage
    releases --> semver
    releases --> models
```

| Module | Responsibility |
|---|---|
| `services.semver` | Strict SemVer 2.0 parse/compare |
| `services.signing` | Canonical manifest encoding, key loading, Ed25519 sign/verify |
| `services.rollout` | Hash bucketing, halt decision (pure functions) |
| `services.storage` | Content-addressed, atomic, path-traversal-safe blob storage |
| `services.releases` | Business rules: create, eligibility, outcome recording, auto-halt |
| `api.deps` | Admin and device authentication |
| `api.routes.admin` | Release and device management, lifecycle transitions |
| `api.routes.device` | Check, download, report |
| `api.routes.public` | Public key |
| `scripts/fleet_simulator.py` | Reference device client: verifies signature and digest exactly as firmware should |
