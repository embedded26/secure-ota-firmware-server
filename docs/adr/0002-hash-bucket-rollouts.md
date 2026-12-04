# ADR-0002: Deterministic hash buckets for staged rollouts

- Status: Accepted
- Date: 2026-12-01

## Context
Gradual rollouts must be reproducible and must not flip devices in and out of a release.

## Decision
`bucket = sha256(device_uid:release_id) mod 100`; offer when `bucket < rollout_percent`.

## Consequences
No per-device state is needed; raising the percentage only adds devices; each release gets
a different canary group so the same devices are not always first.
