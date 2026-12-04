# ADR-0003: Automatic halt on failure rate

- Status: Accepted
- Date: 2026-12-01

## Context
Bad releases are often noticed only after support tickets arrive.

## Decision
Pause an active release when distinct-device failures exceed `AUTO_HALT_FAILURE_RATE`
after at least `AUTO_HALT_MIN_REPORTS` outcomes.

## Consequences
Limits blast radius without human reaction time. Pausing is reversible; revoking stays a
human decision.
