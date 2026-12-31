# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]
### Fixed
- The reference device keeps updating when the server refuses its report. It stopped at the report
  after every reset, for example once the server had been restored from an older backup.
- `entry.sh` and the container start in a clone on Windows. Git changed the line endings of the scripts.

### Security
- The [OpenSSF Scorecard](https://scorecard.dev) rates the protection of this repository every week, and the README shows the result.
- The base image is pinned by its digest, so a build always starts from the same image. Dependabot updates it.

## [3.0.0] - 2026-12-30
### Added
- CI updates two simulated fleets and expects the server to stop a bad release by itself.
- `/metrics` in the Prometheus format, with the API key. Requests that crash are now logged and counted.
- CI scans the image for known vulnerabilities, checks the code for security mistakes and fails if test
  coverage drops. A release needs matching versions and a changelog section, and its image has a
  parts list (SBOM) and a build record.
- `./entry.sh backup` and `restore` for the database and the firmware images, tested in CI.
- Offline root of trust for updates, as a profile of The Update Framework: root and release
  keys stay off the server, keys have IDs and successors, and metadata expires.
- `/device/v2/check` with a signed time bound to the device's nonce, `/device/v2/metadata`,
  and `/api/v2/trust` for publishing.
- `./entry.sh trust`, the offline signing tool, and `./entry.sh trust-fleet`, a demo fleet.
- A simulated device with rollback protection, tested against attacks and against power loss
  during every flash operation.
- `update_protocol` in the device list, to see which devices still use v1.
- Release upload accepts `v1_signature`, so the v1 key can leave the server.
- `OTA_V1_ENABLED=false` switches v1 update checks off when the fleet has moved, and
  `GET /api/v1/devices/protocols` shows when that is.
- The device list has pages (`after_id`) and a `protocol` filter.
- A release workflow that builds and signs everything for a version and leaves a draft, which a person reads and publishes. It can be rehearsed.
- CodeQL and a check of new dependencies on every pull request.
- Issue forms, and release notes in `docs/releases/`.

### Changed
- Containers of this project run without extra Linux rights, and their logs are limited to 50 MB each.
- `X-Request-ID` is kept only if it has at most 64 letters, digits, dots, dashes or underscores.
- The image and CI use Python 3.15.
- `OTA_SIGNING_KEY` is needed only while devices use the v1 API. That API is unchanged.
- Release upload no longer needs `OTA_SIGNING_KEY` for products with trust metadata.
- Firmware is copied to storage in pieces. Before, each upload was held in memory and blocked
  all other requests while it was stored.
- `MAX_FIRMWARE_MB` is at most 2047, the largest size the database can record.

### Fixed
- `./entry.sh setup` repeats an installation that was interrupted, and installs new package versions after an update.
- Anyone who could reach the server could fill its disk with a large request, because forms
  are read before the API key is checked. Such requests now get 413.
- A refused upload left its image on the volume.
- Two uploads of the same version at the same moment gave a 500 instead of a 409.
- Every update check read all events of the release. An index makes that independent of the
  size of the fleet.
- Another `API_PORT` in `.env` moved the port inside the container too, so nothing answered.
- Input that the service cannot use gets a clear 401, 413 or 422 instead of a 500: ids above 32 bits,
  text with NUL characters, NaN and infinity, API keys that are not ASCII.
- A database host that vanished is noticed after 15 seconds, also on an open connection.
- A revoked release could become `paused`, and so be activated again, if a failure report or another change
  arrived at the same moment.
- A full disk gives a 507 that says so. What is left of an upload that was killed is deleted after a day.
- Trust metadata with a fraction in it, and versions longer than 64 characters, gave a 500. A version with spaces around it counted as another one.

## [0.1.0] - 2026-12-28
First tagged release.

### Changed
- Dependencies are locked with hashes, and the image is built on Python 3.13.
- CI also runs the tests and migrations on PostgreSQL, checks types and audits dependencies.
- Workflow actions are pinned to commits, and dependency updates arrive grouped.

### Fixed
- Creation timestamps are NOT NULL in the database, as the models already declared.
- Rollout statistics and auto-halt count each device once, by its latest status.

### Removed
- The Dependabot auto-merge workflow, which never started and held write access.

### Security
- The service no longer starts with a missing or placeholder `API_KEY`.
- Devices can only report on a release that `/device/v1/check` offered them.
- Update checks use the registered hardware revision, not the one the device sends.
