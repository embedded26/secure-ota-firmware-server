# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]
### Security
- The service no longer starts with a missing or placeholder `API_KEY`.
- Devices can only report on a release that `/device/v1/check` offered them.
- Update checks use the registered hardware revision, not the one the device sends.
### Fixed
- Rollout statistics and auto-halt count each device once, by its latest status.

## [1.0.0] - 2026-12-01
### Added
- Initial public release.
