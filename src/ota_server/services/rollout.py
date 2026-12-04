"""Staged rollout eligibility and automatic halting."""

import hashlib


def bucket(device_uid: str, release_id: int) -> int:
    """Stable 0-99 bucket per device and release.

    The same device always lands in the same bucket for a release, so raising the rollout
    percentage only adds devices; it never removes devices that already got the update.
    Including the release id spreads early adopters differently for every release.
    """
    digest = hashlib.sha256(f"{device_uid}:{release_id}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % 100


def in_rollout(device_uid: str, release_id: int, percent: int) -> bool:
    return bucket(device_uid, release_id) < percent


def should_halt(failures: int, successes: int, max_rate: float, min_reports: int) -> bool:
    total = failures + successes
    return total >= min_reports and failures / total > max_rate
