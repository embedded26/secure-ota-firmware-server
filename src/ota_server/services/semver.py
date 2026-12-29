"""Minimal semantic version parsing and comparison (MAJOR.MINOR.PATCH[-prerelease])."""

import re
from functools import total_ordering

_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$", re.ASCII)


@total_ordering
class Version:
    def __init__(self, text: str) -> None:
        m = _RE.match(text.strip())
        if not m:
            raise ValueError(f"invalid semantic version: {text!r}")
        self.text = text.strip()
        self.major, self.minor, self.patch = (int(m.group(i)) for i in (1, 2, 3))
        self.pre = m.group(4)

    def _key(self) -> tuple:
        # A release without prerelease ranks higher than the same version with one.
        pre = (
            ()
            if self.pre is None
            else tuple((0, int(p)) if p.isdigit() else (1, p) for p in self.pre.split("."))
        )
        return (self.major, self.minor, self.patch, self.pre is None, pre)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Version) and self._key() == other._key()

    def __lt__(self, other: "Version") -> bool:
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __str__(self) -> str:
        return self.text


def is_valid(text: str) -> bool:
    try:
        Version(text)
        return True
    except ValueError:
        return False
