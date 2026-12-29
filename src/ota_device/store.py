"""A small record that survives losing power while it is being replaced."""

import json
import struct
import zlib
from typing import Any

from ota_device.flash import Flash

_HEADER = struct.Struct("<4sIII")
_MAGIC = b"REC1"


class RecordStore:
    """Two copies in flash. The older one is overwritten, so one valid record always remains."""

    def __init__(self, flash: Flash, first_sector: int, sectors_per_copy: int = 1) -> None:
        self.flash = flash
        self.sectors_per_copy = sectors_per_copy
        self.sectors = (first_sector, first_sector + sectors_per_copy)
        self.capacity = sectors_per_copy * flash.sector_size - _HEADER.size

    def _read(self, sector: int) -> tuple[int, bytes] | None:
        start = sector * self.flash.sector_size
        magic, sequence, length, crc = _HEADER.unpack(self.flash.read(start, _HEADER.size))
        if magic != _MAGIC or length > self.capacity:
            return None
        payload = self.flash.read(start + _HEADER.size, length)
        if zlib.crc32(payload, sequence) != crc:
            return None
        return sequence, payload

    def _newest(self) -> tuple[int, int, bytes] | None:
        found = [(r[0], s, r[1]) for s in self.sectors if (r := self._read(s))]
        return max(found, default=None)

    def load(self) -> dict[str, Any] | None:
        newest = self._newest()
        return json.loads(newest[2]) if newest else None

    def save(self, value: dict[str, Any]) -> None:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        if len(payload) > self.capacity:
            raise ValueError("record does not fit")
        newest = self._newest()
        sequence, used = (newest[0] + 1, newest[1]) if newest else (1, self.sectors[1])
        sector = self.sectors[0] if used == self.sectors[1] else self.sectors[1]
        header = _HEADER.pack(_MAGIC, sequence, len(payload), zlib.crc32(payload, sequence))
        for offset in range(self.sectors_per_copy):
            self.flash.erase(sector + offset)
        self.flash.program(sector * self.flash.sector_size, header + payload)
