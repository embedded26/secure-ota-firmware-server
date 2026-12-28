"""NOR flash, a fuse counter, and a power supply that can fail during any operation on them."""

import random

ERASED = 0xFF


class PowerLoss(Exception):
    """The device lost power. Only flash and fuses keep their content."""


class Power:
    """Counts operations that change stored state and cuts the power during a chosen one.

    Kinds of cut:
      after   the operation completes, nothing after it happens
      prefix  only the first half of the bytes changes
      bits    a random part of the bits changes, anywhere in the page or sector
    A cut before operation n is the same as "after" operation n - 1.
    """

    KINDS = ("after", "prefix", "bits")

    def __init__(self) -> None:
        self.operations = 0
        self._cut_at: int | None = None
        self._kind = "after"

    def cut(self, in_operations: int, kind: str = "after") -> None:
        self._cut_at = self.operations + in_operations
        self._kind = kind

    def restore(self) -> None:
        self._cut_at = None

    def next(self) -> str | None:
        """Register one operation; returns the kind of cut if the power fails during it."""
        self.operations += 1
        return self._kind if self.operations == self._cut_at else None


class Flash:
    """Erase sets a whole sector to 0xFF. Programming a page can only clear bits."""

    def __init__(self, power: Power, sectors: int, sector_size: int = 4096, page: int = 256):
        self.power = power
        self.sector_size = sector_size
        self.page = page
        self._data = bytearray([ERASED]) * (sectors * sector_size)

    def __len__(self) -> int:
        return len(self._data)

    def read(self, address: int, length: int) -> bytes:
        if not 0 <= address <= address + length <= len(self._data):
            raise ValueError("read outside flash")
        return bytes(self._data[address : address + length])

    def erase(self, sector: int) -> None:
        start = sector * self.sector_size
        old = self.read(start, self.sector_size)
        self._apply(start, old, bytes([ERASED]) * self.sector_size)

    def program(self, address: int, data: bytes) -> None:
        if address % self.page:
            raise ValueError("programming must start on a page boundary")
        for offset in range(0, len(data), self.page):
            chunk = data[offset : offset + self.page]
            old = self.read(address + offset, len(chunk))
            new = bytes(a & b for a, b in zip(old, chunk, strict=True))
            self._apply(address + offset, old, new)

    def _apply(self, start: int, old: bytes, new: bytes) -> None:
        cut = self.power.next()
        if cut == "prefix":
            half = len(new) // 2
            new = new[:half] + old[half:]
        elif cut == "bits":
            rng = random.Random(self.power.operations)  # noqa: S311 (repeatable on purpose)
            mask = rng.randbytes(len(new))
            new = bytes(o ^ ((o ^ n) & m) for o, n, m in zip(old, new, mask, strict=True))
        self._data[start : start + len(new)] = new
        if cut:
            raise PowerLoss


class FuseCounter:
    """Counter in one-time programmable fuses: one fuse per step, never goes back."""

    def __init__(self, power: Power, value: int = 0) -> None:
        self.power = power
        self.value = value

    def raise_to(self, target: int) -> None:
        while self.value < target:
            cut = self.power.next()
            if cut in (None, "after"):
                self.value += 1
            if cut:
                raise PowerLoss
