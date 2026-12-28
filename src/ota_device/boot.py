"""Boot loader model: two image slots, trial boots and the security counter."""

import hashlib
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

from ota_device.flash import Flash, FuseCounter
from ota_device.store import RecordStore

MAX_ATTEMPTS = 3


class Bricked(Exception):  # noqa: N818 (a final state, not an error to handle)
    """No image may be booted. The tests exist to show that this never happens."""


class InstallError(Exception):
    """The image was not installed; the running one is unaffected."""


@dataclass(frozen=True)
class Image:
    version: str
    sha256: str
    length: int
    security_counter: int
    release_id: int = 0


class Bootloader:
    """State: {active, slots, trial, attempts, result, failures}.

    `result` is an outcome that the server has not been told yet. `failures` is the hash of
    the last image that did not start, and how often it failed.
    """

    def __init__(
        self,
        flash: Flash,
        store: RecordStore,
        counter: FuseCounter,
        slots: tuple[int, int],
        size: int,
    ) -> None:
        self.flash = flash
        self.store = store
        self.counter = counter
        self.slot_sectors = slots
        self.slot_size = size

    def provision(self, data: bytes, image: Image) -> None:
        """Factory state: one confirmed image in slot 0."""
        self._write_slot(0, [data], image.length)
        self.counter.raise_to(image.security_counter)
        self.store.save(
            {
                "active": 0,
                "slots": [asdict(image), None],
                "trial": False,
                "attempts": 0,
                "result": None,
                "failures": ["", 0],
            }
        )

    @property
    def state(self) -> dict[str, Any]:
        state = self.store.load()
        if state is None:
            raise Bricked("no valid boot state")
        return state

    def _image(self, state: dict[str, Any], slot: int) -> Image | None:
        data = state["slots"][slot]
        return Image(**data) if data else None

    @property
    def active(self) -> Image:
        state = self.state
        image = self._image(state, state["active"])
        assert image is not None
        return image

    def _slot_bytes(self, slot: int, length: int) -> bytes:
        return self.flash.read(self.slot_sectors[slot] * self.flash.sector_size, length)

    def _bootable(self, slot: int, image: Image | None) -> bool:
        return (
            image is not None
            and image.security_counter >= self.counter.value
            and hashlib.sha256(self._slot_bytes(slot, image.length)).hexdigest() == image.sha256
        )

    # ---- called at reset ----

    def boot(self) -> tuple[Image, bytes, bool]:
        """Choose an image. Returns it with its bytes, and whether this is a trial."""
        state = self.state
        active, spare = state["active"], 1 - state["active"]
        if state["trial"]:
            image = self._image(state, spare)
            if state["attempts"] < MAX_ATTEMPTS and self._bootable(spare, image):
                assert image is not None
                # Count first: the image may hang or crash before it can report anything.
                state["attempts"] += 1
                self.store.save(state)
                return image, self._slot_bytes(spare, image.length), True
            self._abandon_trial(state)
        image = self._image(state, active)
        if image is None or not self._bootable(active, image):
            raise Bricked("the confirmed image cannot be booted")
        # Finishes a confirmation that was cut short. See confirm().
        self.counter.raise_to(image.security_counter)
        return image, self._slot_bytes(active, image.length), False

    def _abandon_trial(self, state: dict[str, Any]) -> None:
        failed = state["slots"][1 - state["active"]]
        digest, count = state["failures"]
        state["failures"] = [failed["sha256"], count + 1 if digest == failed["sha256"] else 1]
        state["result"] = [failed["release_id"], "rolled_back"]
        state["trial"] = False
        state["attempts"] = 0
        self.store.save(state)

    # ---- called by the running firmware ----

    def confirm(self) -> None:
        """Make the trial image permanent."""
        state = self.state
        if not state["trial"]:
            return
        state["active"] = 1 - state["active"]
        state["trial"] = False
        state["attempts"] = 0
        state["result"] = [state["slots"][state["active"]]["release_id"], "installed"]
        self.store.save(state)
        # Only now. Raising it earlier could leave no image that is allowed to boot.
        self.counter.raise_to(self.active.security_counter)

    def install(self, chunks: Iterable[bytes], image: Image) -> None:
        """Write the spare slot, check it, and schedule a trial boot."""
        state = self.state
        if state["trial"]:
            raise InstallError("a trial is already scheduled")
        if image.length > self.slot_size:
            raise InstallError("the image does not fit in a slot")
        spare = 1 - state["active"]
        self._write_slot(spare, chunks, image.length)
        if hashlib.sha256(self._slot_bytes(spare, image.length)).hexdigest() != image.sha256:
            raise InstallError("the image does not match its signed hash")
        state["slots"][spare] = asdict(image)
        state["trial"] = True
        state["attempts"] = 0
        self.store.save(state)

    def _write_slot(self, slot: int, chunks: Iterable[bytes], length: int) -> None:
        """Write exactly `length` bytes, holding at most one chunk and one page in memory."""
        first, size = self.slot_sectors[slot], self.flash.sector_size
        for sector in range(first, first + -(-length // size)):
            self.flash.erase(sector)
        address, pending, received = first * size, b"", 0
        for chunk in chunks:
            received += len(chunk)
            if received > length:
                raise InstallError("the image is longer than its signed length")
            pending += chunk
            whole = len(pending) - len(pending) % self.flash.page
            self.flash.program(address, pending[:whole])
            address, pending = address + whole, pending[whole:]
        self.flash.program(address, pending)

    def result_reported(self) -> None:
        state = self.state
        state["result"] = None
        self.store.save(state)
