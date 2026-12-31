"""The device as a whole: boot, self test, report, check, install, reboot."""

from collections.abc import Callable, Iterator
from typing import Any, Protocol

from ota_device.boot import Bootloader, Image, InstallError
from ota_device.flash import Flash, FuseCounter, Power
from ota_device.store import RecordStore
from ota_device.trust import Rejected, Transport, TrustClient, TrustStore
from ota_server.services.semver import Version

MAX_FAILURES = 3


class ReportRefused(Exception):
    """The server answered, but does not know this device or release and never will."""


class UpdateTransport(Transport, Protocol):
    def firmware(self, offer: dict[str, Any]) -> Iterator[bytes]: ...

    def report(self, release_id: int, status: str, detail: str) -> None: ...


def select_target(
    targets: dict[str, Any],
    name: object,
    product: str,
    hw_revision: str,
    running: Image,
    counter: int,
) -> Image:
    """Check the offered entry against this device. The server is not trusted to have done it."""
    try:
        entry = targets[name]  # type: ignore[index]
        custom = entry["custom"]
        version = Version(custom["version"])
        minimum = custom["min_from_version"]
        image = Image(
            version=custom["version"],
            sha256=entry["hashes"]["sha256"],
            length=entry["length"],
            security_counter=custom["security_counter"],
        )
        numbers = (image.length, image.security_counter)
        if any(type(n) is not int or n < 0 for n in numbers) or image.length == 0:
            raise ValueError("length or security_counter")
        if name != f"{product}-{image.version}.bin":
            raise ValueError("name")
        too_old = minimum is not None and Version(running.version) < Version(minimum)
        wrong_hardware = hw_revision not in custom["hw_revisions"]
    except (KeyError, TypeError, ValueError) as exc:
        raise Rejected("not-listed", f"{name}: {exc}") from None
    if wrong_hardware:
        raise Rejected("wrong-hardware", str(name))
    if too_old:
        raise Rejected("needs-intermediate", str(name))
    if version <= Version(running.version) or image.security_counter < counter:
        raise Rejected("downgrade", str(name))
    return image


class Device:
    """Everything volatile lives in local variables: a power cut loses it all."""

    def __init__(
        self,
        uid: str,
        product: str,
        hw_revision: str,
        slot_sectors: int = 8,
        self_test: Callable[[bytes], bool] = lambda image: True,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.uid = uid
        self.product = product
        self.hw_revision = hw_revision
        self.self_test = self_test
        self.power = Power()
        self.flash = Flash(self.power, sectors=6 + 2 * slot_sectors)
        self.counter = FuseCounter(self.power)
        self.trust = TrustStore(RecordStore(self.flash, 0, sectors_per_copy=2), product)
        self.bootloader = Bootloader(
            self.flash,
            RecordStore(self.flash, 4),
            self.counter,
            slots=(6, 6 + slot_sectors),
            size=slot_sectors * self.flash.sector_size,
        )
        self.client = TrustClient(self.trust, uid, clock)

    def provision(self, root: bytes, firmware: bytes, image: Image) -> None:
        self.trust.provision(root)
        self.bootloader.provision(firmware, image)

    @property
    def version(self) -> str:
        return self.bootloader.active.version

    def power_on(self, transport: UpdateTransport, max_resets: int = 20) -> str:
        """Run from reset until there is nothing left to do. Returns the outcome."""
        for _ in range(max_resets):
            _, data, trial = self.bootloader.boot()
            if trial:
                if not self.self_test(data):
                    continue  # the watchdog resets the device
                self.bootloader.confirm()
            self._report(transport)
            outcome = self._update(transport)
            if outcome != "installing":
                return outcome
        raise AssertionError("the device keeps resetting")

    def _report(self, transport: UpdateTransport) -> None:
        """Tell the server about the last trial. May repeat after a cut.

        A report that cannot be delivered never holds up the update that may repair the device. It
        is sent again after the next reset, unless the server refuses it for good.
        """
        result = self.bootloader.state["result"]
        if result:
            try:
                transport.report(result[0], result[1], "")
            except ReportRefused:
                pass  # for example a server restored from a backup older than the offer
            except OSError:
                return
            self.bootloader.result_reported()

    def _update(self, transport: UpdateTransport) -> str:
        running = self.bootloader.active
        targets, offer = self.client.refresh(transport, running.version)
        if offer is None:
            return "up-to-date"
        image = select_target(
            targets,
            offer.get("target"),
            self.product,
            self.hw_revision,
            running,
            self.counter.value,
        )
        digest, failures = self.bootloader.state["failures"]
        if digest == image.sha256 and failures >= MAX_FAILURES:
            return "given-up"
        release_id = offer.get("release_id")
        if type(release_id) is not int:
            raise Rejected("malformed", "release_id")
        try:
            self.bootloader.install(
                transport.firmware(offer), Image(**{**vars(image), "release_id": release_id})
            )
        except InstallError as exc:
            raise Rejected("bad-image", str(exc)) from None
        return "installing"
