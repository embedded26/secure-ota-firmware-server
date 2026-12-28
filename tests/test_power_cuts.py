"""Cut the power during every flash and fuse operation of an update, and look at what is left.

The last tests break the device on purpose and expect this harness to notice. Without them,
a harness that checks nothing would pass as well.
"""

import copy
from collections.abc import Callable

import pytest

from ota_device.boot import Bootloader, Bricked
from ota_device.device import Device
from ota_device.flash import Power, PowerLoss
from ota_device.store import RecordStore
from ota_device.trust import Rejected
from tests.trustkit import Server, Vendor, firmware, new_device, new_key

OLD, NEW = "1.0.0", "1.1.0"


class Broken(AssertionError):
    """An invariant does not hold."""


@pytest.fixture(scope="module")
def vendor() -> Vendor:
    """An update that also replaces the release and online keys and raises the counter."""
    vendor = Vendor()
    vendor.add(OLD)
    vendor.publish()
    vendor.rotate(release=[new_key()], online=[new_key()])
    vendor.add(NEW, counter=2)
    vendor.publish()
    return vendor


def progress(device: Device) -> dict[str, int]:
    """Values that must never go down, whatever happens."""
    device.trust.load()
    anchors = {n: a.value for n, a in device.trust.anchors.items() if device.trust.anchor(n)}
    return {"root": device.trust.root["version"], "counter": device.counter.value, **anchors}


def check(device: Device, before: dict[str, int], versions: tuple[str, ...]) -> dict[str, int]:
    """Look at the device as it wakes up after a cut."""
    try:
        after = progress(device)
        # A copy, because booting is itself an operation that changes stored state.
        image, data, _ = copy.deepcopy(device).bootloader.boot()
    except (Bricked, Rejected) as exc:
        raise Broken(f"does not boot: {exc}") from exc
    if image.version not in versions or data != firmware(image.version):
        raise Broken(f"runs something else: {image}")
    if after["root"] == before["root"]:
        lower = [k for k in before if after.get(k, 0) < before[k]]
        if lower:
            raise Broken(f"went back: {lower}")
    elif after["root"] < before["root"] or after["counter"] < before["counter"]:
        raise Broken("root or counter went back")
    return after


def explore(
    make: Callable[[], Device],
    server: Callable[[], Server],
    cuts: int,
    final: str = NEW,
    versions: tuple[str, ...] = (OLD, NEW),
) -> int:
    """Try every combination of `cuts` power cuts. Returns the number of runs."""
    runs = 0

    def run(device: Device, before: dict[str, int], left: int, reports: list) -> None:
        nonlocal runs
        # Without a cut: the device must finish the update from here.
        done = copy.deepcopy(device)
        target = server()
        try:
            done.power_on(target)
        except (Bricked, Rejected, AssertionError) as exc:
            raise Broken(f"cannot finish: {exc!r}") from exc
        runs += 1
        if done.version != final:
            raise Broken(f"ends with {done.version}")
        result = "installed" if final == NEW else "rolled_back"
        if (7, result) not in reports + target.reports:
            raise Broken("the server never heard of the result")
        if final == NEW and done.counter.value != 2:
            raise Broken("the security counter was not raised")
        if not left:
            return
        for operation in range(1, done.power.operations - device.power.operations + 1):
            for kind in Power.KINDS:
                victim = copy.deepcopy(device)
                victim.power.cut(operation, kind)
                target = server()
                with pytest.raises(PowerLoss):
                    victim.power_on(target)
                victim.power.restore()
                run(victim, check(victim, before, versions), left - 1, reports + target.reports)

    device = make()
    run(device, progress(device), cuts, [])
    return runs


def test_any_single_cut(vendor):
    runs = explore(lambda: new_device(vendor), lambda: Server(vendor, NEW), cuts=1)
    assert runs > 100  # every operation, three kinds of cut


def test_any_two_cuts():
    """The second cut hits the recovery from the first one."""
    small = Vendor()
    small.add(NEW, counter=2)
    small.publish()
    runs = explore(lambda: new_device(small), lambda: Server(small, NEW), cuts=2)
    assert runs > 5000


def test_cut_while_a_bad_image_is_tried_and_dropped(vendor):
    def make():
        return new_device(vendor, self_test=lambda data: data != firmware(NEW))

    explore(make, lambda: Server(vendor, NEW), cuts=1, final=OLD)


def test_attacker_waiting_after_the_cut(vendor):
    """First contact after the cut is a server that replays the state before the update."""
    past = Vendor()
    past.add(OLD)
    past.publish()
    now = copy.deepcopy(past)
    now.add(NEW, counter=2)
    now.publish()

    probe = new_device(past)
    probe.power_on(Server(past))
    start = probe.power.operations
    whole = copy.deepcopy(probe)
    whole.power_on(Server(now, NEW))
    refused = 0
    for operation in range(1, whole.power.operations - start + 1):
        for kind in Power.KINDS:
            device = copy.deepcopy(probe)
            device.power.cut(operation, kind)
            with pytest.raises(PowerLoss):
                device.power_on(Server(now, NEW))
            device.power.restore()
            before = progress(device)
            for offer in (None, OLD):
                try:
                    device.power_on(Server(past, offer))
                except Rejected as exc:
                    assert exc.reason in ("rollback", "downgrade")
                    refused += 1
            check(device, before, (OLD, NEW))
            device.power_on(Server(now, NEW))
            assert device.version == NEW
    assert refused > 50


def image_stops_working_after_a_cut(vendor: Vendor, bootloader: type[Bootloader]) -> set[str]:
    """The new image starts once, the power fails, and from then on it does not start."""

    def make() -> Device:
        device = new_device(vendor)
        device.bootloader.__class__ = bootloader
        return device

    whole, final = make(), set()
    start = whole.power.operations
    whole.power_on(Server(vendor, NEW))
    for operation in range(1, whole.power.operations - start + 1):
        for kind in Power.KINDS:
            device = make()
            device.power.cut(operation, kind)
            with pytest.raises(PowerLoss):
                device.power_on(Server(vendor, NEW))
            device.power.restore()
            device.self_test = lambda data: data != firmware(NEW)
            device.power_on(Server(vendor, NEW))
            final.add(device.version)
    return final


def test_image_that_stops_working_after_a_cut(vendor):
    assert image_stops_working_after_a_cut(vendor, Bootloader) == {OLD, NEW}


# ---- does the harness notice a broken device? ----


def test_notices_a_counter_raised_before_the_image_is_confirmed(vendor):
    class Early(Bootloader):
        def confirm(self) -> None:
            state = self.state
            if state["trial"]:
                self.counter.raise_to(state["slots"][1 - state["active"]]["security_counter"])
            super().confirm()

    with pytest.raises(Bricked):
        image_stops_working_after_a_cut(vendor, Early)


def test_notices_a_record_without_a_second_copy(vendor):
    class InPlace(RecordStore):
        def save(self, value):
            self.sectors = (self.sectors[0], self.sectors[0])
            super().save(value)

    def make():
        device = new_device(vendor)
        store = device.bootloader.store
        device.bootloader.store = InPlace(store.flash, store.sectors[0])
        device.bootloader.store.save(store.load())
        return device

    with pytest.raises(Broken, match="does not boot"):
        explore(make, lambda: Server(vendor, NEW), cuts=1)


def test_notices_a_record_without_a_checksum(vendor, monkeypatch):
    monkeypatch.setattr("ota_device.store.zlib.crc32", lambda data, start: 0)
    with pytest.raises((Broken, ValueError)):
        explore(lambda: new_device(vendor), lambda: Server(vendor, NEW), cuts=1)


def test_notices_uncounted_attempts(vendor):
    class Forgetful(Bootloader):
        def boot(self):
            result = super().boot()
            state = self.state
            if state["trial"]:
                self.store.save({**state, "attempts": 0})
            return result

    def make():
        device = new_device(vendor, self_test=lambda data: data != firmware(NEW))
        device.bootloader.__class__ = Forgetful
        return device

    with pytest.raises(Broken, match="keeps resetting"):
        explore(make, lambda: Server(vendor, NEW), cuts=0, final=OLD)


def test_notices_an_image_that_was_not_read_back(vendor):
    """A flash cell that does not take the data: the hash of the download looks right."""
    device = new_device(vendor)
    original = device.flash._apply
    slot = device.bootloader.slot_sectors[1] * device.flash.sector_size

    def stuck(start, old, new):
        if start == slot and new != b"\xff" * len(new):
            new = old[:1] + new[1:]
        original(start, old, new)

    device.flash._apply = stuck
    with pytest.raises(Rejected, match="bad-image"):
        device.power_on(Server(vendor, NEW))
    assert device.version == OLD
