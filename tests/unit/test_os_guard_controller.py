from dataclasses import replace
from unittest.mock import Mock

import pytest

from tools.os_guard_controller import Flow, Guard, Nft, Snapshot, Unsafe


H, W = "a" * 64, "b" * 64
V4 = Flow("wan0", "192.0.2.2", "192.0.2.1", 80, "192.0.2.1")
V6 = Flow("wan1", "2001:db8::2", "2001:db8::1", 8080, "2001:db8::1")
GOOD = Snapshot("c" * 32, 1, 900_000_000, 2_000_000_000, True, True, True,
                (V4, V6), (V4, V6))


class Kernel:
    def __init__(self):
        self.writes = []
        self.current = None

    def commit(self, batch):
        self.writes.append(batch)
        if "chain local_tcp" in batch:
            self.current = W if "set web4" in batch else H

    def fingerprint(self):
        return self.current


def setup(*, active=True, clock=lambda: 1_000_000_000):
    kernel = Kernel()
    reader = Mock(return_value=GOOD)
    guard = Guard(("wan0", "wan1"), (22, 8443), GOOD.epoch, reader,
                  backend=kernel, clock=clock)
    if active:
        guard.deploy(hold_hash=H, web_hash=W)
    return guard, kernel, reader


def test_atomic_full_replacement_and_terminal_stop():
    guard, kernel, read = setup()
    first, second = kernel.writes
    assert first.startswith("create table inet azazel_management_boundary\n")
    assert "counter drop" in first and "web4" not in first
    assert second.startswith("delete table inet azazel_management_boundary\n")
    assert "add element" not in second
    guard.reconcile()
    batch = kernel.writes[-1]
    assert batch.count("flush set") == 4
    assert batch.count("timeout 500ms") == 2
    assert "web4_77616e30 { 192.0.2.2 . 192.0.2.1 . 80 . 192.0.2.1 " in batch
    assert "web6_77616e31 { 2001:db8::2 . 2001:db8::1 . 8080 . 2001:db8::1 " in batch
    read.return_value = replace(GOOD, serial=2, approved_flows=())
    guard.reconcile()
    assert "add element" not in kernel.writes[-1]
    guard.withdraw()
    assert kernel.current == H
    with pytest.raises(Unsafe):
        guard.reconcile()
    with pytest.raises(Unsafe):
        guard.deploy(hold_hash=H, web_hash=W)
    assert all("flush ruleset" not in batch and "azazel_edge" not in batch
               for batch in kernel.writes)


@pytest.mark.parametrize("change", [
    dict(epoch="e" * 32), dict(serial=True), dict(serial=1),
    dict(observed_ns=1_000_000_001), dict(observed_ns=749_999_999),
    dict(valid_until_ns=1_750_000_000), dict(listener_ok=1),
    dict(observation_ok=False), dict(topology_ok=False),
    dict(owned_redirects=(V4,)), dict(approved_flows=(V4, V4)),
    dict(approved_flows=[V4]), dict(approved_flows=(V4,) * 257),
])
def test_fault_after_grant_returns_to_hold(change):
    guard, kernel, read = setup()
    guard.reconcile()
    read.return_value = replace(replace(GOOD, serial=2), **change)
    with pytest.raises(Unsafe):
        guard.reconcile()
    assert kernel.current == H
    assert len(kernel.writes) == 4


@pytest.mark.parametrize("change", [
    dict(port=22), dict(port=8443), dict(port=18080), dict(port=True),
    dict(port=12222), dict(ingress="br0"), dict(ingress="other"),
    dict(source="192.0.2.1; accept"), dict(local="127.0.0.1"),
    dict(original="::"), dict(local="2001:db8::1"), dict(local="fe80::1%wan0"),
])
def test_no_invalid_flow_even_if_present_in_both_inputs(change):
    guard, kernel, read = setup()
    invalid = (replace(V4, **change),)
    read.return_value = replace(GOOD, owned_redirects=invalid, approved_flows=invalid)
    with pytest.raises(Unsafe):
        guard.reconcile()
    assert kernel.current == H
    assert all("add element" not in line for line in kernel.writes)


def test_refuse_unknown_existing_table():
    guard, kernel, _ = setup(active=False)
    with pytest.raises(Unsafe):
        guard.deploy(hold_hash=H, web_hash=W, previous_hash=W)
    assert not kernel.writes


def test_failed_web_readback_restores_hold():
    guard, kernel, _ = setup(active=False)
    kernel.fingerprint = Mock(side_effect=[H, "bad", H])
    with pytest.raises(Unsafe):
        guard.deploy(hold_hash=H, web_hash=W)
    assert kernel.current == H


@pytest.mark.parametrize("failure", ["overrun", "reader", "drift", "commit"])
def test_terminal_errors(failure):
    times = iter([1_000_000_000, 1_250_000_000])
    guard, kernel, read = setup(clock=times.__next__)
    if failure == "reader":
        read.side_effect = TimeoutError
    if failure == "drift":
        kernel.current = "changed"
    if failure == "commit":
        write = kernel.commit
        kernel.commit = Mock(side_effect=lambda b: write(b) if "chain" in b else
                             (_ for _ in ()).throw(OSError()))
    with pytest.raises(Unsafe):
        guard.reconcile()
    assert kernel.current == H
    with pytest.raises(Unsafe):
        guard.reconcile()


def test_unconfirmed_withdrawal_never_reports_success():
    guard, kernel, _ = setup()
    kernel.commit = Mock(side_effect=Unsafe("failed"))
    with pytest.raises(Unsafe):
        guard.withdraw()
    with pytest.raises(Unsafe):
        guard.reconcile()


def test_nft_uses_fixed_binary_and_stdin(monkeypatch):
    runner = Mock()
    monkeypatch.setattr("tools.os_guard_controller.subprocess.run", runner)
    Nft().commit("synthetic")
    assert runner.call_args.args[0] == ["/usr/sbin/nft", "-f", "-"]
    assert runner.call_args.kwargs["input"] == b"synthetic"
    assert "shell" not in runner.call_args.kwargs


def test_missing_table_recovered_even_when_fingerprint_fails():
    guard, kernel, _ = setup()
    kernel.current = None
    kernel.fingerprint = Mock(side_effect=[Unsafe("missing"), H])
    with pytest.raises(Unsafe):
        guard.reconcile()
    assert kernel.writes[-1].startswith(
        "add table inet azazel_management_boundary\n"
        "delete table inet azazel_management_boundary\n")
    assert kernel.current == H


def test_active_takeover_refused_even_for_known_web_hash():
    guard, kernel, _ = setup(active=False)
    kernel.current = W
    with pytest.raises(Unsafe):
        guard.deploy(hold_hash=H, web_hash=W, previous_hash=W)
    assert not kernel.writes


def test_epoch_barrier_precedes_all_lease_updates():
    guard, kernel, _ = setup()
    assert f"chain epoch_{GOOD.epoch} {{ }}" in kernel.writes[-1]
    guard.reconcile()
    assert kernel.writes[-1].splitlines()[0] == (
        f"flush chain inet azazel_management_boundary epoch_{GOOD.epoch}")


def test_handoff_from_verified_hold():
    guard, kernel, _ = setup(active=False)
    kernel.current = H
    guard.deploy(hold_hash=H, web_hash=W, previous_hash=H)
    assert kernel.current == W
