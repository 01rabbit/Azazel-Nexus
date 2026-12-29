"""Real Linux rename/fsync and process-death tests on synthetic, unbooted trees."""
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile

from unittest import TestCase, mock

if __name__ != "__main__":
    import pytest

import slot_transition as m


def digest(data):
    return hashlib.sha256(data).hexdigest()


def make_slot(root, version, external):
    (root / "bin").mkdir(parents=True)
    (root / "config").mkdir()
    parts = {"bin/azazel-edge-core": f"#!/bin/sh\necho {version}\n".encode(),
             "config/redirect_policy.yaml": external}
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, data in parts.items():
            (root / name).write_bytes(data)
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    (root / "bin/azazel-edge-core").chmod(0o755)
    payload = archive.getvalue()
    stem = "azazel-edge-core-" + version + "-x86_64"
    (root / (stem + ".tar.gz")).write_bytes(payload)
    manifest = dict(package="azazel-edge-core", artifact=stem + ".tar.gz",
                    contract="azazel-edge-core/package-manifest/v2", version=version, architecture="x86_64", digest="sha256:" + digest(payload),
                    capabilities=["gateway_observation_v1"], components=[
                        dict(path=name, digest="sha256:" + digest(data)) for name, data in parts.items()])
    (root / (stem + ".manifest.json")).write_text(json.dumps(manifest))
    # Opaque fixture bytes; this exercise has no signing or authentication step.
    if version == "0.2.4":
        m.NEW_MANIFEST = digest((root / (stem + ".manifest.json")).read_bytes())
    (root / (stem + ".manifest.json.sig")).write_bytes(bytes(64))
    return m.fingerprint(m.inventory(root)), manifest["digest"]


def fixture(lab):
    image = lab / "image"
    receipts = []
    archives = []
    (image / m.POLICY.parent).mkdir(parents=True)
    for version, slot, policy in zip(m.VERSIONS, (m.SLOT, m.NEXT), m.POLICIES):
        contents = version.encode()
        receipt, archive = make_slot(image / slot, version, contents)
        receipts.append(receipt)
        archives.append(archive)
        (image / policy).write_bytes(contents)
        (image / policy).chmod(0o644)
    m.ARCHIVES = archives
    m.LEGACY, m.WEB = map(lambda v: digest(v.encode()), m.VERSIONS)
    (image / m.JOURNAL).mkdir(mode=0o700)
    (image / m.ADMIN).mkdir(parents=True)
    (image / m.VENDOR).mkdir(parents=True)
    for unit in m.UNITS:
        name = unit + ".service"
        (image / m.VENDOR / name).write_bytes((m.PACKAGING / "systemd" / name).read_bytes())
    floor = m.edge_issuer.encode_floor(m.edge_issuer.EdgeFloor(m.VERSIONS[0], archives[0]))
    (image / m.FLOOR.parent).mkdir(parents=True)
    (image / m.FLOOR).write_bytes(floor)
    (image / m.FLOOR).chmod(0o644)
    receipts.append(digest(floor))
    return receipts


EVENTS = [
    unit + ".service.d:" + suffix for unit in m.UNITS for suffix in
    ("created", "91-edge-slot.conf:record-synced", "91-edge-slot.conf:record-linked",
     "91-edge-slot.conf:record-durable")
] + [name + ":" + suffix for i, name in enumerate(m.STEPS) for suffix in
     (("renamed", "names-durable") if i else ()) +
     ("record-synced", "record-linked", "record-durable")]


def child(lab, refs, stop=None):
    pid = os.fork()
    if not pid:
        def power_cut(event):
            if event == stop:
                os.kill(os.getpid(), signal.SIGKILL)
        try:
            m.transition(lab, refs, cut=power_cut)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(2)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == (-signal.SIGKILL if stop else 0)


def check_start_paths(image):
    env = {**os.environ, "XDG_RUNTIME_DIR": str(image.parent)}
    subprocess.run(["systemd-analyze", "--user", "condition", f"AssertPathExists={image}"],
                   env=env, capture_output=True, check=True)
    binary = image / m.SLOT / "bin/azazel-edge-core"
    if binary.exists():
        version = subprocess.check_output([binary]).strip()
        assert version == (image / m.POLICY).read_bytes()
        assert version == (image / m.SLOT / "config/redirect_policy.yaml").read_bytes()
    for unit in m.UNITS:
        drop = image / f"etc/systemd/system/{unit}.service.d/91-edge-slot.conf"
        if not drop.exists():
            assert binary.exists() and version == b"0.2.3"
        else:
            assert drop.read_bytes() == m.BOOT_GATE
            marker = drop.read_text().split("AssertPathExists=")[1].strip()
            resolved = image / marker.lstrip("/")
            result = subprocess.run(["systemd-analyze", "--user", "condition", f"AssertPathExists={resolved}"],
                                    env={**os.environ, "XDG_RUNTIME_DIR": str(image.parent)},
                                    capture_output=True)
            assert result.returncode == (0 if resolved.exists() else 1), result.stderr
            if resolved.exists():
                assert binary.exists() and version == b"0.2.4"


def exercise(lab, scenario):
    refs = fixture(lab)
    image = lab / "image"
    old_inode = (image / m.SLOT).stat().st_ino
    if scenario in EVENTS:
        child(lab, refs, scenario)
        check_start_paths(image)
        if not (image / m.JOURNAL / m.STEPS[-1]).exists():
            assert not m.transition(lab, refs, check_only=True)
        child(lab, refs)
        assert m.transition(lab, refs, check_only=True)
        check_start_paths(image)
        assert (image / m.PREVIOUS).stat().st_ino == old_inode
        before = m.inventory(image)
        child(lab, refs)
        assert m.inventory(image) == before
        return
    if scenario.startswith("fsync-error-"):
        step = int(scenario[-1])
        pending = False
        original = m.sync

        def mark(event):
            nonlocal pending
            pending = event == m.STEPS[step] + ":renamed"

        def fail_barrier(path):
            if pending:
                raise OSError("injected directory sync failure")
            original(path)

        with mock.patch.object(m, "sync", fail_barrier):
            with TestCase().assertRaisesRegex(OSError, "injected"):
                m.transition(lab, refs, cut=mark)
        assert {p.name for p in (image / m.JOURNAL).iterdir()} == set(m.STEPS[:step])
        check_start_paths(image)
        child(lab, refs)
        assert m.transition(lab, refs, check_only=True)
        return
    if scenario == "locked":
        fd = os.open(image / m.JOURNAL, m.DIR_FLAGS)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with TestCase().assertRaises(BlockingIOError):
                m.transition(lab, refs)
        finally:
            os.close(fd)
        return
    if scenario.startswith("barrier-"):
        target = scenario[8:]
        real = os.fsync
        events = []

        def trace(fd):
            path = os.readlink(f'/proc/self/fd/{fd}')
            for label, parent in [('gate', image / m.ADMIN / (m.UNITS[0] + '.service.d')),
                                  ('journal', image / m.JOURNAL)]:
                if target == label and Path(path).parent == parent and path.endswith(' (deleted)'):
                    raise OSError('injected file sync')
            if target == 'inputs' and path == str(image / m.POLICY):
                raise OSError('injected file sync')
            real(fd)
            events.append(path)

        with mock.patch.object(os, 'fsync', trace):
            if target == 'order':
                assert m.transition(lab, refs, cut=events.append)
                for step, parent in zip(m.STEPS[1:], [m.SLOT.parent, m.POLICY.parent, m.SLOT.parent]):
                    i = events.index(step + ':renamed')
                    assert events[i + 1:i + 3] == [str(image / parent), step + ':names-durable']
                    assert i + 2 < events.index(step + ':record-synced') < events.index(step + ':record-linked')
                    j = events.index(step + ':record-linked')
                    assert events[j + 1:j + 3] == [str(image / m.JOURNAL), step + ':record-durable']
            else:
                with TestCase().assertRaisesRegex(OSError, 'injected file sync'):
                    m.transition(lab, refs)
                assert not list((image / m.JOURNAL).iterdir())
                assert m.observed(image, refs[:2]) == 0
        check_start_paths(image)
        child(lab, refs)
        assert m.transition(lab, refs, check_only=True)
        check_start_paths(image)
        return
    if scenario == "double-cut":
        for stop in ("slot-withdrawn:renamed", "policy-exchanged:record-linked",
                     "slot-promoted:renamed"):
            child(lab, refs, stop)
            check_start_paths(image)
            assert not m.transition(lab, refs, check_only=True)
        child(lab, refs)
        check_start_paths(image)
        assert m.transition(lab, refs, check_only=True)
        assert (image / m.PREVIOUS).stat().st_ino == old_inode
        return
    if scenario in ("missing-inhibit", "journal-bytes"):
        child(lab, refs, "policy-exchanged:renamed")
        if scenario == "missing-inhibit":
            gate = image / m.ADMIN / f"{m.UNITS[-1]}.service.d/91-edge-slot.conf"
            gate.rename(lab / "saved-inhibit")
        else:
            record = image / m.JOURNAL / m.STEPS[0]
            record.write_bytes(b"!" + record.read_bytes()[1:])
    elif scenario == "unknown-file":
        (image / m.SLOT / "unexpected").write_text("preserve")
    elif scenario == "later-override":
        drop = image / m.ADMIN / f"{m.UNITS[0]}.service.d"
        drop.mkdir()
        (drop / "99-override.conf").write_text("[Unit]\nAssertPathExists=\n")
    elif scenario == "vendor-drift":
        (image / m.VENDOR / (m.UNITS[0] + ".service")).write_text("[Service]\nExecStart=/bin/true\n")
    elif scenario == "extra-archive":
        (image / m.SLOT / "unknown.tar.gz").write_bytes(b"extra")
        refs[0] = m.fingerprint(m.inventory(image / m.SLOT))
    elif scenario == "advanced-floor":
        child(lab, refs, "slot-withdrawn:renamed")
        floor = m.edge_issuer.encode_floor(m.edge_issuer.EdgeFloor(m.VERSIONS[1], m.ARCHIVES[1]))
        (image / m.FLOOR).write_bytes(floor)
        refs[2] = digest(floor)
    elif scenario == "hardlink":
        os.link(image / m.SLOT / "config/redirect_policy.yaml", lab / "second-name")
        with TestCase().assertRaisesRegex(m.Blocked, "file limits"):
            m.transition(lab, refs)
        assert not list((image / m.JOURNAL).iterdir())
        return
    elif scenario == "ownership":
        (image / m.SLOT / "config").chmod(0o777)
    elif scenario == "swapped-policy":
        m.rename(image / m.POLICY, image / m.POLICY_STAGE, exchange=True)
    elif scenario == "journal-gap":
        (image / m.JOURNAL / m.STEPS[-1]).touch()
    elif scenario == "reference-substitution":
        child(lab, refs, "slot-withdrawn:renamed")
        refs[1] = "f" * 64
    elif scenario == "broken-gate":
        child(lab, refs, "policy-exchanged:renamed")
        gate = image / f"etc/systemd/system/{m.UNITS[0]}.service.d/91-edge-slot.conf"
        gate.write_text("[Unit]\n")
    elif scenario == "bad-component":
        (image / m.NEXT / "bin/azazel-edge-core").write_bytes(b"foreign")
        refs[1] = m.fingerprint(m.inventory(image / m.NEXT))
    elif scenario == "retained-corrupt":
        child(lab, refs, "policy-exchanged:renamed")
        (image / m.PREVIOUS / "config/redirect_policy.yaml").write_text("unknown")
    else:
        raise AssertionError(scenario)
    before = m.inventory(image)
    reason = {
        "reference-substitution": "journal mismatch",
        "missing-inhibit": "missing boot inhibit", "journal-bytes": "journal mismatch",
        "later-override": "unreviewed service drop-in", "vendor-drift": "unreviewed service fragment",
        "advanced-floor": "unexpected trust floor", "extra-archive": "unexpected installed file set",
        "journal-gap": "journal gap or unknown entry", "broken-gate": "unexpected unit drop-in",
        "swapped-policy": "unknown slot/policy combination", "bad-component": "component mismatch",
    }.get(scenario, "slot differs from independently reviewed inventory")
    for check_only in (True, False):
        with TestCase().assertRaisesRegex(m.Blocked, reason):
            m.transition(lab, refs, check_only=check_only)
        assert m.inventory(image) == before


BASE = EVENTS + ["locked", "unknown-file", "ownership", "swapped-policy",
                         "journal-gap", "reference-substitution", "broken-gate", "bad-component",
                         "retained-corrupt", "later-override", "vendor-drift", "extra-archive", "advanced-floor", "hardlink",
                         "fsync-error-1", "fsync-error-2", "fsync-error-3"]
EXTRA = ["missing-inhibit", "journal-bytes", "double-cut", "barrier-gate",
         "barrier-inputs", "barrier-journal", "barrier-order"]


def test_isolated_transition(tmp_path, scenario):
    # UID 0 only inside a disposable user namespace. No mount, NIC, or VM setup.
    if not all(shutil.which(tool) for tool in ("unshare", "systemd-analyze")):
        pytest.skip("Linux namespace and systemd assertion tools required")
    probe = subprocess.run(["unshare", "-Urn", "true"], capture_output=True)
    if probe.returncode:
        pytest.skip("unprivileged user/network namespaces unavailable")
    subprocess.run(["unshare", "-Urn", sys.executable, __file__, str(tmp_path), scenario], check=True)


if __name__ == "__main__":
    if not __debug__ or os.geteuid() != 0 or Path('/proc/self/uid_map').read_text().split()[2:] != ['1']:
        raise SystemExit('requires Linux user namespace and assertions')
    if sys.argv[1:] in (['--volatile-suite'], ['--volatile-tail']):
        assert len(EVENTS) == 30 and len(BASE) == 47
        assert len(set(BASE + EXTRA)) == len(BASE + EXTRA)
        first = BASE.index('reference-substitution') if sys.argv[1] == '--volatile-tail' else 0
        for i, case in enumerate((BASE + EXTRA)[first:], start=first):
            lab = Path('/n29') / str(i)
            lab.mkdir(mode=0o700)
            exercise(lab, case)
            print('PASS', i, case, flush=True)
    else:
        exercise(Path(sys.argv[1]), sys.argv[2])
else:
    test_isolated_transition = pytest.mark.parametrize('scenario', BASE + EXTRA)(test_isolated_transition)
