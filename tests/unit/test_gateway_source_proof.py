"""Exercise the gateway source proof against the real Linux record lock."""

from pathlib import Path
import os
import subprocess
import sys
from types import SimpleNamespace

from azazel_nexus_runtime import gateway_source_proof as proof

EPOCH = "af92a014-a0c8-4916-a0f2-38e59420d217"
OTHER = "52a88dab-9a29-4b43-b23f-b7d308ef8a69"
_WRITER = r"""
import fcntl
import os
import sys

fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o644)
os.fchmod(fd, 0o644)
os.write(fd, f"{os.getpid()} {sys.argv[2]}\n".encode("ascii"))
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)
print("ready", flush=True)
sys.stdin.read()
"""


def test_source_proof_requires_liveness_epoch_and_current_name(tmp_path: Path):
    directory = tmp_path / "gateway-source-proof"
    directory.mkdir()
    directory.chmod(0o2755)
    path = directory / "started"

    def live(epoch=EPOCH):
        return proof._check_proof(path, epoch, uid=os.geteuid(), gid=os.getegid(),
                                  run_owner=os.geteuid())

    with subprocess.Popen([sys.executable, "-c", _WRITER, str(path), EPOCH],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as writer:
        assert writer.stdout.readline() == "ready\n"
        assert live()
        assert not live(OTHER)
        path.rename(directory / "old")
        path.write_bytes((directory / "old").read_bytes())
        path.chmod(0o644)
        assert not live()  # the process holds the old inode only
        path.unlink()
        (directory / "old").rename(path)
        assert live()
        writer.stdin.close()
        assert writer.wait(timeout=5) == 0
    assert not live()


def test_production_source_reader_refuses_invalid_epoch_or_identity(monkeypatch):
    monkeypatch.setattr(proof.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=0))
    assert not proof.gateway_source_is_live(EPOCH)
    assert not proof.gateway_source_is_live("wrong")
