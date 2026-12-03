"""Build and install the locked M.I.O. and Fabric wheels for CI."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import build_wheelhouse as builder

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("azazel-fabric", "azazel-mio")


def main() -> None:
    lock = builder.parse_lock(ROOT / builder.LOCK)
    with tempfile.TemporaryDirectory(prefix="nexus-ci-wheels-") as work:
        scratch = Path(work)
        backend = scratch / "backend"
        builder._run([sys.executable, "-I", "-m", "venv", str(backend)])
        pip = [str(backend / "bin" / "python"), "-I", "-m", "pip"]
        subprocess.run([*pip, "install", "--require-hashes", "--only-binary=:all:", "--no-deps",
                        "-r", str(ROOT / builder.BACKEND_LOCK)], check=True)

        wheels = []
        print(f"Wheel builder zlib {zlib.ZLIB_RUNTIME_VERSION}", flush=True)
        for name in PACKAGES:
            staging = scratch / name
            staging.mkdir()
            builder.build_source_wheel(name, scratch, staging, pip)
            built = sorted(staging.glob("*.whl"))
            if len(built) != 1:
                raise ValueError(f"{name} built {len(built)} wheels, expected one")
            (wheel,) = built
            metadata = builder.offline_bundle.parse_wheel_name(wheel.name)
            if builder.offline_bundle.canonical_name(metadata["name"]) != name:
                raise ValueError(f"{name} produced an unexpected wheel: {wheel.name}")
            digest = builder._sha256(wheel)
            origin = builder.source_build_origin(wheel.name, digest, lock)
            print(f"{wheel.name} sha256:{digest} ({origin})", flush=True)
            wheels.append(str(wheel))

        # Both wheels have passed the lock check. Install the exact local
        # paths and let pip resolve their dependencies as part of the CI venv.
        subprocess.run([sys.executable, "-m", "pip", "install", *wheels], check=True)


if __name__ == "__main__":
    main()
