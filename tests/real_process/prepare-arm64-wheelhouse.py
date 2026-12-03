"""Prepare verified inputs for the native ARM64 real-process harness."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_wheelhouse as builder


def main(output: Path) -> None:
    output = output.resolve()
    output.mkdir()
    dependencies = output / "dependencies"
    dependencies.mkdir()
    lock = builder.parse_lock(ROOT / builder.LOCK)

    subprocess.run(
        [sys.executable, "-m", "pip", "download", "--require-hashes",
         "--only-binary=:all:", "--no-deps", "--dest", str(dependencies),
         "-r", str(Path(__file__).with_name("arm64-py312.lock"))],
        check=True,
    )

    with tempfile.TemporaryDirectory(prefix="nexus-real-process-build-") as work:
        scratch = Path(work)
        backend = scratch / "backend"
        subprocess.run([sys.executable, "-m", "venv", str(backend)], check=True)
        pip = [str(backend / "bin" / "python"), "-I", "-m", "pip"]
        subprocess.run(
            [*pip, "install", "--require-hashes", "--only-binary=:all:", "--no-deps",
             "-r", str(ROOT / builder.BACKEND_LOCK)],
            check=True,
        )

        for name in ("azazel-mio", "azazel-fabric"):
            pin = builder.SOURCE_BUILDS[name]
            checkout = scratch / f"{name}-checkout"
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            ref = f"refs/tags/{pin['tag']}" if "tag" in pin else pin["commit"]
            subprocess.run(
                ["git", "-C", str(checkout), "fetch", "-q", "--depth=1",
                 "--", pin["repository"], ref],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(checkout), "checkout", "-q", "--detach", "FETCH_HEAD"],
                check=True,
            )
            tree = builder.fetch_source_build(name, scratch, source_checkout=checkout)
            staging = output / name
            staging.mkdir()
            builder._run(
                [*pip, "wheel", "--no-build-isolation", "--no-deps", "--no-index",
                 "--wheel-dir", str(staging), str(tree)],
                env=builder._build_env(source_date_epoch=pin.get("source_date_epoch", 315532800)),
            )
            (wheel,) = sorted(staging.glob("*.whl"))
            digest = builder._sha256(wheel)
            # Also assert the distribution name matches the input pin.
            parts = builder.offline_bundle.parse_wheel_name(wheel.name)
            if builder.offline_bundle.canonical_name(parts["name"]) != name:
                raise ValueError(f"{name} produced an unexpected wheel: {wheel.name}")
            print(f"{digest}  {wheel.name} ({builder.source_build_origin(wheel.name, digest, lock)})",
                  flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
