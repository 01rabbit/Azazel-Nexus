"""Read-only R2 preflight for the x86_64 gateway on a trusted offline build host."""

import argparse
import hashlib
from pathlib import Path

from tools import offline_bundle


STEM = "azazel-edge-core-0.2.4-x86_64"
SOURCE = "b0a7346a8e5696b446107173dc96df9a5812deef"
WRAPPER = "ebc48e6734cb760cc30cb7a2f57ff9031ccf6d905614ee63e2ffba3c53cfc537"
MANIFEST = "047007b78501ae59001e9a0224228aa1d4cf4b882898a6f78f0c20f3e922cf8d"
PAYLOAD = "4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6"


def _match(path: Path, expected: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or indirect handoff file")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError("gateway handoff digest mismatch")


def check(release: Path, slot: Path) -> None:
    if release.name != STEM + ".release.tar.gz":
        raise ValueError("wrong gateway wrapper")
    if offline_bundle.reviewed_edge_digest(gateway=True) != (PAYLOAD, STEM + ".tar.gz"):
        raise ValueError("gateway pin drift")
    _match(release, WRAPPER)
    _match(slot / (STEM + ".manifest.json"), MANIFEST)
    _match(slot / (STEM + ".tar.gz"), PAYLOAD)
    offline_bundle.verify_edge_slot(slot)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("slot", type=Path)
    args = parser.parse_args()
    try:
        check(args.release, args.slot)
    except (OSError, ValueError, offline_bundle.BundleRefused) as exc:
        if isinstance(exc, offline_bundle.BundleRefused):
            reason = "slot refused; check the approved Edge .manifest.json.sig and package"
        elif isinstance(exc, OSError):
            reason = "handoff file inaccessible"
        else:
            reason = str(exc)
        parser.exit(1, f"Gateway handoff refused: {reason}\n")
    print(f"Gateway bytes match reviewed build for {SOURCE}. "
          "Integrity only; signature not verified.")


if __name__ == "__main__":
    main()
