"""Read-only R2 preflight for the x86_64 gateway on a trusted offline build host."""

import argparse
import hashlib
from pathlib import Path

from tools import offline_bundle


STEM = "azazel-edge-core-0.2.4-x86_64"
SOURCE = "27a2bedf6c280b6ec0e39e79cc411e0757a1b367"
WRAPPER = "b4b608842a8be264b43812285f2c4614cd214c5e58744dd630aa4fa44a67a366"
MANIFEST = "c1e50a3cd976aa39d14fecf6d8b47b0f5d4137013d5b92398e680e574d0eb2f6"
PAYLOAD = "a766c58e991d2d2107e6363e317d346f03de1f7190933e556d7f624678bb113b"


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
