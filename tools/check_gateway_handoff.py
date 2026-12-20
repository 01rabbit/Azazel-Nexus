"""Read-only R2 preflight for the x86_64 gateway on a trusted offline build host."""

import argparse
import hashlib
from pathlib import Path

from tools import offline_bundle


STEM = "azazel-edge-core-0.2.4-x86_64"
SOURCE = "e1c0e69fb276305c3f2bf5d23c3dfcf85d370047"
WRAPPER = "9edc95e897f51d0e8be71268152e2add22b9c0dc0eeded27d649f5e861826727"
MANIFEST = "0227b9e6e8e267ce651ec9c081d7787ffe652f03adf4bd6b53f27d36402e9f42"
PAYLOAD = "5807907547ac624cc2be56b96ab309c2af595cd50ebb4d4b7faff8238fada169"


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
