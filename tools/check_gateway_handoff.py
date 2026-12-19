"""Read-only R2 preflight for the x86_64 gateway on a trusted offline build host."""

import argparse
import hashlib
from pathlib import Path

from tools import offline_bundle


STEM = "azazel-edge-core-0.2.3-x86_64"
SOURCE = "be990ddcb16518386b8a9db702958d781648a1f7"
WRAPPER = "d24efe2612230f75af8c745cd7fc75cd88dd160be86905aae3b5ab9dab83ed3c"
MANIFEST = "16a4484325260dc22da88645f37b30301bcc62d9e9aa94c6c6ce3b77b661581a"
PAYLOAD = "79a1c7b4bc1cc6c786faead09c5126ca265c5093d61561ef2116b05f649e90c8"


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
