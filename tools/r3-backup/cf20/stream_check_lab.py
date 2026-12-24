"""Additional integrity check only. Never counts as a restore or boot test."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_stream import verified, require, measured, Z


def inspect(mapping, fields):
    packed, raw, raw_hash, _, _, stream_hash = fields
    require(subprocess.check_output(["blockdev", "--getro", mapping]).strip() == b"1")
    require(int(subprocess.check_output(["blockdev", "--getsize64", mapping])) >= packed)
    # Authenticate the bounded compressed input before allowing decompression.
    with open(mapping, "rb", buffering=0) as src:
        h = hashlib.sha256()
        left = packed
        while left:
            block = src.read(min(left, 1 << 20))
            require(block)
            h.update(block)
            left -= len(block)
        require(h.hexdigest() == stream_hash)
        src.seek(0)
        with subprocess.Popen(["head", "-c", str(packed)], stdin=src,
                              stdout=subprocess.PIPE) as part:
            with subprocess.Popen(Z + ["-d", "-M64MB", "-c"], stdin=part.stdout,
                                  stdout=subprocess.PIPE) as dec:
                part.stdout.close()
                try:
                    result = measured(dec.stdout, None, raw)
                finally:
                    dec.stdout.close()
                require(dec.wait() == 0 and part.wait() == 0)
                require(result == (raw, raw_hash))


def trial(args):
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    pub, doc, generation, vault, mapping = args
    fields = verified(pub, doc, generation, vault)
    before = set(os.listdir("."))
    inspect(mapping, fields)
    for index, value in ((1, fields[1]-512), (2, "0"*64), (5, "0"*64)):
        invalid = list(fields)
        invalid[index] = value
        try:
            inspect(mapping, invalid)
        except ValueError:
            continue
        raise RuntimeError("invalid stream accepted")
    require(set(os.listdir(".")) == before and not Path("isolated").exists())
    require(verified(pub, doc, generation, vault) == fields)
    print("STREAM-INTEGRITY-ONLY-PASS")


if __name__ == "__main__":
    trial(sys.argv[1:])
