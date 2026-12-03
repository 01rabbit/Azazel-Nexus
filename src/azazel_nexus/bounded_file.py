"""One bounded, descriptor-checked read of a regular file; no runtime dependency.

Moved here from `model_paths` when the local model path was removed
(ADR-0016): Knowledge Lite, the broker CLI, the setup guide and the
virtualization observation read through it, and none of them is about a
model.
"""

import os
import stat
from pathlib import Path

__all__ = ["bounded_read"]


def bounded_read(path: Path, limit: int) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("regular file required")
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("size")
    return raw
