"""The shipped lab has no embedding serving or admission adapter."""

from .refusal import LabRefused

MESSAGE = (
    "LAB: embedding serving is unavailable; this build has no inference path "
    "(ADR-0016). Production admission remains closed; "
    "this lab path is not an admission and is not hardware evidence."
)


def refuse_embedding():
    raise LabRefused(MESSAGE)
