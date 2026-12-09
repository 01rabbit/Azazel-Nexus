"""Which embedded features have a functional layer, and which do not (#53).

The control plane of Knowledge Lite and M.I.O. is implemented: trust, cache,
generations, rollback, admission gates, the sanitizer, and the degradation each
of them produces.

**Knowledge Lite is functional** (Nexus#67): a correct bundle can be imported
offline and its real claims served read-only. M.I.O. has no functional layer.

A feature declared `functional` must say what that means **and what it does
not**, because a capability word grows claims it was never given. Knowledge
Lite being functional says nothing about the cryptographic implementation
being supported, about a peer being connected, or about Edge authority.

That is a different fact from any the status vocabulary already had, and it
needs its own word. `unavailable` means "supply content and it works", and
saying that of a feature whose functional layer does not exist tells an
operator to go looking for content that nothing could accept.

| word | means |
| --- | --- |
| `available` / `stale` / `unavailable` / `quarantined` | the feature works; this is what it currently holds |
| `missing` | the feature's code is not on this node -- a defect |
| **`control-plane-only`** | the code is here, the control plane works, **and the functional layer does not exist yet** |

**An absent external peer is none of these.** A node with no AZ-04
peer is the designed node. A node whose embedded feature cannot supply
anything is not, and the two must not share a word.

## The declarations below are tied to the code that makes them true

A hand-maintained "not done yet" list goes stale the day someone finishes the
work and forgets the list. Each entry here is paired with a test in
`tests/unit/test_functional_readiness.py` that asserts the *mechanical reason*
the feature is not functional -- the default claim reader that refuses and the
resource gate that always rejects. When
one of those stops being true, its test fails, and whoever made it stop being
true has to come here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

__all__ = [
    "CONTROL_PLANE_ONLY",
    "READINESS",
    "Readiness",
    "readiness_for",
]

#: The value a not-yet-functional embedded feature reports.
CONTROL_PLANE_ONLY = "control-plane-only"

@dataclass(frozen=True)
class Readiness:
    """Whether one embedded feature can currently supply its capability."""

    feature: str
    functional: bool
    #: What the functional layer still needs. Required when not functional:
    #: "not done" without "what is missing" is a state nobody can act on.
    missing: str
    #: The issue that closes it.
    issue: str
    #: What `functional` means for this feature, in one sentence. Required
    #: when functional: a bare "functional" is a word an operator fills in
    #: from hope.
    means: str = ""
    #: What it explicitly does **not** mean. Required when functional, and
    #: the more important half: a capability word tends to grow claims it was
    #: never given.
    does_not_mean: tuple[str, ...] = ()
    def __post_init__(self) -> None:
        if self.functional:
            if not self.means.strip():
                raise ValueError(
                    f"{self.feature} is declared functional and does not say "
                    "what that means; a bare capability word is one an "
                    "operator fills in from hope"
                )
            if not self.does_not_mean:
                raise ValueError(
                    f"{self.feature} is declared functional and says nothing "
                    "it does not mean; a capability word grows claims it was "
                    "never given unless the limits travel with it"
                )
        if not self.functional:
            if not self.missing.strip():
                raise ValueError(
                    f"{self.feature} is declared not functional and does not say "
                    "what is missing; an operator cannot act on that"
                )
            if not self.issue.strip():
                raise ValueError(
                    f"{self.feature} is declared not functional and names no "
                    "issue; an untracked gap is a gap nobody closes"
                )

    @property
    def value(self) -> str:
        """The word a display leads with for this feature."""

        return CONTROL_PLANE_ONLY

    def reason(self) -> str:
        if self.functional:
            limits = "; ".join(self.does_not_mean)
            return f"{self.means}. It does not mean: {limits}"
        return (
            f"the control plane is implemented and the functional layer is not: "
            f"{self.missing} ({self.issue}). This is an embedded feature that "
            "cannot supply its capability, which is not the same fact as an "
            "external peer being absent"
        )


READINESS: Mapping[str, Readiness] = {
    "knowledge_lite": Readiness(
        feature="knowledge_lite",
        functional=True,
        missing="",
        issue="Nexus#67",
        means=(
            "a correct Knowledge Lite bundle can be imported offline by an "
            "operator and its real claims served read-only"
        ),
        does_not_mean=(
            "that this node's cryptographic implementation is supported -- the "
            "hand-written Ed25519 verifier is under review (Nexus#70)",
            # Worded without the reassurance vocabulary on purpose. Saying
            # "no AZ-04 peer is connected" puts `connected` on a line naming
            # AZ-04, and the screen-wide guard in `test_wizard_and_cli.py`
            # cannot tell a denial from a claim -- nor should it have to. The
            # same precedent already keeps those words out of the Edge row's
            # name.
            "that this node has an AZ-04 Knowledge peer at all; there is no "
            "peer route and no download",
            "any share of Edge authority; Knowledge is advice, and the "
            "deterministic arbiter in Azazel-Edge decides",
        ),
    ),
    "mio": Readiness(
        feature="mio",
        functional=False,
        missing=(
            "this build has no AI provider: local model inference was removed "
            "(ADR-0016), and the advice designed after first light (ADR-0015) "
            "is not built yet"
        ),
        issue="Nexus#478",
    ),
}


def readiness_for(feature: str) -> Readiness:
    try:
        return READINESS[feature]
    except KeyError:  # pragma: no cover - a typo in a caller, not a node state
        raise KeyError(f"{feature!r} is not an embedded feature this module tracks")
