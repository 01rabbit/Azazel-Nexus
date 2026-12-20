# x86_64 gateway handoff for R2

Review candidate 01rabbit/Azazel-Edge b0a7346a8e5696b446107173dc96df9a5812deef (#677).
Use only this 0.2.4 source for C′. Earlier unsigned review builds
27a2bedf, 01b55f3e and bb6eebcf are superseded. Never sign, deploy or reuse them.
No historical 0.2.3 signature authenticates this handoff. A change to
the source commit requires a fresh provenance and wrapper check.

[Review build](https://github.com/01rabbit/Azazel-Edge/actions/runs/50612464023)
used rust@sha256:09027f873d45b8ecd1dc86f1fa13b7a62b875c961f017a0e331267b350430137,
rustc and cargo 1.99.1 and Python 3.13.5. Repeat from a clean checkout
using the documented Edge release-out procedure for gateway observation.
Require the same digests and NOTICE source commit. Stop on any difference.

| SHA-256 target | Expected digest |
|---|---|
| .release.tar.gz | `ebc48e6734cb760cc30cb7a2f57ff9031ccf6d905614ee63e2ffba3c53cfc537` |
| .manifest.json | `047007b78501ae59001e9a0224228aa1d4cf4b882898a6f78f0c20f3e922cf8d` |
| .tar.gz | `4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6` |

On a trusted offline build host, use Edge's nexus_core_acquire.py with the
reviewed wrapper digest into a fresh slot. Keep the license companion.
Acquisition alone does not supply the required Edge signature. Before
preflight, obtain the approved detached Edge manifest signature for these
exact bytes, independently verify it against the authorized Edge issuer and
place the 64-byte file beside the manifest in SLOT as
`azazel-edge-core-0.2.4-x86_64.manifest.json.sig`. Stop if authorization,
signature or verification is missing. Never substitute the Nexus bundle
signature or a placeholder. The slot check enforces file presence and
length only. This preflight does not authenticate the signature.
From the reviewed Nexus checkout run
`python3 -m tools.check_gateway_handoff RELEASE SLOT` on immutable inputs
before building R2. Check the final bundle with existing tooling.
Only the payload pin is enforced by the existing bundle builder. The
additional preflight verifies all three files separately. Digest equality
does not establish issuer identity. Require owner review, provenance and
signature checks separately. No pilot action, automatic admission or tag.
