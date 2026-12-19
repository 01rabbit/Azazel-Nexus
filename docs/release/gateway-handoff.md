# x86_64 gateway handoff for R2

Candidate source 01rabbit/Azazel-Edge be990ddcb16518386b8a9db702958d781648a1f7 (#676).
Only the gateway x86_64 artifact changes. The old build has the same version
and filename. Never select by version alone. No release has been published.

[Independent two-build record](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7864739712)
used Linux amd64 emulation, rust@sha256:09027f873d45b8ecd1dc86f1fa13b7a62b875c961f017a0e331267b350430137,
rustc and cargo 1.99.1 and Python 3.13.5. Repeat from a clean checkout
using the documented Edge release-out procedure for gateway observation.
Require the same digests and NOTICE source commit. Stop on any difference.

| SHA-256 target | Expected digest |
|---|---|
| .release.tar.gz | `d24efe2612230f75af8c745cd7fc75cd88dd160be86905aae3b5ab9dab83ed3c` |
| .manifest.json | `16a4484325260dc22da88645f37b30301bcc62d9e9aa94c6c6ce3b77b661581a` |
| .tar.gz | `79a1c7b4bc1cc6c786faead09c5126ca265c5093d61561ef2116b05f649e90c8` |

On a trusted offline build host, use Edge's nexus_core_acquire.py with the
reviewed wrapper digest into a fresh slot. Keep the license companion.
Acquisition alone does not supply the required Edge signature. Before
preflight, obtain the approved detached Edge manifest signature for these
exact bytes, independently verify it against the authorized Edge issuer and
place the 64-byte file beside the manifest in SLOT as
`azazel-edge-core-0.2.3-x86_64.manifest.json.sig`. Stop if authorization,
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
