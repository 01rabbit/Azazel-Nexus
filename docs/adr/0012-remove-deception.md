# ADR-0012 — Remove Deception from Azazel-Nexus, and retire I4 and HG-06

Status: **accepted (2026-12-02), owner decision.** Recorded by
[#480](https://github.com/01rabbit/Azazel-Nexus/pull/480).
Partly superseded by [ADR-0029](0029-edge-directed-decoy.md) (accepted
2026-12-12): an Edge-directed decoy and loop stage I4 return. The removal of
the namespace helper, `azdecoy`, AppArmor profiles, the exposure tier,
approval v3 and HG-06 stands, and so does the residue check for them.

## Decision

Deception is removed from this repository, not deferred. That covers the
embedded Deception Lite (the decoy daemon, the decoy namespace unit and
network helper, their watch units, the AppArmor profiles, the `azdecoy`
account, the `DECEPTION_EXPOSURE` tier, activation approval v3 and
`ApprovalPurpose.ACTIVATION_EXPOSURE`, the decoy intake socket, the
`deception_scope` of commissioning proposals v3/v4) and the external AZ-06
module as a target. Two things that existed only for it are retired with it:
stage I4 of the [integrated loop](../integration-loop.md) (redirect to a
decoy) and hardware gate [HG-06](../hardware-gates.md) (the decoy bridge's
isolation). The identifier HG-06 is not reused.

## Who decided, and when

The owner, on 2026-12-02, in the session that narrowed development to
[first light](../first-light.md) ([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)).
Asked how to treat the parts of the repository built on the earlier,
wider plan, the owner chose: delete them from `main` and keep them on an
archive branch; start with Deception Lite (PR1) and continue with further
pull requests; delete Deception Lite rather than keep it disabled.

This is a separate decision from #478. #478 only puts Deception out of the
first-light scope; deleting the code and retiring I4 and HG-06 is this one.

## Why

- First light (I0–I3 on the 8 GiB pilot machine) does not use any of it.
- It carried the only exceptions to the hardening rules: the only unit with
  `CAP_SYS_ADMIN`, the only root units besides the activation controller, the
  only AppArmor profiles. Removing it removes those exceptions.
- Disabled code that is still present reads, to a person and to a coding
  agent, as pending work. Agents briefed on this repository kept extending it.

## Where the removed work is

Everything removed is on the branch **`archive/pre-first-light`**, which
points at `2c4fd61c51049122981cb8bd3afd4ccae364d840` — `main` as it was
immediately before the clean-up (PR #475 merged, nothing of #479 or #480).
The branch is not to be merged back.

To read a removed file:

```sh
git fetch origin archive/pre-first-light
git show 2c4fd61c51049122981cb8bd3afd4ccae364d840:docs/deception-exposure-grant.md
```

To bring part of it back, which needs a new owner decision first: restore
the files from that commit onto a new branch
(`git checkout 2c4fd61c51049122981cb8bd3afd4ccae364d840 -- <paths>`), and
re-derive the hardening exceptions, the unit rendering and the status read
model from the code as it is then, rather than reverting #480 wholesale. A
revert would also bring back the documents this decision retired.

## What a host that ran an older build needs

A host may still carry units, wrappers, profiles, an account, a network
namespace, a firewall table or grant markers from an older build, and a unit
may stay loaded or running after its file is gone. This build does not manage
them, so it refuses such a host instead of leaving them outside its control:
`packaging/install.sh` refuses to install (asking the running systemd and the
kernel's ruleset as well as the files), and the activation pass reports the
node unhealthy (`retired_deception`) and grants nothing. A location that
cannot be examined refuses like a finding.

Reusing such a host is supported only by retiring the residue, rebooting and
passing the check again. The live check needs complete answers from a running
systemd and from `nft` on every host, since a host's history cannot be told
from what is left on it; a missing or malformed answer refuses. Wherever that
premise cannot be ensured, the supported path is a clean OS install with
`nftables` installed before the installer runs.
The operator retires them by
[operations: Retiring a pre-first-light Deception Lite install](../operations.md#retiring-a-pre-first-light-deception-lite-install).
The decoy's evidence and refusal logs are audit evidence and are kept.

A node commissioned by an older build with a `deception_scope` is refused at
the commissioning evidence, so the pass grants nothing; the operator
commissions it again with this build. Both are tested in
`tests/unit/test_retired_residue.py` (named `test_retired_deception.py` until
ADR-0013 made the check common) and
`tests/unit/test_deception_removal_migration.py`; the live half runs against a
real systemd and kernel in CI (`retired-deception-live`). The v4 cases ran
where the clock-lab candidate Fabric was installed until ADR-0013 removed it;
they now run with the stable Fabric, since a v4 is refused without reading its
clock section.
