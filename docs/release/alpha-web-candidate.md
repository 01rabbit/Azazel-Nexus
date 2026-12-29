# Web-only alpha candidate review

Owner direction is to prepare a replacement for 8da8568d. This branch is
a review snapshot. It does not select C, install, sign, create a tag or
authorize release. Use the [release criteria](v0.10.0-alpha.1.md) and
[upgrade hold](v0.10.0-alpha.1-upgrade.md) together.

## Source snapshots

- #654 at `563a40d6ce5552968d0ef9201f4df774cbf3c51d`
- #655 at `b9b7ae1d2b5634d21234974296c39a79bfab1f5d`
- #656 at `25d5297da63171e5bcb0ca2c70ad7be11fd057e7`
- #657 at `33313a2d3e83d93ff55192160040a0ee4a059509`
- #658 at `9a906e5608f7a46e6b4567ca38447513988b360e`
- #659 at `194da2723cb817978b242a064c805759d3602d34`
- #660 at `7fd77e5c510d2c7b7e920bceee11fb2dee329d96`
- #661 at `bf2de55127ecadfc51107d359e5701c119843ba3`

Overlapping changes to the dashboard and the decoy and bundle tests are
combined. The two release documents and upgrade procedure are reconciled
here. If using this snapshot, do not apply its component patches twice.

## Before choosing C

- Confirm OS-owned WAN containment separately from the temporary Edge
  actions. Review the [boundary expectations](../management-boundary-review.md)
  and protected management sessions. No persistent OS policy is installed
  here. Explicitly reconcile prior leases and verify rollback.
- The proposed x86_64 gateway migration is Edge 0.2.3 → 0.2.4 (#677),
  web-only. **R3 HOLD**: not an ordinary update. Review the five changes
  and console requirement in the [migration draft](v0.10.0-alpha.1-upgrade.md#separate-migration-review).
  See [handoff verification](gateway-handoff.md). Neither the version alone
  nor this proposed pin establishes deployment or effective enforcement.
- Resolve the installed policy mismatch and qualify persistent state in
  both directions. No silent exception to the R3 stop. Keep audit, grants
  and monotonic state forward-only. Resolve the observation interruption
  before attempting R4 or R5.
- Run full integration CI and review remaining skips. Synthetic results
  establish regression coverage only. Use [offline cross-checks](review-alpha-consistency.md)
  from a separate verified copy of C with the same approved pin.
- On the selected C, verify R1, rebuild R2 from clean sources, confirm
  owner signature, then repeat R3. Record R4 during the new 48-hour R5.
  Include approval renewal and exclude downtime. Publish R6 only after
  owner review. No operation in this list is authorized by this document.
