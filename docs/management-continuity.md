# SSH continuity and decoy recovery — #653

1. On a host key warning or unexpected authentication method stop all retries and
   automation. Keep existing sessions open. Use the physical console. Do not send a
   password, trust a replacement, remove trust entries wholesale or disable checking.
   Treat secrets submitted to an unexpected endpoint as potentially exposed and
   coordinate rotation through a trusted channel, retaining emergency access.
2. Confirm the intended management role and compare the official host public key
   fingerprint through a separately trusted console. Preserve client evidence.
   Repair only the affected management alias after verification. Use a dedicated
   alias, pinned key, strict host checking and public-key-only authentication.
3. Preserve boot and clock context, alert, decision, task and contact records locally.
   Correlate actual application, extensions, lease expiry, rollback and effective
   state. A missing rule alone cannot identify the actor. Separate audit chains.
4. If a listener disappears, retain independent WAN containment. Have Edge verify
   the exact owner, scope and generation before any approved individual release.
   Verify no owned rule remains and that origin exposure has not widened. If either
   check is unavailable retain local control and escalate. Never restart networking,
   flush a table or restart a decoy as a diagnostic step.
5. In a separately approved staged test with the original session retained, verify
   association, authentication, address lease, DNS, uplink and two independent
   non-multiplexed pinned SSH sessions on the protected plane. Check return path,
   firewall and forwarding separately. Record each missing stage as unverified.
6. Compare before/after with the same synthetic timeline, independent owner evidence,
   interruption duration, false approvals, containment failures and recovery time.
   Keep any case identifiers and raw records offline. A single mistaken identification
   is qualitative evidence only. No general effectiveness rate follows.

Offline only: run unittest discovery under tools/continuity-review and pytest on
tests/unit/test_continuity_evidence.py in a disposable checkout with src and
runtime/src on PYTHONPATH. These scenarios exercise synthetic decisions. They cannot prove live SSH,
AP or nftables behavior or authorize recovery. See the proposed decision in
[the ADR draft](adr/proposed-653-management-continuity.md).


## Review and handoff

Run these checks in an isolated disposable checkout using synthetic inputs only.
The modules below live under `tools/continuity-review/`. Keep the two branch
revisions with each result. A passing result applies only to the code tested.

| Question | Review entry point | What remains unproven |
| --- | --- | --- |
| Is the management route independent of the exact proposed change? | `scope.py`, `management_path.py`, `continuity.py` | Production issuer, complete dependency inventory and generation fence |
| Does the original session survive and can a second client authenticate independently? | `replay_trial.py` | Two pinned sessions and AP services on actual hardware |
| Is release scoped to the correct task, owner and lease? | `lifecycle.py` | Real rollback, connection tracking and independent origin containment |
| Can a maintenance request be replayed? | `maintenance.py` | Signed production workflow, durable replay protection and authority |
| Does the dashboard distinguish historical activity from current reachability? | [Browser checks](../tools/continuity-review/BROWSER.md) | Live management availability and R5 uptime |
| Is separation evidence withdrawn between full snapshots? | `tests/unit/test_continuity_evidence.py` | Progress of a process, listener ownership and actual withdrawal latency |

The intermediate sample can invalidate a published record. It never grants a
new lease. A process waiting for disk I/O may still exist without making
progress. The nominal two-second sampling interval excludes work and scheduling
delay. A fresh full inventory is still needed for newly started processes.
A lost record does not remove a rule already in force.

Keep deployment blocked while Edge lacks a trusted positive path. A veto can
also withhold defense from unrelated traffic when scope is unknown. Require
independent containment and evidence that legitimate management survives
while unrelated hostile traffic still receives the intended defense. Never
weaken the management declarations to make a test pass.

Only `scope.evaluate()` can promote a partial admission result to
`candidate_only` after inventory and endpoint checks. Calling `review()` or
`admission()` separately can return `prerequisites_only` even for a different
endpoint. Neither status is authorization.

After restart or a change of policy, the Edge startup scope describes new
decisions and renewals. Existing leases may remain until expiry. Check the
owner's effective rules and rollback evidence separately before recording an
all-clear. Elapsed lease time alone cannot establish that a rule is gone.
