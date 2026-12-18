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
runtime/src on PYTHONPATH. The 15 scenarios exercise an oracle, not live SSH,
AP, nftables or an authorized recovery action. See the proposed decision in
[the ADR draft](adr/proposed-653-management-continuity.md).
