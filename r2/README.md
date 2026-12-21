# C″ rehearsal inputs only

No active R2 workflow. No candidate assigned. Do not merge this branch.
Derived from Nexus build driver 1d8c3f899df9312a53c751edd250448938c749a9.
C′ b19461f732a33b5f9f16a27adf6128be12ab25f2 and its signed files stay intact.
Reviewed product input for comparison: ef46baaf0ca4149cb053f543c78e0dfd8b52dd4c.

1. After separate approval, merge the WG-B1–B3 PR and check all post-merge jobs.
   Compare its full tree against the reviewed head. Stop on drift, an unrelated
   main change, or any unresolved review finding. Record the approved 40-hex
   main commit as C″ in #642. Never substitute the PR head or test merge.
2. Prepare a fresh build/r2-alpha1-<first eight hex> branch from C″. Copy r2/
   inputs from this reviewed preparation commit. Render r2.yml.in as
   .github/workflows/r2.yml and verify.py.in as r2/verify.py, replacing
   @FULL_SHA@ and @SHORT_SHA@ with the full and eight-character C″ IDs.
   Check no placeholders remain and that the workflow checks out the literal
   approved source commit. Submit all inputs together only when build authorized.
3. Use the pinned x86_64 Actions / Debian 13 driver. Compare the reviewed
   guard with source, then source with the extracted bundle. Verify the signed
   Edge 0.2.4 target from b0a7346a8e5696b446107173dc96df9a5812deef.
   Stop on any mismatch. Never regenerate an issuer signature automatically.
4. Retain run, attempt, driver SHA, artifact ID and digest, guard SHA-256,
   bundle, checksums and seven-line statement. Require independent verification
   of the exact bytes. Reject C′ bundle or statement substitution. Only the owner
   signs the new statement offline with the #642 Nexus key. Use a separate
   destination. Recheck signature, tampering, old commit substitution and
   retained bytes. Record independent verification before declaring R2 complete.
No deployment, tag or publication is part of this procedure.
