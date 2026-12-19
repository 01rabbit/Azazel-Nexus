# Offline consistency check for the first 0.10 alpha

Use this optional review tool in a separate disposable checkout, with public
release artifacts on stable local storage. It creates no tag, installs nothing,
and does not need the signing key. Keep the candidate checkout unchanged.

After [the external signature checks](v0.10.0-alpha.1-signing.md), compare
the candidate chosen by the owner, the R3 build stamp, the revision in the R5
record and the intended tag target. Use four independent full commit values.
Do not fill a missing measurement from another field.

```sh
python3 -B tools/release_consistency.py --candidate "$C" --installed "$R3_COMMIT" \
  --soak "$R5_COMMIT" --tag-target "$TAG_TARGET" \
  --bundle "$BUNDLE" --statement "$VERIFIED_STATEMENT"
```

Exit 2 blocks on mismatch. Exit 0 reports consistency only. The checker compares
the exact seven-line statement, bundle digest and filename, reads the first
bounded manifest and requires a clean matching revision, the baseline target,
both alpha wheels and a filled Edge slot. Use a simple ASCII artifact name.
It cannot authenticate a signature, verify the rest of the archive or Edge pin,
establish uptime or prove the supplied revisions. Perform the product checks
and [all six release gates](v0.10.0-alpha.1.md) independently. Never count
pre-candidate host uptime or overlapping simulations.
