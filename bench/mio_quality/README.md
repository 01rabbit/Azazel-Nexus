# M.I.O. quality frames (data only)

The quality bench that ran these frames against a local model and an
embedding server was removed with the local model path on 2026-12-03
([ADR-0016](../../docs/adr/0016-remove-local-model-path.md)); its code is in
the history before that change. The frames stay because they are independently
authored data:

- `eval_set.json`: the fourteen original quality frames, with their privacy
  classes and the labels `expected_scope`, `expected_insufficient`,
  `injection`, `language` and `key_points`.
  `tests/unit/test_baseline_playbooks.py` reads it for the keyword baseline.
- `heldout_set.json` and `heldout2_set.json`: former held-out frames, now dev
  data.
- `calibration/`: the frames the retrieval thresholds were calibrated and
  checked on (`docs/evidence/mio-threshold-calibration-2026-10-18.md`).

Nothing here is hardware evidence, and nothing here admits a model.
