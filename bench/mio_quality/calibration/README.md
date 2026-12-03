# Retrieval threshold calibration data

- `calib_frames.json` (60) and `valid_frames.json` (60): independently authored frames in the
  `azazel-nexus/mio-heldout/1` label format. Calibration also used `../heldout_set.json` and
  `../heldout2_set.json`; the validation set was opened once, after the values were fixed.

The tools that dumped the embedding similarities and derived the values were removed with
the local model path ([ADR-0016](../../../docs/adr/0016-remove-local-model-path.md)).
Results and the chosen values: `docs/evidence/mio-threshold-calibration-2026-10-18.md`.
