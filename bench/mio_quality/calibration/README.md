# Retrieval threshold calibration data

- `calib_frames.json` (60) and `valid_frames.json` (60): independently authored frames in the
  `azazel-nexus/mio-heldout/1` label format. Calibration also used `../heldout_set.json` and
  `../heldout2_set.json`; the validation set was opened once, after the values were fixed.

The tools that dumped the embedding similarities and derived the values were removed with
the local model path ([ADR-0016](../../../docs/adr/0016-remove-local-model-path.md)).
Results and the chosen values: `docs/evidence/mio-threshold-calibration-2026-10-18.md`.

One edit since the calibration run: frame `c28-newdev` named a hardware address whose first
octet was `00`, which is globally administered and so an address a real adapter can have. Both
occurrences now carry the locally administered form (leading octet `02`), as this repository
requires of every synthetic address
([rule inventory](../../../docs/development/agents-rule-inventory.md), R-58). Only those two
octets changed; the frame's question, context kinds, wording and labels are as authored. The
calibration record is left exactly as measured and is not re-derived from this corpus — the
tools for that are gone with ADR-0016.
