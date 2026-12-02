# The readers of the build before PR3b

Verbatim copies of four modules of `src/azazel_nexus/` at `fbd6d87` (the
`main` that PR3b, ADR-0014, replaced), kept as text (`.py.txt`) so that
nothing imports or collects them by accident:

- `ui_model.py.txt` and `operator_snapshots.py.txt` are run by
  `tests/unit/test_pr3b_versions.py` as the old readers;
- `status_view.py.txt` and `mio_status.py.txt` are read only for the
  constants those two import (`SCHEMA`, `AUTHORITY`, and the reason sets), so
  that the old readers run with the old build's versions, not this one's.

Regenerate only from that commit:
`git show fbd6d87:src/azazel_nexus/<module>.py > <module>.py.txt`.
