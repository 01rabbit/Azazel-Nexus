# The readers of the build before PR4

Verbatim copies of two modules of `src/azazel_nexus/` at `6d0acdf` (the
`main` that PR4, ADR-0016, replaced), kept as text (`.py.txt`) so that
nothing imports or collects them by accident:

- `ui_model.py.txt` is run by `tests/unit/test_pr4_versions.py` as the old
  reader;
- `status_view.py.txt` is read only for the constants that reader imports
  (`SCHEMA`, `AUTHORITY`), so that it runs with the old build's version, not
  this one's.

Regenerate only from that commit:
`git show 6d0acdf:src/azazel_nexus/<module>.py > <module>.py.txt`.
