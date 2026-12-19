# Offline layout review

This directory contains a generic comparator and a fictitious demo only.
Never publish a host reference, a snapshot, runtime states or device
identifiers. The comparator has no live collector and never follows paths.
Supply a separately trusted reference, never one inferred from the same
candidate snapshot. The caller owns authenticity, completeness and freshness.

Run in an isolated development environment with synthetic inputs only:

```sh
python3 -B -m unittest -v test_layout_preflight
python3 -B -c 'import json, test_layout_preflight as t; print(json.dumps(dict(reference=t.reference(),snapshot=t.snapshot())))' | python3 -I -B layout_preflight.py
```

## Reference

See synthetic_layout.json for the complete shape. contract(reference) expands
this compact JSON to a table of files, links, sockets, effective units and
required active units. Every unit token omits prefix and optionally the
.service suffix. The bare systemd holder denotes the manager. Whitespace
separates names. The vendor and local fields select regular unit files.
Templates ending in @ are files only. Drop-in keys are unit tokens and
values are literal filenames. A wants key is the target name without
.wants. Unlisted enablement defaults to static. Disabled units are listed
separately. Runtime masks override the effective fragment but are observation
only, never persistent restore material. An enable link can still exist.

aliases maps names relative to the synthetic virtual environment to literal
link text. lure contains the alias path, link text and separate directory.
Each listeners key K denotes ipc/K/K.sock. Its value is a triple of holder
tokens, namespace class and optional activation socket. Unit triggers are
separate from socket inode ownership. required lists continuously active
units for this check, not every enabled or oneshot service.

## Snapshot

Use the Python API review(snapshot, reference=reference) or pipe one JSON
object containing reference and snapshot on stdin (combined limit 2 MiB).
The snapshot has schema r3-layout-v1, complete=true and three arrays.
Declare completeness only after independent observation of the full selected
scope, including additional relevant names and namespaces. Do not filter
unknown project entries out to match the reference.

- nodes: path and type (file/link/socket/directory), nlink for regular files,
  target only for links. Include the separate directory and template.
- units: name, fragment, enablement, triggers (array), loaded and active,
  corresponding to FragmentPath, UnitFileState, Triggers, LoadState and
  ActiveState. Omit uninstantiated templates from this array.
- listeners: path, kind unix-stream, listening (boolean), holders (array),
  namespace (host/separate). Use observed descriptor ownership, never
  names inferred from the socket filename. No connection test is required.

Duplicate or missing identities, unknown names, unexpected targets, masks,
types, inconsistent or missing listener evidence and failed units block the check.
Only fixed codes and counts are printed. Exit 2 means blocked. Exit 0
means layout checks only. This does not certify service readiness, current
boot oneshot success, socket regeneration, policy or audit integrity.

checked_plan(pair, snapshot, reference=reference, budget=...) calls the
existing synthetic capacity preflight only after the offline comparison.
Capacity problems also block. Neither path starts capture, changes the
fixture allowlists or grants deployment authority.
