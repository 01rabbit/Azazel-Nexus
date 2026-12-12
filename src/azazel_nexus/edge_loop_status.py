"""Read-only operator projection; missing components never hide the baseline."""
from __future__ import annotations

import io
import os
import re
import stat
from datetime import UTC, datetime

from .edge_intake import read_intake_status
from .incident_explain import CONTENT_LABELS, RECENT_BYTES, read_explainer_status, read_recent_incidents

#: Edge reports its forward counts when they change and at least every five
#: minutes; a report older than three of those is no longer current.
FORWARD_STALE_S = 900


#: Why a snapshot read gave nothing, when the open itself said so: the
#: account running status may not open the leaf (EACCES or EPERM). Every
#: other failure stays `snapshot_absent_or_refused`.
NOT_READABLE = "snapshot_not_readable"
ABSENT_OR_REFUSED = "snapshot_absent_or_refused"


def read_snapshot(path, reader, limit):
    """Read one operator-readable snapshot file, or `None`. Never raises.

    No symlink is followed and only a regular file is read, at most `limit`
    + 1 bytes, so `reader`'s own size check sees an oversized file.
    """
    return read_snapshot_or_reason(path, reader, limit)[0]


def read_snapshot_or_reason(path, reader, limit):
    """`(value, None)`, or `(None, reason)` with `NOT_READABLE` or `ABSENT_OR_REFUSED`.

    The same single read as `read_snapshot`; the reason is only the errno the
    open already returned, so nothing is opened, listed or stat'ed twice.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except PermissionError:
        return None, NOT_READABLE
    except (OSError, ValueError):
        return None, ABSENT_OR_REFUSED
    try:
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None, ABSENT_OR_REFUSED
            value = reader(stream.read(limit + 1))
    except (OSError, ValueError):
        return None, ABSENT_OR_REFUSED
    return value, (None if value is not None else ABSENT_OR_REFUSED)


#: The plain words for a leaf this account may not open (#553). The operator
#: leaves are `2750 <writer>:azazel-operator` (ADR-0007, docs/mio-runtime.md).
NOT_READABLE_TEXT = "not readable by this account; add it to the azazel-operator group"


def _why_unavailable(name, not_readable):
    return NOT_READABLE_TEXT if name in not_readable else "snapshot absent or refused"


def _availability(value):
    return "unattempted/skipped" if value is None else "available" if value else "unavailable"


def _guarded(out, fallback, render):
    # Buffered so a failure part-way prints one fixed line, never half a
    # section or exception text, and the rest of status still renders.
    buffer = io.StringIO()
    try:
        render(buffer)
    except Exception:  # noqa: BLE001 - presentation only; status continues
        print(fallback, file=out)
        return
    out.write(buffer.getvalue())


def read_edge_loop(reader="operator"):
    """The three loop snapshots, each through its strict reader (or `None`).

    `not_readable` names those whose open was refused to this account by
    permission. `reader` picks the operator group's leaves or the read-only UI's
    byte-identical copies (`runtime_paths`, ADR-0007).
    """
    from .runtime_paths import (
        edge_intake_status_path, incident_explain_status_path, incident_recent_path,
    )
    reads = {
        "intake": read_snapshot_or_reason(edge_intake_status_path(reader=reader),
                                          read_intake_status, 8192),
        "explainer": read_snapshot_or_reason(incident_explain_status_path(reader=reader),
                                             read_explainer_status, 8192),
        "recent": read_snapshot_or_reason(incident_recent_path(reader=reader),
                                          read_recent_incidents, RECENT_BYTES),
    }
    loop = {name: value for name, (value, _) in reads.items()}
    # Which of the three this account may not open, so the screen can say
    # so instead of "absent or refused" (#553). Not a snapshot of its own.
    loop["not_readable"] = frozenset(
        name for name, (_, why) in reads.items() if why == NOT_READABLE)
    return loop


def render_edge_loop(out, *, now, snapshots=None):
    """``now`` is None when the caller could not establish the time.

    ``snapshots`` is what `read_edge_loop` returned (or the read model's
    allowlisted copy of it, `status_view`); read here when it is not given.
    """
    _guarded(out, "edge loop: unavailable (internal)",
             lambda o: _render_edge_loop(o, now, snapshots))


def _render_edge_loop(out, now, snapshots=None):
    if type(now) not in (int, float):
        raise ValueError("time")
    print("edge loop:", file=out)
    if snapshots is None:
        snapshots = read_edge_loop()
    intake, explain, recent = snapshots["intake"], snapshots["explainer"], snapshots["recent"]
    not_readable = snapshots.get("not_readable") or ()
    for name, value in (("intake", intake), ("explainer", explain)):
        if value is None:
            print(f"    {name}: unavailable ({_why_unavailable(name, not_readable)})", file=out)
            continue
        stale = now - value["written_at"] > 30 or value["written_at"] > now + 5
        print(f"    {name}: {'stale (snapshot expired)' if stale else 'running'}", file=out)
        if name == "intake":
            # Processed includes events tracked while evidence was full, so a
            # live Edge does not look stopped when accepted stops growing.
            at = value["last_processed_at"]
            age = "never" if at is None else f"{max(0, int(now-at))}s"
            print(f"        last processed age: {age}; processed: {value['processed']}; accepted: {value['accepted']}; storage_failed: {value['storage_failed']}", file=out)
            if value["ledger_recovered"]:
                # Each is a torn incident tail cut off at start and kept in
                # the intake's private state; the ledger records the cut.
                print(f"        ledger_recovered: {value['ledger_recovered']} (torn incident tail quarantined; see integration-loop.md)", file=out)
            _render_edge_forward(out, value.get("edge_forward"), now)
        else:
            print(f"        explained: {value['explained']}; chain_broken: {value['chain_broken']}; storage_failed: {value['storage_failed']}", file=out)
            if value.get("slow_result_store") == "unavailable":
                print("        slow result store: unavailable (private result log refused)", file=out)
            if value["chain_broken"]:
                print("        inspect_incident_chain_then_remove_cursor_and_restart", file=out)
            print(f"        last attempt: mio {_availability(value['mio_available'])}; knowledge {_availability(value['knowledge_available'])}; audit_forward_dropped: {value['audit_forward_dropped']}; audit_forward_refused: {value['audit_forward_refused']}", file=out)
        refused = value["refused"]
        refusals = sorted(refused.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
        # Never let a full evidence day or a segment from the future hide
        # behind more frequent refusals.
        for code in ("evidence_segment_full", "segment_from_future"):
            count = refused.get(code)
            if count and (code, count) not in refusals:
                refusals.append((code, count))
        print("        refusals: " + (", ".join(f"{k}={v}" for k, v in refusals) or "none"), file=out)
    if recent is None:
        print(f"    recent incidents: unavailable ({_why_unavailable('recent', not_readable)})",
              file=out)
        return
    stale = now - recent["written_at"] > 30 or recent["written_at"] > now + 5
    print("    recent incidents:" + (" stale (snapshot expired)" if stale else ""), file=out)
    for row in recent["incidents"][:5]:
        # most_severe is the minimum seen, edge_would is the latest decision:
        # label both so they are not read as one severity/action pair.
        unstored = " (evidence not stored)" if "evidence_stored" in row else ""
        print(f"        {row['incident_id']} {row['state']} most severe {row['most_severe']} count={row['count']}{unstored}; latest: Edge would {row['edge_would']} (observe-only, not executed); " + ", ".join(row["technique_ids"]), file=out)
        e = row["explanation"]
        codes = " (" + ", ".join(e["failure_codes"]) + ")" if e["failure_codes"] else ""
        summary = e["summary"] or ("awaiting explanation" if e["state"] == "pending" else "no summary")
        # The label says what the text is: only AI advice came from a model.
        label = f" [{CONTENT_LABELS[e['content_kind']]}]" if "content_kind" in e else ""
        print(f"            {e['state']}{codes}{label}: {summary}", file=out)
        if "notice" in e:
            print(f"            notice: {e['notice']}", file=out)
        for ref in e["knowledge_refs"]:
            print(f"            {ref['technique_id']} {ref['name']} [claim {ref['claim_id']}]"
                  + _citation_suffix(ref), file=out)
        if "knowledge_refs_omitted" in e:
            print(f"            {e['knowledge_refs_omitted']} more Knowledge citation(s) recorded, "
                  "not shown (display bound or unsafe text)", file=out)


def _citation_suffix(ref):
    """Where a displayed citation came from; nothing for a legacy row."""
    if "bundle_digest_short" not in ref:
        return " (bundle, generation and lookup time not recorded)"
    source = {"shown": f"; source: {ref['citation']}", "none": "; source: not declared",
              "withheld": "; source: declared, withheld (possible address or path form)"}[ref["citation_state"]]
    return (f" ({ref['freshness']}; Knowledge Lite bundle {ref['bundle_digest_short']} "
            f"generation {ref['generation']}; as of {ref['as_of']}{source})")


def _render_edge_forward(out, forward, now):
    """Edge's own claim about its forwarder, labelled as Edge's."""
    if forward is None:
        print("        Edge forward: not reported since the intake started "
              "(an Edge without forward counts never reports them)", file=out)
        return
    age = now - forward["reported_at"]
    since = datetime.fromtimestamp(forward["since"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale = ("; stale (no report for over "
             f"{FORWARD_STALE_S}s)" if age > FORWARD_STALE_S or age < -5 else "")
    print(f"        Edge forward: dropped {forward['dropped']}, failed {forward['failed']} "
          f"(as reported by Edge); sent {forward['sent']} since Edge start {since}; "
          f"last report {max(0, int(age))}s ago{stale}", file=out)
    if forward["restarts"]:
        print(f"            Edge restarted {forward['restarts']} time(s) since the intake "
              "started; counts shown are the current Edge process's only", file=out)


def render_fabric_status(report, out):
    _guarded(out, "fabric status view: unavailable (internal)",
             lambda o: _render_fabric_status(report, o))


def _render_fabric_status(report, out):
    print("fabric status view: " + fabric_status_result(report), file=out)


def fabric_status_result(report):
    """The words after ``fabric status view:``; one of three fixed forms."""
    try:
        from .fabric_boundary import project_capability
        projection = project_capability(report.capabilities.state, report.capabilities.available)
        if projection.available:
            version = projection.fabric_version
            if type(version) is not str or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:rc[0-9]+|a[0-9]+|b[0-9]+)?", version):
                result = "refused (projection_refused)"
            else:
                result = f"projected (v{version})"
        elif projection.fabric_version is None:
            result = "not available (extra not installed)"
        else:
            result = "refused (projection_refused)"
    except Exception:  # noqa: BLE001 - optional presentation cannot stop status
        result = "refused (projection_refused)"
    return result
