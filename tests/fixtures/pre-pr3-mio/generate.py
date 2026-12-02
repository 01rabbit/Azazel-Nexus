"""Write the pre-PR3 M.I.O. entry fixture with the build *before* PR3.

Not run by the test suite. It needs a checkout of the commit PR3 replaced
(`bd70a5a`), because the point is to use that build's own writers: its
`MioEntryService` with the remote opt-in verbs and the consent store
(`mio_remote_consent`), its route ledger and its status snapshot. Run from the
root of that checkout:

    PYTHONPATH=src:runtime/src:tests/unit:. python3 \
        <this repository>/tests/fixtures/pre-pr3-mio/generate.py <out-dir>

and copy `<out-dir>/root*` over `tests/fixtures/pre-pr3-mio/`.

Three roots, one per end state of the old opt-in. In `root`:

- an operator sets the four remote prerequisites one by one; the fourth
  opens a grant that the build confirms (`mio.remote.opt_in.set`,
  `mio.remote.opt_in`), so the consent store holds an opt-in in force;
- the operator withdraws it (`mio.remote.opt_in.withdrawn`);
- an operator sets one prerequisite again, so the store's latest record is
  an incomplete opt-in, not a withdrawal;
- two ordinary route requests, which record capability readings and the
  route chain around the opt-in rows.

In `root-granted`, the same until the grant is confirmed, and no further: the
store holds a grant in force (`granted`) when the new build starts.

In `root-unrecorded`, the grant is confirmed and then withdrawn, and the old
process ends between the store's commit and the ledger's
`mio.remote.opt_in.withdrawn` row (as a stop would, #471): the store says
`withdrawn` and the ledger has no row for it.

The consent store stays under the entry service's state directory
(`var/lib/azazel/state/mio/remote-consent`). Identifiers are synthetic.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

OUT = Path(sys.argv[1]).resolve()

#: A fixed wall clock, so the route rows' times are the fixture's, not the run's.
NOW = 1_793_243_640.0


class Stopped(BaseException):
    """The old process ending between the store's commit and its record."""


def build(root: Path, scenario: str) -> dict:
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime import runtime_paths
    from azazel_nexus_runtime.principal import Principal, PrincipalClass

    from azazel_nexus.mio_profile import PREREQUISITES
    from azazel_nexus.sanitizer import PrivacyClass

    root.mkdir(parents=True)
    os.environ["AZAZEL_ROOT"] = str(root)
    runtime_paths.ROOT = root
    client.pwd.getpwnam = lambda _: SimpleNamespace(pw_uid=os.getuid())
    client.grp.getgrnam = lambda _: SimpleNamespace(gr_gid=os.getgid())
    state = runtime_paths.mio_state_dir()
    state.mkdir(parents=True)
    state.chmod(0o700)

    clock = [NOW]
    service = entry.MioEntryService(clock=lambda: clock[0], wall_clock=lambda: clock[0])
    service.local.observe = lambda **_: "local_unavailable"
    service.remote.observe = lambda **_: "remote_unavailable"
    service.router.ledger.prepare()
    service.router._record({"event_type": "mio.entry.started"}, reserved=True)
    service.reconcile_capability()
    operator = Principal(1001, 1001, 1, frozenset({PrincipalClass.OPERATOR}))

    def verb(name, **arguments):
        return service.handle(SimpleNamespace(verb=name, arguments=arguments,
                                              principal=operator))

    def route():
        clock[0] += 11
        return service.handle(SimpleNamespace(
            verb=entry.ROUTE_VERB, principal=operator,
            arguments={"privacy_class": PrivacyClass.P0_PUBLIC.value, "deadline_ms": 1000}))

    replies = [route()]
    for prerequisite in PREREQUISITES:
        replies.append(verb(entry.OPT_IN_SET_VERB, prerequisite=prerequisite.value,
                            expected_generation=service.consent.reading().generation))
    granted = service.consent.reading()
    assert granted.permits, granted
    replies.append(route())
    stopped = False
    if scenario == "reset":
        replies.append(verb(entry.OPT_IN_WITHDRAW_VERB, reason="operator_request"))
        replies.append(verb(entry.OPT_IN_SET_VERB, prerequisite=list(PREREQUISITES)[0].value,
                            expected_generation=service.consent.reading().generation))
        replies.append(route())
    elif scenario == "unrecorded":
        record = service.router._record

        def stop_before_the_row(event, **kwargs):
            if event.get("event_type") == "mio.remote.opt_in.withdrawn":
                raise Stopped()
            return record(event, **kwargs)

        service.router._record = stop_before_the_row
        try:
            verb(entry.OPT_IN_WITHDRAW_VERB, reason="operator_request")
        except Stopped:
            stopped = True
        assert stopped, "the withdrawal's row was written"
    kinds = sorted({item.event["event_type"] for item in service.router.ledger})
    if scenario == "unrecorded":
        assert "mio.remote.opt_in.withdrawn" not in kinds
    return {"consent_status": service.consent.reading().status,
            "routes": [r.get("route") for r in replies if "route" in r],
            "events": kinds, "stopped_before_the_row": stopped}


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    report = {}
    for name, scenario in (("root", "reset"), ("root-granted", "granted"),
                           ("root-unrecorded", "unrecorded")):
        report[name] = build(OUT / name, scenario)
    assert report["root"]["consent_status"] == "incomplete", report
    assert report["root-granted"]["consent_status"] == "granted", report
    assert report["root-unrecorded"]["consent_status"] == "withdrawn", report
    (OUT / "generated.json").write_text(json.dumps(report, indent=1) + "\n")
    print("written", ", ".join(sorted(report)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
