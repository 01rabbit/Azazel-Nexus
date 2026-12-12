"""The one-way dependency, checked from both directions (#37).

`azazel_nexus` holds what the node decides and imports nothing that can spawn
a process, open a socket or touch host storage. That property is why its
decisions can be tested at all, and it is not relaxed to let the runtime layer
exist -- the runtime layer exists beside it, in its own distribution.

Two directions, and both need checking:

*The library must not reach the runtime.* One import would let the
non-privileged half drag the privileged half in, and every guard on the
library's source would then be a guard on half the code that runs.

*The runtime must not smuggle the operational surface back.* It legitimately
imports `socket` and `subprocess`. What it may not do is give the library a
reason to.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LIBRARY = REPO_ROOT / "src" / "azazel_nexus"
RUNTIME = REPO_ROOT / "runtime" / "src" / "azazel_nexus_runtime"


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_the_library_never_imports_the_runtime():
    offenders = [
        path.name
        for path in sorted(LIBRARY.rglob("*.py"))
        if "azazel_nexus_runtime" in _imported_roots(path)
    ]
    assert offenders == [], (
        f"{offenders} import the privileged layer. The dependency runs one "
        "way: the library is what stays testable because it cannot act"
    )


def test_the_existing_operational_scan_still_covers_the_library():
    """The guard that started all of this must not have been narrowed.

    The easy way to make the runtime layer 'pass' would have been to point
    `test_the_package_contains_no_operational_code` somewhere else, or to add
    the runtime's directory to what it skips. Then the library would be
    unguarded and every test would still be green.
    """

    source = (REPO_ROOT / "tests" / "unit" / "test_boundary_static.py").read_text(
        encoding="utf-8"
    )
    assert 'PACKAGE_ROOT = Path(__file__).resolve().parents[2] / "src" / "azazel_nexus"' in source, (
        "the operational-code scan no longer points at the library"
    )
    for name in ("socket", "subprocess", "ctypes", "ssl"):
        assert f'"{name}"' in source, f"{name} was removed from the refused set"


def test_the_runtime_exists_as_its_own_distribution():
    """Separate `pyproject.toml`, so the library installs without it."""

    manifest = (REPO_ROOT / "runtime" / "pyproject.toml").read_text(encoding="utf-8")
    assert 'name = "azazel-nexus-runtime"' in manifest
    assert '"azazel-nexus", "dbus-next==0.2.3", "PyYAML==6.0.3",' in manifest
    # ADR-0029 (owner decision 2026-12-12): the decoy's SSH and its closure.
    assert ('"paramiko==5.1.0", "bcrypt==5.1.0", "cryptography==51.0.1", "cffi==2.1.1",\n'
            '    "pycparser==3.0", "pynacl==1.6.2", "invoke==3.0.3",') in manifest

    library = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "azazel-nexus-runtime" not in library, (
        "the library declares the runtime as a dependency; installing the "
        "library would then install the privileged layer"
    )


#: The runtime modules permitted to reach the network: none.
#:
#: This list is the record of a boundary that moved twice. Until Nexus#105
#: nothing here could reach an internet address family; the artifact fetch
#: service then needed to, and its egress client was named here. The fetcher
#: left with the local model path (ADR-0016), and the list is empty again.
#: Adding a name here is a deliberate act with a reviewer attached.
#: ADR-0030 added one: M.I.O. advice's transport to the model host on
#: `127.0.0.1` (`test_mio_advice.py` pins it to that literal and to
#: `http.client`, and `hardening` pins its unit to `AF_UNIX AF_INET` with
#: `IPAddressAllow=localhost`).
EGRESS_EXEMPT: set[str] = {"mio_model_transport.py"}


#: The runtime modules permitted to **listen** on an internet address family.
#: Empty since Deception Lite was removed (2026-12-02): nothing in the runtime
#: listens on a network. Kept apart from `EGRESS_EXEMPT` so that the two
#: permissions never share a list: a listener could name `AF_INET`/`AF_INET6`
#: to bind and listen, and would still be refused every way to initiate traffic
#: (`LISTENER_FORBIDDEN`). Like the egress list, each name is a module at the
#: top of the runtime package, matched by **full path** (`_exempt`): a file of
#: the same name in a subpackage is not exempt.
LISTENER_EXEMPT: set[str] = set()

#: What the default scan refuses everywhere outside the exemptions.
INTERNET_FORBIDDEN = {"AF_INET", "AF_INET6", "AF_PACKET", "create_connection"}

#: What a listener module may still not name: every way to initiate traffic
#: (including asyncio's, and raw, paired or adopted sockets) and the raw
#: packet family. `bind`, `listen` and `accept` are what it is for.
LISTENER_FORBIDDEN = {
    "AF_PACKET", "SOCK_RAW", "create_connection", "connect", "connect_ex",
    "sendto", "sendmsg", "open_connection", "sock_connect",
    "create_datagram_endpoint", "socketpair", "fromfd",
}

#: The one runtime module that **adopts** a listening socket the service
#: manager already bound (U5, `docs/operator-ui.md`): the read-only UI. It is
#: not a listener exemption and gets no internet family name: systemd's
#: `azazel-ui.socket` binds and listens on IPv4 loopback, and this module
#: only accepts on the descriptor it inherits. The single thing it may do
#: that the default scan refuses is construct that socket object from its
#: descriptor, `socket.socket(fileno=...)` with no family (the family comes
#: from the descriptor, not from the call). Everything else stays refused,
#: and more: `ADOPTED_FORBIDDEN` below. Matched by full path.
ADOPTED_LISTENER = "ui_serve.py"
#: The second (ADR-0029 D3): the decoy, which adopts the two listeners
#: systemd binds on the redirect targets and passes it, under the same rules
#: (`ADOPTED_FORBIDDEN`): it makes, binds and connects no socket of its own.
DECOY_ADOPTED_LISTENER = "decoy.py"
ADOPTED_LISTENERS = {ADOPTED_LISTENER, DECOY_ADOPTED_LISTENER}

#: What the adopting module may not name: every way to initiate traffic
#: (`LISTENER_FORBIDDEN`), and every way to make or bind a listener of its
#: own, so that the inherited loopback socket is the only one it has.
ADOPTED_FORBIDDEN = LISTENER_FORBIDDEN | {
    "AF_INET", "AF_INET6", "bind", "listen", "create_server", "getaddrinfo",
    "TCPServer", "ThreadingTCPServer", "HTTPServer", "ThreadingHTTPServer",
    "UDPServer", "ThreadingUDPServer", "socket_type", "address_family",
}

#: Modules whose star import would bring a forbidden name in unseen.
_SOCKET_MODULES = {"socket", "_socket", "asyncio", "ssl"}


def _exempt(path: Path, names, root: Path = RUNTIME) -> bool:
    """True only for the exact file `root / name`, never a same-named file elsewhere."""

    return any(path == root / name for name in names)


def _attributes(path: Path, names: set[str]) -> list[str]:
    """Each of `names` the module reaches as an attribute or imports by name.

    A star import from a socket-family module is reported as ``*``: it would
    bring every forbidden name in without naming one.
    """

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in names:
            found.add(node.attr)
        elif isinstance(node, ast.ImportFrom):
            found.update(alias.name for alias in node.names if alias.name in names)
            if (node.module and node.module.split(".")[0] in _SOCKET_MODULES
                    and any(alias.name == "*" for alias in node.names)):
                found.add("*")
    return sorted(found)


def _internet_offenders(root: Path) -> dict[str, list[str]]:
    """The default scan: every module but the exact exempt files."""

    offenders: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*.py")):
        if _exempt(path, EGRESS_EXEMPT, root) or _exempt(path, LISTENER_EXEMPT, root):
            continue
        adopted = _exempt(path, ADOPTED_LISTENERS, root)
        found = _attributes(path, INTERNET_FORBIDDEN) + _family_violations(
            path, allow_adoption=adopted)
        if found:
            offenders[path.relative_to(root).as_posix()] = found
    return offenders


def _listener_offenders(root: Path) -> dict[str, list[str]]:
    """The stricter scan, over the exact listener files."""

    offenders: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*.py")):
        if _exempt(path, LISTENER_EXEMPT, root):
            found = _attributes(path, LISTENER_FORBIDDEN)
            if found:
                offenders[path.relative_to(root).as_posix()] = found
    return offenders


def test_the_runtime_opens_no_internet_socket_outside_the_named_service():
    """`AF_UNIX` only, outside the named transport and listener modules.

    A daemon that could construct an `AF_INET` socket is a daemon whose
    `IPAddressDeny=any` is the only thing standing between it and the network
    -- and that setting is enforced by systemd, which CI does not run.

    The exemption is by **full path**, not by a marker a file can grant
    itself and not by a bare file name a subpackage could reuse. A module
    that wanted egress by writing a comment would be a module that granted
    itself egress. A listener module is scanned too, by the stricter test
    below, never skipped.
    """

    offenders = _internet_offenders(RUNTIME)
    assert offenders == {}, f"{offenders} reach an internet address family"


def test_the_ui_only_adopts_its_inherited_loopback_socket():
    """The UI makes no socket of its own (U5): it adopts systemd's, once.

    Exactly one constructor, `socket.socket(fileno=LISTEN_FD)`, with the
    descriptor named by a constant equal to systemd's first passed fd (3);
    no family, bind, listen, connect or server class that would build a
    socket; not a listener exemption.
    """

    path = RUNTIME / ADOPTED_LISTENER
    assert path.is_file()
    assert ADOPTED_LISTENER not in LISTENER_EXEMPT | EGRESS_EXEMPT
    assert _attributes(path, ADOPTED_FORBIDDEN) == []
    assert _names(path, {"TCPServer", "HTTPServer", "ThreadingHTTPServer",
                         "create_server", "getaddrinfo"}) == []
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constructors = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr in _CONSTRUCTORS]
    assert len(constructors) == 1 and _is_adoption(constructors[0])
    assert constructors[0].keywords[0].value.id == "LISTEN_FD"
    assert _bound_once_at_module_level(tree, "LISTEN_FD", lambda node: _integer(node) == 3)
    assert _family_violations(path) == ["socket family defaulted (AF_INET)"]
    assert _family_violations(path, allow_adoption=True) == []


def test_the_decoy_only_adopts_its_inherited_listeners():
    """The decoy makes no socket of its own (ADR-0029 D3).

    One constructor, `socket.socket(fileno=descriptor)`, with no family;
    nothing that builds, binds or connects a socket; not a listener or
    egress exemption.
    """

    path = RUNTIME / DECOY_ADOPTED_LISTENER
    assert path.is_file()
    assert DECOY_ADOPTED_LISTENER not in LISTENER_EXEMPT | EGRESS_EXEMPT
    assert _attributes(path, ADOPTED_FORBIDDEN) == []
    assert _names(path, {"TCPServer", "HTTPServer", "ThreadingHTTPServer",
                         "create_server", "getaddrinfo"}) == []
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constructors = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr in _CONSTRUCTORS]
    assert len(constructors) == 1 and _is_adoption(constructors[0])
    assert _family_violations(path) == ["socket family defaulted (AF_INET)"]
    assert _family_violations(path, allow_adoption=True) == []


def test_the_adoption_allowance_is_the_ui_module_alone(tmp_path):
    """`socket.socket(fileno=...)` anywhere else is still a defaulted family."""

    root = _fake_runtime(tmp_path)
    source = "import socket\nFD = 3\ns = socket.socket(fileno=FD)\n"
    (root / "other.py").write_text(source, encoding="utf-8")
    (root / "sub").mkdir(exist_ok=True)
    (root / "sub" / ADOPTED_LISTENER).write_text(source, encoding="utf-8")
    (root / ADOPTED_LISTENER).write_text(source, encoding="utf-8")
    assert _internet_offenders(root) == {
        "other.py": ["socket family defaulted (AF_INET)"],
        f"sub/{ADOPTED_LISTENER}": ["socket family defaulted (AF_INET)"]}
    # And in the UI module itself, a family or another argument is not an adoption.
    for call in ("socket.socket(fileno=FD, family=2)", "socket.socket(2, fileno=FD)",
                 "socket.socket(fileno=3)"):
        (root / ADOPTED_LISTENER).write_text(f"import socket\nFD = 3\n{call}\n",
                                             encoding="utf-8")
        assert ADOPTED_LISTENER in _internet_offenders(root), call


def test_the_listener_scan_catches_what_it_forbids(tmp_path):
    """The stricter scan is not vacuous: each forbidden name is found."""

    for forbidden in sorted(LISTENER_FORBIDDEN):
        module = tmp_path / f"probe_{forbidden}.py"
        module.write_text(f"import socket\nsocket.{forbidden}\n", encoding="utf-8")
        assert _attributes(module, LISTENER_FORBIDDEN) == [forbidden]
        imported = tmp_path / f"import_{forbidden}.py"
        imported.write_text(f"from socket import {forbidden}\n", encoding="utf-8")
        assert _attributes(imported, LISTENER_FORBIDDEN) == [forbidden]


@pytest.mark.parametrize("module", sorted(_SOCKET_MODULES))
def test_a_star_import_from_a_socket_module_is_refused_by_both_scans(tmp_path, module):
    probe = tmp_path / "probe_star.py"
    probe.write_text(f"from {module} import *\n", encoding="utf-8")
    assert _attributes(probe, LISTENER_FORBIDDEN) == ["*"]
    assert _attributes(probe, INTERNET_FORBIDDEN) == ["*"]


def _fake_runtime(tmp_path: Path) -> Path:
    root = tmp_path / "azazel_nexus_runtime"
    (root / "sub").mkdir(parents=True)
    for name in EGRESS_EXEMPT:
        (root / name).write_text(
            "import socket\nsocket.AF_INET\nsocket.create_connection\n", encoding="utf-8")
    return root


def test_the_exact_exempt_files_pass_in_a_fake_runtime(tmp_path):
    root = _fake_runtime(tmp_path)
    assert _internet_offenders(root) == {}
    assert _listener_offenders(root) == {}


@pytest.mark.parametrize("name", sorted(LISTENER_EXEMPT | EGRESS_EXEMPT))
def test_a_same_named_file_elsewhere_is_not_exempt(tmp_path, name):
    """Matching by bare name let a same-named file in a subpackage connect freely (review M2)."""

    root = _fake_runtime(tmp_path)
    (root / "sub" / name).write_text(
        "import socket\nsocket.socket(socket.AF_INET).connect(('x', 1))\n", encoding="utf-8")
    assert _internet_offenders(root) == {f"sub/{name}": ["AF_INET"]}
    assert not _exempt(root / "sub" / name, EGRESS_EXEMPT | LISTENER_EXEMPT, root)


def test_the_ingress_and_egress_exemptions_never_share_a_module():
    assert not LISTENER_EXEMPT & EGRESS_EXEMPT
    assert LISTENER_EXEMPT == set()
    assert all("/" not in name for name in LISTENER_EXEMPT | EGRESS_EXEMPT)


#: Forbidden as a bare (builtin) name only: `re.compile` is not `compile`.
_BARE_ONLY = {"compile"}

def _names(path: Path, names: set[str]) -> list[str]:
    """`_attributes`, plus bare names (`globals()`, `setattr(...)`) and modules."""

    found = set(_attributes(path, names - _BARE_ONLY))
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Name) and node.id in names:
            found.add(node.id)
        elif isinstance(node, ast.alias) and node.asname in names:
            found.add(node.asname)
        elif isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names
                         if alias.name.split(".")[0] in names)
        elif isinstance(node, ast.ImportFrom) and node.module and (
                node.module.split(".")[0] in names):
            found.add(node.module.split(".")[0])
    return sorted(found)


def _bindings(tree: ast.AST, name: str) -> list[ast.AST]:
    """Every construct that binds `name`, in any scope.

    Assignment targets (also in tuples, `for`, `with ... as`, walrus,
    `del`), function arguments, imports (`as` or bare), `except ... as`,
    `global`/`nonlocal`, definitions and `match` captures.
    """

    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == name and isinstance(
                node.ctx, (ast.Store, ast.Del)):
            found.append(node)
        elif isinstance(node, ast.arg) and node.arg == name:
            found.append(node)
        elif isinstance(node, ast.alias) and (
                node.asname or node.name.split(".")[0]) == name:
            found.append(node)
        elif isinstance(node, ast.ExceptHandler) and node.name == name:
            found.append(node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            found.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and (
                node.name == name):
            found.append(node)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == name:
            found.append(node)
        elif isinstance(node, ast.MatchMapping) and node.rest == name:
            found.append(node)
    return found


def _bound_once_at_module_level(tree: ast.Module, name: str, value) -> bool:
    """`name` is bound exactly once, by `name = <value>` at module level."""

    bindings = _bindings(tree, name)
    if len(bindings) != 1:
        return False
    for statement in tree.body:
        if (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and statement.targets[0] is bindings[0]):
            return value(statement.value)
    return False


#: The socket constructor's names: `socket.socket`, `socket.SocketType`.
_CONSTRUCTORS = {"socket", "SocketType"}

#: `socket.AF_UNIX`. The one family a constructor may be given as a number.
_AF_UNIX_VALUE = 1


def _integer(node: ast.AST):
    """The integer a literal (`2`, `-2`) evaluates to, else None."""

    try:
        value = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    return value if type(value) is int else None


def _is_adoption(call: ast.Call) -> bool:
    """`<x>.socket(fileno=<name>)`: no positional argument, exactly `fileno=`."""

    return (not call.args and [keyword.arg for keyword in call.keywords] == ["fileno"]
            and isinstance(call.keywords[0].value, ast.Name))


def _family_violations(path: Path, *, allow_adoption: bool = False) -> list[str]:
    """Socket constructors whose family is not a named constant or `AF_UNIX` (#276 F4).

    The name scans see `AF_INET`, not `socket.socket(2, 1)`. A constructor is
    `<anything>.socket(...)`/`.SocketType(...)`, a name bound by `from socket
    import socket as S`, or a name assigned one of those (`_S = socket.socket`).
    Its family (first argument or `family=`) is refused when it is a literal
    number other than `AF_UNIX`'s (1), a name assigned such a number anywhere in
    the module, an expression that is neither a name nor a literal, or absent
    (the default is `AF_INET`).
    """

    tree = ast.parse(path.read_text(encoding="utf-8"))
    by_name: set[str] = set()
    numbers: dict[str, set[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in {"socket", "_socket"}:
            by_name.update(alias.asname or alias.name for alias in node.names
                           if alias.name in _CONSTRUCTORS)
        pairs = []
        if isinstance(node, ast.Assign):
            pairs = [(target, node.value) for target in node.targets]
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            pairs = [(node.target, node.value)]
        for target, value in pairs:
            if not isinstance(target, ast.Name):
                continue
            if isinstance(value, ast.Attribute) and value.attr in _CONSTRUCTORS:
                by_name.add(target.id)
            elif _integer(value) is not None:
                numbers.setdefault(target.id, set()).add(_integer(value))
    problems = []
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        if not ((isinstance(call.func, ast.Attribute) and call.func.attr in _CONSTRUCTORS)
                or (isinstance(call.func, ast.Name) and call.func.id in by_name)):
            continue
        family = call.args[0] if call.args else next(
            (keyword.value for keyword in call.keywords if keyword.arg == "family"), None)
        if family is None and allow_adoption and _is_adoption(call):
            continue
        if family is None:
            problems.append("socket family defaulted (AF_INET)")
        elif _integer(family) is not None:
            if _integer(family) != _AF_UNIX_VALUE:
                problems.append(f"socket family {_integer(family)}")
        elif isinstance(family, ast.Name):
            if numbers.get(family.id, set()) - {_AF_UNIX_VALUE}:
                problems.append(f"socket family {family.id} = "
                                f"{sorted(numbers[family.id])}")
        elif not isinstance(family, ast.Attribute):
            problems.append(f"socket family {ast.unparse(family)}")
    return problems


def test_the_family_scan_allows_only_named_constants_and_af_unix(tmp_path):
    module = tmp_path / "probe_family.py"
    module.write_text(
        "import socket\nfrom socket import socket as S\n_C = socket.socket\nf = 1\n"
        "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\nS(1, 1)\n_C(f)\n"
        "socket.socket(family=socket.AF_UNIX)\n", encoding="utf-8")
    assert _family_violations(module) == []
    module.write_text(
        "import socket\nfrom socket import socket as S\n_C = socket.socket\n"
        "S(2)\n_C(10, 1)\n", encoding="utf-8")
    assert sorted(_family_violations(module)) == ["socket family 10", "socket family 2"]


def test_the_boot_id_reader_is_a_leaf_that_edge_package_shares():
    """One reader and one validator (#276 F3), importing nothing from either package."""

    from azazel_nexus import boot_id, edge_package

    tree = ast.parse((LIBRARY / "boot_id.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree)
                if isinstance(node, ast.Import) for alias in node.names}
    imported |= {("." * node.level) + (node.module or "") for node in ast.walk(tree)
                 if isinstance(node, ast.ImportFrom)}
    assert imported == {"__future__", "os", "stat", "pathlib"}
    assert edge_package.is_boot_id is boot_id.is_boot_id
    assert edge_package.BOOT_ID_PATH is boot_id.BOOT_ID_PATH
    source = (LIBRARY / "edge_package.py").read_text(encoding="utf-8")
    assert "_BOOT_ID_MAX_BYTES" not in source and "def is_boot_id" not in source


def test_the_exemption_names_a_module_that_exists_and_uses_it():
    """An exemption for a file that is gone, or that never needed one, is an
    exemption nobody would notice had stopped meaning anything.

    Both directions: every exempt name is a real module, and every exempt
    module actually reaches the network. A stale entry is a hole held open
    for nothing.
    """

    for name in sorted(EGRESS_EXEMPT):
        path = RUNTIME / name
        assert path.exists(), f"{name} is exempt and does not exist"
        source = path.read_text(encoding="utf-8")
        # A TLS egress client (the removed ones), or ADR-0030's plain HTTP
        # to the loopback model host.
        assert ("socket" in source and "ssl" in source) or "import http.client" in source, (
            f"{name} is exempt from the egress scan and does not reach the "
            "network. An exemption nothing uses is a hole held open for nothing"
        )


def test_no_egress_module_is_exempt():
    """The count is asserted, so widening is a diff a reviewer sees rather
    than a set that grew. The Knowledge Context transport left with its
    broker (ADR-0013), the inference transport with remote M.I.O. (ADR-0014)
    and the artifact egress client with the fetcher (ADR-0016). ADR-0030
    added M.I.O. advice's loopback transport, the one name."""

    assert EGRESS_EXEMPT == {"mio_model_transport.py"}


def test_the_runtime_uses_only_the_librarys_public_names():
    """No `_private` name crosses the distribution boundary.

    A privileged layer reaching into a library's internals makes the
    library's refusals negotiable: the private helper below a public refusal
    is the refusal with the check removed.
    """

    offenders: dict[str, list[str]] = {}
    for path in sorted(RUNTIME.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        private = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            if not node.module.startswith("azazel_nexus"):
                continue
            if node.module.startswith("azazel_nexus_runtime") or node.level:
                continue
            private.extend(
                alias.name for alias in node.names if alias.name.startswith("_")
            )
        if private:
            offenders[path.name] = sorted(private)
    assert offenders == {}, f"{offenders} import private names from the library"


#: The daemons the unit files name. `az-edge-probed` is the one-shot Edge
#: probe (Nexus#72): it reads, writes one bounded file, and exits.
EXPECTED_SCRIPTS = (
    "az-activated",
    "az-auditd",
    # The integrated loop's audit writer: the same callable (ADR 0008).
    "az-auditd-loop",
    "az-commissiond",
    "az-edge-probed", "az-edge-intaked", "az-incident-explaind",
    "az-mio-entryd",
    # The model-free playbook reference for the deterministic handoff.
    "az-mio-referenced",
    # M.I.O. advice (ADR-0030).
    "az-mio-advised",
    "az-knowledge-lited",
    "az-watchdog",
    # The Edge-directed decoy's four governed parts (ADR-0029).
    "az-decoy", "az-decoy-shape", "az-wan-suricata", "az-decoy-evidence",
)

#: Console scripts an **operator** runs on a host, which correspond to no
#: unit because no node runs them by itself. Contained the way
#: `EXECUTING_MODULE` contains the one module allowed to start a process: the
#: exemption is by name, so a new daemon cannot acquire it by accident, and
#: `test_the_operator_tools_really_have_no_unit` checks that each one has
#: stayed unit-less rather than quietly gaining one.
#:
#: `az-core-reserve-probe` measures the Core reserve during a campaign that
#: happens once per hardware class (Nexus#68,
#: `docs/core-reserve-measurement.md`). A masked unit for it would sit on
#: every node describing work no node performs.
# az-nexus-bootstrap prepares only administrator-selected generation files;
# it is not a daemon, unit, widening backend or service-start command.
# az-activation publishes the observe-baseline generation, prints an unsigned
# approval request and installs a signed one (#206 P3); it grants nothing and
# az-activated does not import it.
# az-nexus-noc prints a read-only, passive network observation for an
# operator (docs/noc-observation.md); it opens only an AF_NETLINK socket and
# no node runs it by itself.
OPERATOR_TOOLS = (
    "az-core-reserve-probe", "az-nexus-commission", "az-nexus-bootstrap",
    "az-hil-readiness", "az-hil-capture",
    "az-activation", "az-nexus-noc",
)

#: Console scripts backed by an **ungoverned observer unit** (U2): a oneshot
#: its own timer starts, which reads and writes one operator-readable
#: snapshot. Not governed (never in `CORE_UNITS`), so listed apart from
#: `EXPECTED_SCRIPTS`; each still has its unit, by the one naming rule.
OBSERVER_SCRIPTS = ("az-units-observe", "az-noc-observe")


@pytest.mark.parametrize("option", ["--root", "--generation", "--expected-context"])
def test_bootstrap_operator_command_rejects_target_overrides_before_input(option, monkeypatch):
    from azazel_nexus_runtime import bootstrap_cli

    def forbidden(**kwargs):
        pytest.fail("invalid override reached provisioning")

    monkeypatch.setattr(bootstrap_cli, "run_generation", forbidden)
    with pytest.raises(SystemExit) as result:
        bootstrap_cli.main(["generation-publish", option, "untrusted"])
    assert result.value.code == 2


def _declared_scripts() -> dict[str, str]:
    manifest = (REPO_ROOT / "runtime" / "pyproject.toml").read_text(encoding="utf-8")
    scripts = {}
    for line in manifest.splitlines():
        if line.startswith("az-") and "=" in line:
            name, target = line.split("=", 1)
            scripts[name.strip()] = target.strip().strip('"')
    return scripts


#: Daemons with a unit that the activation controller does not govern (U5):
#: the read-only UI. Neither an operator tool nor a governed daemon.
UNGOVERNED_DAEMONS = ("az-ui", "az-opsd", "az-observation-watch",
                      "az-gateway-observation-watch",
                      # The re-commissioning helper az-opsd starts (ADR-0031).
                      "az-recommission-step")

#: Governed units whose executable comes from the independently verified Edge package.
NOT_STAGED_UNITS = frozenset({"azazel-edge-core.service", "azazel-edge-gateway.service"})


def _governed_units() -> set:
    from azazel_nexus.activation import ACTIVATION_CONTROLLER_UNIT, CORE_UNITS

    return {d.name for d in CORE_UNITS} | {ACTIVATION_CONTROLLER_UNIT}


def _script_for(unit: str) -> str:
    """`azazel-auditd.service` -> `az-auditd`. The one naming rule."""

    return "az-" + unit[len("azazel-") : -len(".service")]


def test_the_runtime_declares_exactly_the_daemons_the_units_name():
    from azazel_nexus_runtime.hardening import OBSERVER_PROFILES

    assert sorted(_declared_scripts()) == sorted(
        EXPECTED_SCRIPTS + OPERATOR_TOOLS + OBSERVER_SCRIPTS + UNGOVERNED_DAEMONS)
    units = _governed_units()
    for script in EXPECTED_SCRIPTS:
        assert f"azazel-{script[3:]}.service" in units, (
            f"{script} corresponds to no governed unit"
        )
    observers = {profile.unit for profile in OBSERVER_PROFILES}
    for script in OBSERVER_SCRIPTS:
        assert f"azazel-{script[3:]}.service" in observers - units, (
            f"{script} corresponds to no ungoverned observer unit"
        )


def test_every_governed_unit_has_an_executable_to_start():
    """The other direction, which nothing checked.

    The check above runs script -> unit, so a unit added without its console
    script passed. `azazel-model-fetchd.service` (removed by ADR-0016) was added that way: the unit,
    the profile, the preset line and the installer's required-binary list all
    named `az-model-fetchd`, and nothing produced it. `install.sh` refuses to
    install when a unit's `ExecStart` is missing, so the product could not be
    installed on any node -- with every check green.

    A unit whose `ExecStart` does not exist is not a disabled unit. It is a
    unit that fails the moment anything starts it, on somebody else's
    hardware, long after the diff that introduced it.
    """

    declared = _declared_scripts()
    missing = sorted(
        unit for unit in _governed_units()
        if unit not in NOT_STAGED_UNITS and _script_for(unit) not in declared
    )
    assert missing == [], (
        f"{missing} are governed units whose executable nothing declares. "
        "Add the console script, or the unit starts nothing"
    )


def test_the_installer_requires_exactly_the_unit_backed_executables():
    """`install.sh` holds a fourth copy of the list, and it is the one that
    stops an install. Until now it was reconciled against nothing.

    Not a subset check: a binary the installer does not require is one a node
    can boot without, and a binary it requires that nothing builds is the
    refusal above.
    """

    installer = (REPO_ROOT / "packaging" / "install.sh").read_text(encoding="utf-8")
    match = re.search(r"for binary in ([^;]+); do", installer)
    assert match, "the installer no longer checks that the unit executables exist"
    required = set(match.group(1).split())
    assert required == {_script_for(unit) for unit in _governed_units()
                        if unit not in NOT_STAGED_UNITS} | {*OBSERVER_SCRIPTS,
                                                            *UNGOVERNED_DAEMONS}, (
        "the installer's required binaries and the governed units disagree"
    )


def test_the_preset_names_every_governed_unit():
    """A unit absent from the preset is a unit `systemctl preset-all` may
    enable, which is the failure the preset file exists to prevent."""

    preset = (REPO_ROOT / "packaging" / "azazel-nexus.preset").read_text(
        encoding="utf-8"
    )
    stated = {
        line.split()[1]
        for line in preset.splitlines()
        if line.startswith(("enable ", "disable "))
    }
    # Plus the ungoverned Edge probe preflight, which the preset enables, and
    # the UI's socket and service (U5) and the console's operations service
    # and socket (ADR-0028), which it disables.
    not_enabled = {"azazel-ui.socket", "azazel-ui.service",
                   "azazel-opsd.socket", "azazel-opsd.service"}
    assert stated == _governed_units() | {"azazel-edge-probe-preflight.service"} | not_enabled
    for unit in not_enabled:
        assert f"disable {unit}" in preset.splitlines()


def test_the_operator_tools_really_have_no_unit():
    """A named exemption for a tool that gained a unit is a hole in the list above.

    The daemon check passes for every script in `EXPECTED_SCRIPTS`, so a tool
    that quietly acquired a unit would simply be in the wrong list -- and
    nothing would say so. This is what says so.
    """

    from azazel_nexus.activation import ACTIVATION_CONTROLLER_UNIT, CORE_UNITS

    units = {d.name for d in CORE_UNITS} | {ACTIVATION_CONTROLLER_UNIT}
    assert OPERATOR_TOOLS, "the exemption list is empty and should be deleted"
    for script in OPERATOR_TOOLS:
        assert f"azazel-{script[3:]}.service" not in units, (
            f"{script} has a unit now; it belongs in EXPECTED_SCRIPTS"
        )
        assert script not in EXPECTED_SCRIPTS, f"{script} is in both lists"
    # And the tools really are declared, so the assertions above are not
    # satisfied by a name nothing ships.
    assert set(OPERATOR_TOOLS) <= set(_declared_scripts())


def test_an_entry_point_with_no_module_yet_is_matched_by_an_installer_that_refuses():
    """Declaring a console script does not ship a working one.

    The daemon modules arrive in #38-#41. Until each exists, `install.sh` must
    keep refusing -- an installer that succeeds while enabling a unit whose
    `ExecStart` is absent is one that fails at boot instead, which is later
    and on someone else's hardware.

    This is not a placeholder: it stays meaningful after the modules land,
    because it then requires the preflight to actually check for them.
    """

    installer = (REPO_ROOT / "packaging" / "install.sh").read_text(encoding="utf-8")
    for script, target in sorted(_declared_scripts().items()):
        module = target.split(":")[0].split(".")[-1]
        if (RUNTIME / f"{module}.py").is_file():
            continue
        assert "refusing to install" in installer, (
            f"{script} has no module and the installer does not refuse"
        )
        assert script in installer, (
            f"{script} has no module and the installer's preflight does not "
            "check for it, so the refusal would miss exactly this one"
        )


def test_no_unit_has_a_privileged_prestart():
    # The one there was, locald's root identity helper `az-mio-identity`, left
    # with locald (ADR-0016).
    from azazel_nexus_runtime.hardening import PROFILES

    prestarts = [(p.unit, value) for p in PROFILES for key, value in p.extra if key == "ExecStartPre"]
    assert prestarts == []


#: Modules allowed to start a process with `posix_spawn`: none since the
#: decoy network helper was removed (2026-12-02).
SPAWN_EXEMPT: set[str] = set()


def _names_in(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {alias.name for node in ast.walk(tree)
              if isinstance(node, ast.ImportFrom) for alias in node.names}
    return names


def test_no_module_names_posix_spawn():
    spawning = {"posix_spawn", "posix_spawnp"}
    offenders = sorted(
        str(path.relative_to(REPO_ROOT))
        for root in (RUNTIME, LIBRARY)
        for path in root.rglob("*.py")
        if _names_in(path) & spawning and not _exempt(path, SPAWN_EXEMPT)
    )
    assert offenders == []


