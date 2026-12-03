"""Gateway installation dependencies are explicit, native and configured."""

from types import SimpleNamespace

from azazel_nexus_runtime import gateway_dependencies as dependencies
from azazel_nexus_runtime.debian_packages import PackageObservationRefused, parse_package_output


def test_missing_gateway_package_or_executable_refuses(monkeypatch):
    rows = ["dpkg\t1.0\tamd64\tii "]
    for package in dependencies._DEPENDENCIES:
        architecture = "arm64" if package == "iw" else "amd64"
        status = "iU " if package == "dnsmasq-base" else "ii "
        rows.append(f"{package}:{architecture}\t1.0\t{architecture}\t{status}")
    snapshot = parse_package_output(("\n".join(rows) + "\n").encode())
    monkeypatch.setattr(dependencies, "observe_installed_packages", lambda: snapshot)
    monkeypatch.setattr(dependencies.Path, "is_file", lambda path: path.name != "suricata")
    monkeypatch.setattr(dependencies.os, "access", lambda *_: True)
    assert dependencies.missing_gateway_dependencies() == ("dnsmasq-base", "iw", "suricata")


def test_unavailable_or_other_architecture_refuses(monkeypatch):
    def unavailable():
        raise PackageObservationRefused()

    monkeypatch.setattr(dependencies, "observe_installed_packages", unavailable)
    assert dependencies.missing_gateway_dependencies() == ("DEBIAN_PACKAGE_STATE_UNAVAILABLE",)
    monkeypatch.setattr(dependencies, "observe_installed_packages",
                        lambda: SimpleNamespace(native_architecture="arm64"))
    assert dependencies.missing_gateway_dependencies() == ("GATEWAY_REQUIRES_AMD64",)


def test_gateway_preflight_reports_missing_packages_before_prompts(monkeypatch):
    import io

    from azazel_nexus_runtime import commission_cli

    monkeypatch.setattr(dependencies, "missing_gateway_dependencies", lambda: ("hostapd",))
    out = io.StringIO()
    code = commission_cli.run_hil_preflight(
        None, SimpleNamespace(gateway=True), None, out, io.StringIO()
    )
    assert code == 1
    assert out.getvalue().splitlines() == [
        "HIL_PREFLIGHT_BLOCKED", "missing gateway prerequisites: hostapd",
    ]
