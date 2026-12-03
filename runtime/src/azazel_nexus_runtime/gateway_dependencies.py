"""Fixed Debian gateway prerequisites; no installation or service operations."""

from pathlib import Path
import os

from .debian_packages import PackageObservationRefused, observe_installed_packages

_DEPENDENCIES = {
    "dnsmasq-base": "/usr/sbin/dnsmasq",
    "hostapd": "/usr/sbin/hostapd",
    "iproute2": "/usr/sbin/ip",
    "iw": "/usr/sbin/iw",
    "nftables": "/usr/sbin/nft",
    "suricata": "/usr/bin/suricata",
}


def missing_gateway_dependencies() -> tuple[str, ...]:
    """Require configured native packages and their expected executable paths."""
    try:
        snapshot = observe_installed_packages()
    except PackageObservationRefused:
        return ("DEBIAN_PACKAGE_STATE_UNAVAILABLE",)
    if snapshot.native_architecture != "amd64":
        return ("GATEWAY_REQUIRES_AMD64",)
    installed = {
        record.binary_package for record in snapshot.records
        if record.architecture == snapshot.native_architecture
    }
    return tuple(
        package for package, executable in _DEPENDENCIES.items()
        if (package not in installed and f"{package}:amd64" not in installed)
        or not Path(executable).is_file() or not os.access(executable, os.X_OK)
    )
