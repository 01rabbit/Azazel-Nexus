"""Field console network roles (prototype, tools/field_console/netroles.py).

A fake /sys and /etc under a temporary root; commands go to a recording
runner, so nothing touches the host.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("field_console_netroles",
                                               REPO / "tools" / "field_console" / "netroles.py")
netroles = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = netroles
_spec.loader.exec_module(netroles)

PASSPHRASE = "correct-horse-staple-9"
PCI = "devices/pci0000:00"


class Runner:
    def __init__(self, ap_phys=("phy0",), nm_connected=(), rc=0):
        self.calls = []
        self.ap_phys = set(ap_phys)
        self.nm_connected = set(nm_connected)
        self.rc = rc

    def __call__(self, argv, timeout=60.0):
        self.calls.append(list(argv))
        if argv[:2] == ["iw", "phy"]:
            modes = "\t\t * managed\n" + ("\t\t * AP\n" if argv[2] in self.ap_phys else "")
            return 0, f"Wiphy {argv[2]}\n\tSupported interface modes:\n{modes}"
        if argv[:1] == ["nmcli"] and "status" in argv:
            return 0, "".join(f"{d}:wifi:connected\n" for d in sorted(self.nm_connected))
        return self.rc, ""


def _dev(root: Path, name: str, devpath: str, *, wireless=False, phy=None, carrier="1"):
    real = root / "sys" / devpath / "net" / name
    real.mkdir(parents=True)
    (real / "carrier").write_text(carrier + "\n")
    (real / "operstate").write_text(("up" if carrier == "1" else "down") + "\n")
    os.symlink(root / "sys" / devpath, real / "device")
    if wireless:
        (real / "wireless").mkdir()
        phydir = root / "sys" / devpath / "ieee80211" / phy
        phydir.mkdir(parents=True)
        os.symlink(phydir, real / "phy80211")
    link = root / "sys" / "class" / "net" / name
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(real, link)


def _virtual(root: Path, name: str):
    real = root / "sys" / "devices" / "virtual" / "net" / name
    real.mkdir(parents=True)
    (real / "operstate").write_text("up\n")
    os.symlink(real, root / "sys" / "class" / "net" / name)


def _tablet(root: Path, *, keyboard_carrier="1", builtin_wifi_ap=True, usb_wifi_ap=True):
    """Four devices: built-in LAN, keyboard dock LAN (USB), built-in and USB Wi-Fi."""
    _dev(root, "enp1s0", f"{PCI}/0000:00:1c.0/0000:01:00.0")
    _dev(root, "enx0200000000a1", f"{PCI}/0000:00:14.0/usb1/1-2/1-2:1.0", carrier=keyboard_carrier)
    _dev(root, "wlp2s0", f"{PCI}/0000:00:14.3", wireless=True, phy="phy0")
    _dev(root, "wlx0200000000b2", f"{PCI}/0000:00:14.0/usb1/1-3/1-3:1.0", wireless=True, phy="phy1")
    _virtual(root, "lo")
    _virtual(root, "br0")
    _virtual(root, "veth9")
    (root / "sys" / "class" / "net" / "p2p-dev-wlp2s0").mkdir()
    proc = root / "proc" / "net"
    proc.mkdir(parents=True)
    (proc / "route").write_text("Iface\tDestination\tGateway\n"
                                "wlp2s0\t00000000\t0100A8C0\nwlp2s0\t0000A8C0\t00000000\n")
    aps = {"phy0"} if builtin_wifi_ap else set()
    if usb_wifi_ap:
        aps.add("phy1")
    return aps


def _etc(root: Path):
    for rel, text, mode in (
        (netroles.HOSTAPD_CONF, "interface=wlp2s0\nbridge=br0\nssid=azazel\nwpa_passphrase=lan-secret-123\n", 0o600),
        (netroles.UPLINK_NETWORK, "[Match]\nName=enx0200000000a1\n[Network]\nDHCP=yes\n", 0o644),
        (netroles.BRIDGE_NETDEV, "[NetDev]\nName=br0\nKind=bridge\n", 0o644),
        (netroles.NFT_FILE, "table inet azazel_gw\ndelete table inet azazel_gw\ntable inet azazel_gw {\n}\n", 0o644),
        ("etc/systemd/system/" + netroles.GATEWAY_UNIT,
         "[Unit]\nDescription=gw\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
         "ExecStartPre=/usr/sbin/sysctl --write net.ipv4.ip_forward=1\n"
         "ExecStartPre=/usr/local/libexec/azazel-debian-gateway network bridge enp1s0\n"
         "ExecStartPre=/usr/sbin/ip address replace 192.0.2.10/24 dev enx0200000000a1\n"
         "ExecStart=/usr/sbin/nft --file /etc/nftables.d/azazel-debian-gateway.nft\n", 0o644),
        ("etc/systemd/system/" + netroles.AP_UNIT,
         "[Service]\nExecStartPre=/usr/local/libexec/azazel-debian-gateway network ap wlp2s0\n"
         "ExecStart=/usr/sbin/hostapd /etc/hostapd/azazel-gateway.conf\n", 0o644),
        ("etc/systemd/system/" + netroles.DNS_UNIT,
         "[Service]\nExecStart=/usr/sbin/dnsmasq --keep-in-foreground --interface=br0\n", 0o644),
    ):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        os.chmod(path, mode)


@pytest.fixture
def host(tmp_path):
    aps = _tablet(tmp_path)
    _etc(tmp_path)
    runner = Runner(ap_phys=aps, nm_connected={"wlp2s0"})
    env = netroles.Env(root=tmp_path, runner=runner, clock=lambda: 1_800_000_000.0,
                       python="/usr/bin/python3", tool="/opt/azazel-field-console/netroles.py", chown=False)
    return env, runner


def _by_name(devices):
    return {d.name: d for d in devices}


def test_classification_labels_and_skips(host):
    env, _ = host
    devices = _by_name(netroles.discover(env))
    assert sorted(devices) == ["enp1s0", "enx0200000000a1", "wlp2s0", "wlx0200000000b2"]
    assert devices["enp1s0"].label == "本体 LAN" and devices["enp1s0"].kind == "builtin-wired"
    assert devices["enx0200000000a1"].label == "キーボード LAN" and devices["enx0200000000a1"].usb
    assert devices["wlp2s0"].label == "本体 Wi-Fi" and devices["wlp2s0"].ap_capable is True
    assert devices["wlx0200000000b2"].label == "外付け Wi-Fi" and devices["wlx0200000000b2"].wireless
    assert devices["wlp2s0"].management and devices["wlp2s0"].nm_connected
    public = devices["enp1s0"].public()
    assert not any("address" in key for key in public)


def test_two_usb_wired_are_numbered(tmp_path):
    _dev(tmp_path, "enx0200000000c1", f"{PCI}/0000:00:14.0/usb1/1-1/1-1:1.0")
    _dev(tmp_path, "enx0200000000c2", f"{PCI}/0000:00:14.0/usb1/1-4/1-4:1.0")
    env = netroles.Env(root=tmp_path, runner=Runner(), chown=False)
    labels = sorted(d.label for d in netroles.discover(env))
    assert labels == ["キーボード LAN 1", "キーボード LAN 2"]


def test_default_with_all_four_prefers_keyboard_lan_with_carrier(host):
    env, _ = host
    roles = netroles.default_roles(netroles.discover(env))
    assert roles == {"enp1s0": "internal", "wlp2s0": "internal",
                     "enx0200000000a1": "external", "wlx0200000000b2": "unused"}


def test_default_without_keyboard_carrier_chooses_external_wifi(tmp_path):
    aps = _tablet(tmp_path, keyboard_carrier="0")
    env = netroles.Env(root=tmp_path, runner=Runner(ap_phys=aps), chown=False)
    roles = netroles.default_roles(netroles.discover(env))
    assert roles["wlx0200000000b2"] == "external"
    assert roles["enx0200000000a1"] == "unused"
    assert roles["enp1s0"] == roles["wlp2s0"] == "internal"


def _plan(env, roles, uplink=None):
    return netroles.make_plan(env, netroles.discover(env), roles, uplink or netroles.Uplink())


def test_exactly_one_external(host):
    env, _ = host
    roles = {"enp1s0": "external", "enx0200000000a1": "external",
             "wlp2s0": "internal", "wlx0200000000b2": "unused"}
    assert any("ちょうど 1 つ" in e for e in _plan(env, roles).errors)
    roles = {"enp1s0": "internal", "enx0200000000a1": "unused",
             "wlp2s0": "internal", "wlx0200000000b2": "unused"}
    assert any("ちょうど 1 つ" in e for e in _plan(env, roles).errors)


def test_at_most_one_internal_wireless(host):
    env, _ = host
    roles = {"enp1s0": "internal", "enx0200000000a1": "external",
             "wlp2s0": "internal", "wlx0200000000b2": "internal"}
    assert any("1 つだけ" in e for e in _plan(env, roles).errors)


def test_ap_incapable_wireless_refused_as_internal(tmp_path):
    aps = _tablet(tmp_path, builtin_wifi_ap=False)
    _etc(tmp_path)
    env = netroles.Env(root=tmp_path, runner=Runner(ap_phys=aps), chown=False)
    roles = {"enp1s0": "internal", "enx0200000000a1": "external",
             "wlp2s0": "internal", "wlx0200000000b2": "unused"}
    plan = _plan(env, roles)
    assert any("アクセスポイントになれない" in e for e in plan.errors)
    assert netroles.default_roles(netroles.discover(env))["wlp2s0"] == "unused"


def test_nft_names_the_chosen_wan(host):
    env, _ = host
    roles = netroles.default_roles(netroles.discover(env))
    plan = _plan(env, roles)
    assert not plan.errors
    nft = next(f for f in plan.files if f.path == netroles.NFT_FILE).content
    assert 'iifname "enx0200000000a1" tcp dport { 22, 80, 8080 } accept' in nft
    assert 'oifname "enx0200000000a1" ip saddr 172.16.0.0/24 masquerade' in nft
    assert 'iifname "br0" oifname "enx0200000000a1" ct state new,established,related accept' in nft
    assert "policy drop" in nft and "wlx0200000000b2" not in nft
    # The previous file's table is cleared too, so a reload leaves no stale rules.
    assert "delete table inet azazel_gw" in nft


def test_plan_files_and_dropins(host):
    env, _ = host
    roles = netroles.default_roles(netroles.discover(env))
    plan = _plan(env, roles)
    files = {f.path: f for f in plan.files}
    assert files[netroles.UPLINK_NETWORK].action == "remove"
    assert "Name=enp1s0" in files[netroles.PROTECTED_NETWORK].content
    unmanaged = files[netroles.NM_CONF].content
    assert "interface-name:enp1s0" in unmanaged and "interface-name:wlx0200000000b2" in unmanaged
    assert "interface-name:enx0200000000a1" not in unmanaged
    assert files[netroles.UPLINK_WIRED_FILE].mode == 0o600
    gw = files[f"{netroles.SYSTEMD_DIR}/{netroles.GATEWAY_UNIT}.d/{netroles.DROPIN_NAME}"].content
    assert "network bridge enp1s0" in gw and "ip address replace" not in gw
    assert "ExecStart=\n" in gw and "nft --file" in gw and "sysctl --write" in gw
    assert f"{netroles.SYSTEMD_DIR}/{netroles.DNS_UNIT}.d/{netroles.DROPIN_NAME}" not in files
    hostapd = files[netroles.HOSTAPD_CONF]
    assert "interface=wlp2s0" in hostapd.content and "lan-secret-123" not in hostapd.display
    assert any("SSH に使っている本体 Wi-Fi" in w for w in plan.warnings)
    assert any("守りを組み直す" in w for w in plan.warnings)


def test_no_internal_wifi_warns_and_keeps_ap_off(host):
    env, _ = host
    roles = {"enp1s0": "internal", "enx0200000000a1": "external",
             "wlp2s0": "unused", "wlx0200000000b2": "unused"}
    plan = _plan(env, roles)
    assert any("内部の Wi-Fi が無いと" in w for w in plan.warnings)
    ap = next(f for f in plan.files if f.path.endswith(f"{netroles.AP_UNIT}.d/{netroles.DROPIN_NAME}"))
    assert "ConditionPathExists=" in ap.content
    assert plan.stop == [netroles.AP_UNIT] and netroles.AP_UNIT not in plan.restart


def test_external_wifi_requires_credentials_or_keep(host):
    env, _ = host
    roles = {"enp1s0": "internal", "enx0200000000a1": "unused",
             "wlp2s0": "external", "wlx0200000000b2": "internal"}
    assert _plan(env, roles).errors
    keep = _plan(env, roles, netroles.Uplink(mode=netroles.UPLINK_WIFI_KEEP))
    assert not keep.errors
    assert not any(f.path == netroles.UPLINK_WIFI_FILE for f in keep.files)


def _wifi_plan(env):
    roles = {"enp1s0": "internal", "enx0200000000a1": "unused",
             "wlp2s0": "internal", "wlx0200000000b2": "external"}
    uplink = netroles.Uplink(mode=netroles.UPLINK_WIFI_NEW, ssid="field-uplink", passphrase=PASSPHRASE)
    return netroles.make_plan(env, netroles.discover(env), roles, uplink)


def test_passphrase_never_in_plan_text_or_journal(host):
    env, runner = host
    plan = _wifi_plan(env)
    assert not plan.errors, plan.errors
    keyfile = next(f for f in plan.files if f.path == netroles.UPLINK_WIFI_FILE)
    assert f"psk={PASSPHRASE}" in keyfile.content and keyfile.mode == 0o600
    assert "key-mgmt=wpa-psk" in keyfile.content
    assert PASSPHRASE not in json.dumps(plan.public(env), ensure_ascii=False)
    assert PASSPHRASE not in plan.text(env)
    netroles.apply(env, plan)
    written = env.path(netroles.UPLINK_WIFI_FILE)
    assert written.stat().st_mode & 0o777 == 0o600
    assert PASSPHRASE in written.read_text()
    journal = env.path(netroles.STATE_DIR + "/journal.jsonl").read_text()
    assert PASSPHRASE not in journal
    assert all(PASSPHRASE not in " ".join(argv) for argv in runner.calls)
    for path in env.path(netroles.STATE_DIR).rglob("*"):
        if path.is_file() and path.name not in ("journal.jsonl",):
            assert PASSPHRASE not in path.read_text(errors="replace")


def test_passphrase_with_control_characters_refused(host):
    env, _ = host
    roles = {"enp1s0": "internal", "enx0200000000a1": "unused",
             "wlp2s0": "internal", "wlx0200000000b2": "external"}
    uplink = netroles.Uplink(mode=netroles.UPLINK_WIFI_NEW, ssid="x\n[ipv4]", passphrase="short")
    errors = _plan(env, roles, uplink).errors
    assert any("SSID" in e for e in errors) and any("パスフレーズ" in e for e in errors)


def test_apply_schedules_rollback_before_changing(host):
    env, runner = host
    plan = _plan(env, netroles.default_roles(netroles.discover(env)))
    result = netroles.apply(env, plan)
    first_change = runner.calls.index(["systemctl", "daemon-reload"])
    timer = next(i for i, c in enumerate(runner.calls) if c[0] == "systemd-run")
    assert timer < first_change
    argv = runner.calls[timer]
    assert "--unit=azazel-netroles-rollback" in argv and "--on-active=180" in argv
    assert argv[-4:] == ["-I", env.tool, "rollback", result["backup"]]
    with pytest.raises(netroles.NetRolesError):
        netroles.apply(env, plan)


def test_failed_timer_changes_nothing(host):
    env, runner = host
    runner.rc = 1
    before = env.path(netroles.HOSTAPD_CONF).read_text()
    plan = _plan(env, netroles.default_roles(netroles.discover(env)))
    with pytest.raises(netroles.NetRolesError):
        netroles.apply(env, plan)
    assert env.path(netroles.HOSTAPD_CONF).read_text() == before
    assert env.path(netroles.UPLINK_NETWORK).exists()


def _snapshot(root: Path):
    return {str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mode & 0o7777)
            for p in (root / "etc").rglob("*") if p.is_file()}


def test_rollback_restores_files_and_deletes_created(host):
    env, runner = host
    before = _snapshot(env.root)
    plan = _wifi_plan(env)
    result = netroles.apply(env, plan)
    assert env.path(netroles.UPLINK_WIFI_FILE).exists()
    assert not env.path(netroles.UPLINK_NETWORK).exists()
    assert _snapshot(env.root) != before
    undone = netroles.rollback(env, result["backup"])
    assert _snapshot(env.root) == before
    assert "/" + netroles.UPLINK_WIFI_FILE in undone["removed"]
    assert ["systemctl", "restart", *netroles.GATEWAY_UNITS] in runner.calls
    assert ["nft", "delete", "table", "inet", "azazel_gateway"] in runner.calls
    assert netroles.pending(env) is None
    events = [json.loads(line)["event"] for line in
              env.path(netroles.STATE_DIR + "/journal.jsonl").read_text().splitlines()]
    assert events == ["apply", "rollback"]


def test_rollback_refuses_a_directory_outside_the_state_dir(host, tmp_path_factory):
    env, _ = host
    with pytest.raises(netroles.NetRolesError):
        netroles.rollback(env, str(tmp_path_factory.mktemp("elsewhere") / "backup-x"))


def test_confirm_stops_the_timer(host):
    env, runner = host
    netroles.apply(env, _plan(env, netroles.default_roles(netroles.discover(env))))
    netroles.confirm(env)
    assert ["systemctl", "stop", "azazel-netroles-rollback.timer"] in runner.calls
    assert netroles.pending(env) is None
    roles = json.loads(env.path(netroles.ROLES_FILE).read_text())
    assert {d["interface"]: d["role"] for d in roles["devices"]}["enx0200000000a1"] == "external"
    assert set(roles) == {"schema", "written_at", "devices", "uplink_mode"}


def test_cli_list_prints_no_mac(host, capsys):
    env, _ = host
    for name in ("enp1s0",):
        (env.root / "sys" / "class" / "net" / name / "address").write_text("02:00:00:00:00:01\n")
    assert netroles.main(["list"], env) == 0
    out = capsys.readouterr().out
    assert "02:00:00:00:00:01" not in out and "キーボード LAN" in out


def test_dropin_rewrites_interpreter_prefixed_helper_and_drops_old_uplink(tmp_path):
    unit_dir = tmp_path / netroles.UNIT_SEARCH[0].lstrip("/")
    unit_dir.mkdir(parents=True)
    (unit_dir / netroles.GATEWAY_UNIT).write_text(
        "[Service]\nType=oneshot\n"
        "ExecStartPre=/usr/bin/python3 -I /usr/local/libexec/azazel-debian-gateway network bridge ethold0\n"
        "ExecStart=/usr/sbin/ip address replace 192.0.2.10/24 dev ethwan0\n"
        "ExecStart=/usr/sbin/ip link set dev ethwan0 up\n"
        "ExecStart=/usr/sbin/sysctl --write net.ipv4.ip_forward=1\n")
    env = netroles.Env(root=tmp_path, runner=None, chown=False)
    warnings = []
    text = netroles.render_dropin(env, netroles.GATEWAY_UNIT, ["ethin0"], "wlanap0",
                                  {"ethold0", "ethwan0", "ethin0", "wlanap0"}, warnings)
    assert "/usr/bin/python3 -I /usr/local/libexec/azazel-debian-gateway network bridge ethin0" in text
    assert "ethold0" not in text and "ethwan0" not in text
    assert warnings == []



def test_an_unplugged_device_left_unused_does_not_block_the_plan(host):
    env, _ = host
    roles = netroles.default_roles(netroles.discover(env))
    plan = _plan(env, {**roles, "wlx0000000000ff": netroles.UNUSED})
    assert not any("wlx0000000000ff" in e for e in plan.errors)
    plan = _plan(env, {**roles, "wlx0000000000ff": netroles.EXTERNAL})
    assert any("wlx0000000000ff" in e and "見つかりません" in e for e in plan.errors)
