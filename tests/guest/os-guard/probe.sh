#!/bin/sh
set -eux
trap 'systemctl --no-block poweroff' EXIT
test "$(ls /sys/class/net | sort | xargs)" = "br0 lo"
test -z "$(ls /sys/class/net/br0/brif)"

stamp() { systemctl show "$1" -p "$2" --value; }
provider=$(stamp systemd-networkd.service ExecMainStartTimestampMonotonic)
distro=$(stamp ssh.socket ActiveEnterTimestampMonotonic)
ssh=$(stamp guard-ssh.socket ActiveEnterTimestampMonotonic)
hold=$(stamp azazel-os-hold.service ActiveEnterTimestampMonotonic)
probe=$(stamp guard-probe.service ExecMainStartTimestampMonotonic)
ui=$(stamp guard-ui.socket ActiveEnterTimestampMonotonic)
case "$(cat /proc/cmdline)" in
  *guardtest=normal*)
    systemctl is-active azazel-os-hold.service
    python3 -IB /opt/os_guard_image.py --verify-live
    systemctl is-active guard-probe.service
    systemctl is-active guard-ui.socket
    systemctl is-active guard-ssh.socket
    systemctl is-active ssh.socket
    systemctl is-active systemd-networkd.service
    test "$hold" -le "$provider"
    test "$hold" -le "$distro"
    test "$hold" -le "$ssh"
    ss -H -lnt 'sport = :2222' | grep -F '%br0:2222'
    ss -H -lnt 'sport = :22' | grep -F '%br0:22'
    test "$hold" -gt 0
    test "$hold" -le "$probe"
    test "$hold" -le "$ui"
    test -f /run/verified-hold
    grep -Eq '0100007F:20FB +00000000:0000 +0A ' /proc/net/tcp
    for table in azazel_management_boundary azazel_management_mirror; do
      nft -s -n list table inet "$table" >/run/installed
      unshare -n sh -ec 'nft -f /etc/azazel-os-guard/hold.nft; nft -s -n list table inet "$1"' sh "$table" >/run/reference
      cmp /run/reference /run/installed
    done
    set +x
    /bin/sh /opt/ssh-test.sh
    # This guest has no external NIC. Check loss detection and stop bindings.
    echo OS-GUARD-ACTIVE-BEFORE-LOSS
    nft flush ruleset
    for i in $(seq 1 150); do
      systemctl is-failed --quiet azazel-os-hold.service && ! systemctl is-active --quiet ssh.socket guard-ui.socket guard-ssh.socket && break
      sleep .1
    done
    systemctl is-failed azazel-os-hold.service
    for u in ssh.socket guard-ui.socket guard-ssh.socket; do
      test "$(stamp "$u" ActiveState)" = inactive
    done
    nft list table inet azazel_management_static >/dev/null
    echo OS-GUARD-LOSS-DETECTED-DEPENDENTS-INACTIVE
    systemctl reset-failed azazel-os-hold.service
    systemctl start azazel-os-hold.service
    systemctl is-active azazel-os-hold.service
    nft list table inet azazel_management_boundary >/dev/null
    echo OS-GUARD-PASS-normal ;;
  *guardtest=broken*|*guardtest=tampered*)
    systemctl is-failed azazel-os-hold.service
    test ! -e /run/verified-hold
    test "$probe" = 0
    test "$ui" = 0
    test "$ssh" = 0
    test "$distro" = 0
    test "$provider" = 0
    test -z "$(ss -H -lnt 'sport = :2222')"
    test -z "$(ss -H -lnt 'sport = :22')"
    if grep -q ':20FB ' /proc/net/tcp; then exit 1; fi
    set +x
    journalctl -b -u azazel-os-hold.service --no-pager -o cat >/run/hold.log
    case "$(cat /proc/cmdline)" in
      *guardtest=broken*)
        grep -E '^WG-B1 phase=install error=CalledProcessError ' /run/hold.log
        grep -F 'Error: syntax error' /run/hold.log
        echo OS-GUARD-PASS-broken ;;
      *guardtest=tampered*)
        grep -E '^WG-B1 phase=install error=ValueError ' /run/hold.log
        grep -F 'ValueError: unexpected guard source' /run/hold.log
        echo OS-GUARD-PASS-tampered ;;
    esac ;;
  *) exit 1 ;;
esac
