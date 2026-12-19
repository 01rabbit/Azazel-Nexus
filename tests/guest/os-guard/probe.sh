#!/bin/sh
set -eux
trap 'systemctl --no-block poweroff' EXIT
test "$(ls /sys/class/net)" = lo
stamp() { systemctl show "$1" -p "$2" --value; }
hold=$(stamp azazel-os-hold.service ActiveEnterTimestampMonotonic)
probe=$(stamp guard-probe.service ExecMainStartTimestampMonotonic)
ui=$(stamp guard-ui.socket ActiveEnterTimestampMonotonic)
case "$(cat /proc/cmdline)" in
  *guardtest=normal*)
    systemctl is-active azazel-os-hold.service
    systemctl is-active guard-probe.service
    systemctl is-active guard-ui.socket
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
    echo OS-GUARD-PASS-normal ;;
  *guardtest=broken*)
    systemctl is-failed azazel-os-hold.service
    test ! -e /run/verified-hold
    test "$probe" = 0
    test "$ui" = 0
    if grep -q ':20FB ' /proc/net/tcp; then exit 1; fi
    set +x
    echo OS-GUARD-PASS-broken ;;
  *) exit 1 ;;
esac
