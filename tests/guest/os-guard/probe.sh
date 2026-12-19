#!/bin/sh
set -eu
trap 'systemctl --no-block poweroff' EXIT
test "$(ls /sys/class/net)" = lo
case "$(cat /proc/cmdline)" in
  *guardtest=normal*)
    systemctl is-active azazel-os-hold.service guard-probe.service
    test -f /run/verified-hold
    nft list table inet azazel_management_boundary | grep -q drop
    nft list table inet azazel_management_mirror | grep -q drop
    echo OS-GUARD-PASS-normal ;;
  *guardtest=broken*)
    systemctl is-failed azazel-os-hold.service
    test ! -e /run/verified-hold
    test "$(systemctl show guard-probe.service -p ExecMainStartTimestampMonotonic --value)" = 0
    echo OS-GUARD-PASS-broken ;;
  *) exit 1 ;;
esac
