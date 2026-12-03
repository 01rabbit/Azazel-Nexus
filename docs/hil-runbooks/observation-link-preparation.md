# Prepare the Debian 13 observation link

Prepare only the adapter commissioned for the `observation` role. Keep its
cable in the isolated first-light capture segment. A Debian interface can
send IPv6 link-local traffic as soon as Linux raises it, even without a
global address or DHCPv6 configuration. Disable IPv6 on that interface
before raising it. Keep the management link and host-wide IP defaults as
configured.

## Before roles are known

Start with the local console and offline media. Leave both Ethernet
candidates disconnected, or attach each to a separate isolated capture
segment with no uplink. Do not use either candidate for installation
traffic. Set up the segments before applying power. A disconnected
inventory boot is preparation. The later first-light boot capture must
use the actual observation port connected to its isolated recorder with
capture already running.

Use a reviewed Debian preparation image that keeps wired candidates
administratively down during early boot and through userspace until the
operator assigns the roles. Inventory uses read-only device information
and does not require bringing either link up. The unmodified Debian Live start has not been verified for this property.
It may start ifupdown, DHCP or discovery services.

For the verified Debian Live 13.8.0 amd64 Standard ISO, use the
`Live system (amd64)` entry in UEFI GRUB. At the console, press `e` and
append these arguments to the existing `linux` line. Keep the ISO's
kernel, initrd and `boot=live components` settings. Press Ctrl+X to boot.

```text
systemd.mask=networking.service systemd.mask=ifup@.service systemd.mask=systemd-networkd.service systemd.mask=NetworkManager.service systemd.mask=avahi-daemon.service systemd.mask=wpa_supplicant.service
```

The masks apply to this temporary Live boot. Use local ISO media without
adding initramfs network arguments. At the console check for Secure Boot
enabled and inspect each candidate with `ip -details link show` and
`ip -brief address show` before assigning roles. Keep addresses off both
and check the administrative `UP` flag is absent. Check the network
managers are inactive and use the independent capture for the boot-time
TX count. Read TPM2 with `sudo tpm2_getcap -T device:/dev/tpmrm0 pcrs`.
If the tool is absent, install `tpm2-tools` and `libtss2-tcti-device0` from
the Debian-archive-signed offline APT media, using a dedicated list
containing only the local `file:` source. Continue with both links down.
Use a separate capture for each candidate, and record only sanitized
results. The Avahi activation socket can report a failure when its
service is masked.

For a separate Debian Installer run, preseed
`d-i netcfg/enable boolean false` to skip its network configuration and
supply installation materials locally. Recheck the installed image
before its first boot. For a different Live medium, test its full boot
under an independent capture before commissioning.

At the console, inspect the bus and adapter identities without assigning
an address or raising the links. Complete the operator's explicit role
assignment. Configure the dedicated management adapter only after its
identity is established. Apply the observation recipe below to the
adapter that the operator confirmed for observation.

## Match the commissioned adapter

Use the protected commissioning inventory and the actual bus location to
identify the adapter. With the adapter still down, read these values on
the host. Set `observation_if` to the interface name the operator has
already verified.

```sh
udevadm info --query=property --path="/sys/class/net/$observation_if" | grep '^ID_PATH='
sudo ethtool -P "$observation_if"
```

The udev path and the genuine permanent MAC must identify the same single
adapter in the commissioned role. Keep these values local when recording
the procedure. Stop if either is unavailable or the adapter is ambiguous.
Keep `az-observe0` reserved for this adapter.

On an ifupdown installation, confirm that the observation adapter has no
`iface`, `auto` or `allow-hotplug` entry in `/etc/network/interfaces` or
any of its included files, under either the original name or
`az-observe0`. Check that neither the initramfs nor another network manager
will configure or raise the adapter. Leave it out of bridges and bonds.
Keep IPv4 and IPv6 addresses, routes, DHCP clients, supplicants and discovery
daemons off this adapter. If a manager would touch it, establish a verified
per-device unmanaged policy before continuing.

## Keep the setting across device addition

Install the following two files as root. Substitute the matching values
locally, one value per key. The `.link` file must win over any other matching `.link` file.

```ini
# /etc/systemd/network/10-azazel-observation.link
[Match]
Path=<commissioned adapter ID_PATH value>
PermanentMACAddress=<commissioned permanent MAC>

[Link]
NamePolicy=
Name=az-observe0
```

```ini
# /etc/sysctl.d/60-azazel-observation.conf
net.ipv6.conf.az-observe0.disable_ipv6 = 1
```

Debian 13's systemd udev rule for a new network device invokes
`systemd-sysctl` with that device's IPv4 and IPv6 prefixes after link naming.
With the observation adapter unmanaged, it stays down while those settings
apply. Use a fresh boot or reattach the selected device to exercise the
normal device-add path. Leave unrelated adapters connected and configured.
If they share the driver's module, test driver reinitialization by unbinding
and rebinding the selected bus device only.

## Verify before bringing the link up

After boot or any device re-addition, let udev finish. Run the checks as an
operator before setting the link up. Confirm that the runtime name still
resolves to the commissioned permanent MAC and bus path, the named
`.link` file was selected, the interface has no `UP` flag, and it has no
IP addresses or routes.

```sh
sudo udevadm settle
udevadm info --query=property --path=/sys/class/net/az-observe0 |
  grep -E '^(ID_PATH|ID_NET_LINK_FILE)='
sudo ethtool -P az-observe0
sysctl -n net.ipv6.conf.az-observe0.disable_ipv6
ip -details link show dev az-observe0
ip -brief address show dev az-observe0
ip -4 route show table all dev az-observe0
ip -6 route show table all dev az-observe0
```

Check command results before proceeding. The sysctl value must be `1`, both
route lists must be empty, and the address display must contain no
IPv4 or IPv6 addresses. A missing, renamed, configured or mismatched
interface stops the procedure. Return to the role check rather than using
a different interface name.

With independent capture already running on the isolated segment, raise
only the verified link.

```sh
sudo ip link set dev az-observe0 up
```

Observe the same interface after link flap and suspend/resume. Recheck the
pre-up conditions before each link-up following device re-addition. Record
whether the setting persisted automatically before manually retrying any
failed case. The final trials must use the persistent configuration and
ordinary device-add path.

## Measure the result externally

Keep the independent capture active throughout
[first-light stage 5a](../first-light.md#31-送信-0-の安全ゲート段階-5a) and
[SO-10](../service-objectives.md#so-10-field-exercise--hardware-only), including
boot, replug, resume and driver reinitialization. The link must still
receive the isolated test traffic. Distinguish inbound traffic and every
outgoing frame by the capture topology. Use the raw, directional counts
and capture health to judge the result. This setup does not cover firmware
or NIC traffic and cannot substitute for an independent capture. An outgoing
frame, missing capture interval or capture drop leaves the trial failed or
inconclusive. Keep the segment isolated and preserve the result.

## Software rehearsal

On Debian Live 13.8.0 amd64 Standard in QEMU with enforcing OVMF and a
software TPM2, both recorders connected before firmware started. Each
capture ran for approximately 420 seconds through the local console boot
and the check that both candidate links were down, unnumbered and had no
routes. Both counts were zero. A separate positive control produced one
known frame on each captured link. In the same Live session, APT obtained
the TPM tools from the signed local repository, `mokutil` reported
Secure Boot enabled, and `tpm2_getcap` read the SHA-256 PCR bank through
`/dev/tpmrm0`. Both candidate links were still down and unnumbered after
the install and TPM read. The pilot's firmware, TPM and wired adapters
remain to be verified.

An installed Debian 13 guest sent IPv6 multicast listener reports,
neighbour solicitations and router solicitations when the otherwise
unconfigured observation link was brought up. After applying the
per-adapter preparation above, an independent virtual wire recorded zero
outgoing frames over 605.18 seconds. The exercise sent 1,806 inbound
fixtures and included link cycles and a per-device driver rebind.
Controls before and after confirmed that the recorder saw outgoing
frames. The run did not cover the full SO-10 physical stress procedure.
