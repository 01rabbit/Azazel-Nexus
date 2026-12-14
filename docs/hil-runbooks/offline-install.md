# Offline install bundle — install on target hardware through the systemd stage

## 概要（日本語）

[#346](https://github.com/01rabbit/Azazel-Nexus/pull/346) のオフライン install bundle を、
対象実機（Debian 13 x86_64、ネットワーク無し）で root により導入し、`install.sh` の
systemd 段（daemon-reload、運用 unit の mask、活性化コントローラの enable）まで通す手順。
あわせて、非 root での導入が拒否されること、Edge の pin
（packaging/offline/edge-artifact.sha256）が無い checkout では Edge slot が拒否される
ことを確かめる。

**bundle は署名されていない**（報告は常に `bundle_authenticated: false`）。recheck は
展開後の書き換え（TOCTOU）を防ぐだけで、**root での導入は bundle に入ったコード
（自前の wheel 2 つと install.sh など）を実行する**。媒体の管理だけが攻撃者との間に
ある。VM・コンテナの結果は証跡にならない。ゲートの状態は変えない。

Status: **not run; hardware-unverified**. Owner: [#346](https://github.com/01rabbit/Azazel-Nexus/pull/346)
(merged software); related gate [HG-01](hg-01.md) (#115 pilot, #4 campaign).

Use the [campaign](../hil-campaign.md), the [evidence rules](../hil-evidence-records.md),
the [offline install bundle contract](../debian-live-install.md#offline-install-bundle)
and [HG-01](hg-01.md). Where this runbook and the code disagree, the code wins:
`tests/unit/test_runbook_references.py` and
`tests/unit/test_hil_runbook_merged_features.py` check what is named here.

## 0. Scope and what exists already

| Evidence class | What exists for #346 | What it does not show |
| --- | --- | --- |
| mock | `tests/unit/test_offline_install_bundle.py`: every refusal, the caps, the lock check, recheck, the Edge pin gate | a real interpreter ABI or systemd |
| real process | the same tests build and extract real archives | — |
| Linux service integration | [container evidence](../evidence/offline-install-container-2026-10-28.json): `--network none`, x86_64 under Rosetta emulation, `install.sh` with `--without-service-manager` — the systemd stage did **not** run | the target ABI, systemd, real accounts; it is not hardware evidence |
| target hardware | **none** — this runbook | — |

**Before you start, accept what root runs.** Until bundle signing exists,
installing as root executes bundle-supplied code: the two Nexus wheels
(pinned by version only), `install.sh` and the tools it runs all come from the
bundle. Build the bundle yourself from a reviewed checkout (§1), keep custody
of the medium from build host to DUT, and treat a bundle of unknown custody as
untrusted: do not install it.

## 1. Build the bundle (separate x86_64 build host, online)

The build host is Debian 13, x86_64, Debian's CPython 3.13 with `python3-dev`,
a C compiler and `git` (the pinned Fabric wheel is rebuilt from its tagged
commit and must reproduce the locked hash; ADR-0004), from a clean reviewed
checkout at the commit under test.
It is not the DUT. As an ordinary user with umask 022 and a 0755 output
directory:

```sh
python3 tools/build_wheelhouse.py --output /path/to/wheelhouse
python3 tools/build_offline_bundle.py --output /path/to/azazel-nexus-offline.tar.gz --wheelhouse /path/to/wheelhouse
sha256sum /path/to/azazel-nexus-offline.tar.gz
```

The wheelhouse build refuses any architecture or interpreter other than
x86_64 CPython 3.13 (target `debian-13-x86_64-cp313`, the default). The
aarch64 lab target of [ADR-0005](../adr/0005-arm-lab-offline-target.md) is
never used for this runbook. Keep the bundle's
sha256 in the protected record only; it identifies the bundle you will carry,
it does not authenticate it.

For §3.2 only, build a **second** bundle that carries an Edge slot. The build
itself verifies the slot against the checkout's Edge pin, so this needs a
**throwaway copy** of the checkout with a rehearsal-only pin file added
(packaging/offline/edge-artifact.sha256 holding one `<sha256>  <name>` line
for the real Edge artifact, two spaces). Never commit, push or carry that
pin back into the reviewed checkout: pinning a released Edge artifact is an
owner decision. Delete the throwaway copy afterwards.

```sh
python3 tools/build_offline_bundle.py --output /path/to/azazel-nexus-offline-edge.tar.gz --wheelhouse /path/to/wheelhouse --edge-package /path/to/edge-package --edge-source 'Azazel-Edge packager, commit and build host noted in the record'
```

`/path/to/edge-package` holds exactly `azazel-edge-core-0.1.0-x86_64.manifest.json`
and `azazel-edge-core-0.1.0-x86_64.tar.gz` from Azazel-Edge's packager, as in
[HG-07](hg-07.md) step 1.

## 2. The DUT before installation

1. Start from the approved clean target image (Debian 13, x86_64, systemd as
   PID 1) with Debian's `python3` and `python3-venv` already present (the
   bundle does not carry an interpreter), no network, local console, and the
   [HG-01](hg-01.md) independent capture running on every attached link.
2. Place a reviewed checkout of the same commit on the DUT, root-owned and not
   group/other-writable; the verifier is run from it, never from the bundle.
   Copy the bundle from the custody medium and compare its sha256 with the
   build host's.
3. `install -d -m 0755 /var/lib/azazel-offline /opt/azazel-nexus` as root:
   the parents of `--into` and `--venv` must exist, be root-owned and not
   group/other-writable. `/var/lib/azazel-offline/bundle` and
   `/opt/azazel-nexus/venv` must not exist.

`CHECKOUT` below is the reviewed checkout's absolute path.

### Verify the First Light forward delivery

The owner’s 2026-12-05 decision for the First Light terminal authorizes a forward
scope of the amd64 Nexus install bundle with issuer-signed Gateway Edge,
its accompanying Edge notice wrapper, and the necessary separately transferred
Debian prerequisite volume. The operator obtains the Debian Live ISO directly
from Debian. Gadget, Pi, Zero, Knowledge and model materials are outside this
terminal delivery. The series audit of existing public releases, source and
derived assets remains in force. [First Light audit](https://github.com/01rabbit/Azazel/issues/83) ·
[Gateway scope](https://github.com/01rabbit/Azazel-Nexus/issues/511)

The selected Edge producer is the Azazel-Edge `main` commit that merged
[Azazel-Edge#663](https://github.com/01rabbit/Azazel-Edge/pull/663)
(Edge Core 0.2.3, which carries the gateway EVE rotation of
[Azazel-Edge#662](https://github.com/01rabbit/Azazel-Edge/pull/662) on top of
[Azazel-Edge#632](https://github.com/01rabbit/Azazel-Edge/pull/632) and
[Azazel-Edge#634](https://github.com/01rabbit/Azazel-Edge/pull/634)):
`f30a2ee511e7775372516ee16a4140bbc53a1ca3`.
Its amd64 Gateway payload SHA-256 is
`adef78e14f6dd431ba87846a63ec5cdc58b05a9059547491c67e3a0b47381b5b`
and its release wrapper SHA-256 is
`e9846059ce0efa02c202e2ef17db5493299440d413c451ce35a97138f1ec6a1d`.
When staging the Edge slot, copy the [authorized detached signature](../../packaging/offline/edge-gateway-cf20.manifest.json.sig)
next to the original manifest under the name
`azazel-edge-core-0.2.3-x86_64.manifest.json.sig`. The signature SHA-256 is
`5302f2afcc317328effef1aac08dfe74ae03adb2c76d8624ebdc870a68197b24`.
The 0.2.0 candidate (producer `01bd24e6a64287efe76e2fe10723243efd422e65`,
payload `79dd1eb07ec71ad1f731cad62f33209e66bc235ae50666ae1b3c8bedc4e8189c`),
the 0.2.1 candidate (producer `96b4d8c9bc919aed9f048b5c5d0266c6b4625e0e`,
payload `3533b664ddcac09c0fb25c35a871ea5ab78bbd65b38b5047f267c6087971c3b9`)
and the 0.2.2 candidate (producer `a976d49fb196456167fac7096263f9b82c940101`,
payload `f763b5ac4dd6bb2b9fa5c8a7ff4310c2bb9060f242c517193455344a3205fa54`)
are superseded and no longer recognized by this checkout.
Verify the approved `azazel-edge-release` issuer and Ed25519 public key through
the owner's approval when provisioning the protected issuer configuration.
The verifier requires the configured anchor to match that approval and
applies the configured revocation state and rollback floor.
[Owner issuer approval](https://github.com/01rabbit/Azazel-Edge/issues/424#issuecomment-7432992339)

The signed Edge payload and complete nomination are still required.
The owner records a `azazel-nexus/cf20-forward-delivery/v1` JSON nomination
with the following fields. Keep this JSON outside the payload directory.
Obtain its exact SHA-256 independently from the owner. A hash stored on the
delivery medium cannot establish the owner's choice.

| Field | Required value |
| --- | --- |
| `schema` | `azazel-nexus/cf20-forward-delivery/v1` |
| `target` | `debian-13-x86_64-cp313` |
| `nexus_revision`, `edge_revision` | Full reviewed Git commits of both producers |
| `debian_profile` | `debian-uefi-amd64` or `debian-wifi-amd64`, as nominated for the actual topology |
| `nexus_wheels` | Object mapping `azazel-nexus` and `azazel-nexus-runtime` to their exact reviewed wheel SHA-256 values |
| `files` | Object with exactly `nexus`, `edge_notices`, `debian` and `debian_receipt` keys |

Each file record contains only `name` (the flat filename) and `sha256` (the
lowercase archive or receipt digest). The `debian_receipt` is the independently
reviewed amd64 recipient source and notice evidence for the selected exact
volume. It binds the expected and observed binary volume digests and size,
names the topology profile and exact media filename, and records source files
and a complete package notice summary, including any Built-Using source. The
verifier checks the pinned exact recipient receipt and independently reviewed
Edge notice wrapper before accepting their identities. Replacing these inputs
requires new reviewed evidence and verifier pins.
Place exactly the four nominated regular files in the delivery directory.
Keep the Debian ISO separate and acquire it through Debian's documented process.

Run the operator-side verifier from the exact **clean reviewed Nexus checkout**
that built the nominated bundle, with its reviewed Gateway Edge digest pin and
the independently provisioned, protected Edge issuer trust configuration:

```sh
python3 -B tools/verify_cf20_delivery.py \
  "$DELIVERY_DIR" "$OWNER_NOMINATION" "$TRUSTED_NOMINATION_SHA256"
```

The verifier uses the offline extractor and lock checker and compares all source
entries to the reviewed checkout. The Nexus bundle must have only its Gateway
Edge slot populated. The existing Edge verification must authenticate the
detached signature against configured issuer trust and accept the reviewed
package digest. The companion wrapper and its notice index must match the same
archived payload. The unsigned Nexus preview with all empty slots is refused.
The owner's out-of-band digest pins the enclosing Nexus bundle. The existing
offline bundle format does not authenticate a Nexus archive signature.

A refusal exits 2. Success records scope and byte checks only. It cannot
establish publication rights, complete the series software gate, replace
Debian's signed archive checks below, or authorize a physical trial. Verify
the same nominated bytes again after transfer and before use. Keep all
[preparation and physical gates](../first-light-preparation.md) in force.

### Gateway prerequisites from offline Debian media

Use the separately transferred Debian 13 amd64 gateway prerequisite media
whose outer SHA-256 was supplied by the release custodian. It carries Debian's
unchanged signed `InRelease`, amd64 index, package pool and dependencies.
The Nexus wheel bundle and its manifest remain separate.

Use the local console on the clean isolated gateway. Before installing these
packages, persistently mask the Debian `hostapd.service`,
`hostapd@.service`, `suricata.service` and `nftables.service` units so their
package maintainer scripts cannot start the corresponding default services.
Use the `dnsmasq-base` package, which supplies the executable without a
default daemon service. Keep WAN isolated and the recovery console available.

Verify the transferred archive digest, extract as root with
`tar --no-same-owner -xf gateway-prereqs-debian13-amd64.tar -C /opt/azn-gateway-debian`
into a root-owned directory and use a dedicated APT source file:

```text
deb [arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.pgp] file:/opt/azn-gateway-debian/repo trixie main
```

With the reviewed Debian archive keyring installed, restrict both the index
update and package install to that source. The following assumes the source
above is saved in `/etc/apt/azazel-gateway.list` and runs as root.

```sh
install -d -m 0755 /var/lib/apt/azazel-gateway-lists
apt_gateway() {
    apt-get -o Dir::Etc::sourcelist=/etc/apt/azazel-gateway.list \
        -o Dir::Etc::sourceparts=- \
        -o Dir::State::lists=/var/lib/apt/azazel-gateway-lists \
        -o Acquire::Languages=none "$@"
}
apt_gateway update
apt_gateway -s --no-install-recommends install dnsmasq-base hostapd iproute2 iw nftables suricata
apt_gateway --no-install-recommends install dnsmasq-base hostapd iproute2 iw nftables suricata
```

For a wireless WAN, use the `gateway-prereqs-debian13-amd64-wifi.tar` media
revision. It also includes `wpasupplicant` and its dependencies. Mask the
distribution's `wpa_supplicant.service`, `wpa_supplicant@.service`,
`wpa_supplicant-nl80211@.service`, and `wpa_supplicant-wired@.service` before
installing `wpasupplicant` from the same signed source. Configure the reviewed
station only as part of the isolated gateway topology. The live topology
check requires station mode for a wireless WAN and AP mode for the protected
wireless interface.

Check that the daemon units are still masked and inactive. Keep them masked
until the isolated topology and its ingress rules have been reviewed. Use
`--installer-option=--gateway` with `offline_bundle.py install --run-installer`
to verify the native packages and binaries before staging Nexus wrappers or
units. For an already verified extraction, pass `--gateway` to
`packaging/install.sh`. The installed `hil-preflight --gateway` rechecks the
same prerequisites. Proceed with the [gateway transit runbook](gateway-transit.md).

## 3. Install refusals

### 3.1 Not as root

As an ordinary account:

```sh
python3 -I CHECKOUT/tools/offline_bundle.py install --bundle /path/to/azazel-nexus-offline.tar.gz --into /var/lib/azazel-offline/bundle --venv /opt/azazel-nexus/venv --python /usr/bin/python3 --run-installer
echo "exit=$?"
```

Expect exit `2`, nothing on standard output, and on standard error a JSON
object with `"bundle_authenticated": false` and the refusal
"install runs as root, so the extracted tree, the venv and everything
install.sh later runs are root-owned and no unprivileged account can change
them in between". Nothing may be created under `/var/lib/azazel-offline` or
`/opt/azazel-nexus`.

### 3.2 Edge slot with no reviewed pin

The reviewed checkout ships no Edge pin. As root, verify the Edge-carrying
bundle of §1 against it:

```sh
sudo python3 -I CHECKOUT/tools/offline_bundle.py verify --bundle /path/to/azazel-nexus-offline-edge.tar.gz --into /var/lib/azazel-offline/edge-check
echo "exit=$?"
```

Expect exit `2` and the refusal "the reviewed checkout pins no Edge artifact
(packaging/offline/edge-artifact.sha256); an Edge slot is refused before it is
parsed", with `"bundle_authenticated": false`, and
`/var/lib/azazel-offline/edge-check` absent afterwards. An Edge slot accepted
by the reviewed checkout is a failure. Do not add a pin to the DUT's checkout
to make it pass.

## 4. Install through the systemd stage

As root, from the reviewed checkout, with the capture of §2 running:

```sh
sudo sh -c 'umask 022; python3 -I CHECKOUT/tools/offline_bundle.py install --bundle /path/to/azazel-nexus-offline.tar.gz --into /var/lib/azazel-offline/bundle --venv /opt/azazel-nexus/venv --python /usr/bin/python3 --run-installer > /root/offline-install-report.json'
echo "exit=$?"
sudo /opt/azazel-nexus/venv/bin/python -I -c 'import json; r = json.load(open("/root/offline-install-report.json")); print(r["schema"], r["bundle_authenticated"], r["signature"]["present"], r["install"]["pip_check"], r["install"]["imports"], r["recheck"]["recheck"], r["installer"]["exit"], [k for k, v in r["slots"].items() if v["state"] != "empty"]); t = r["installer"]["stdout_tail"]; print("installed" if "Azazel-Nexus installed. Operational units are masked." in t else "NOT INSTALLED", "stage-skipped" if any(l.startswith("SERVICE-MANAGER STAGE NOT EXECUTED") for l in t) else "stage-ran", repr(t[-1:]))'
```

Pass for this step needs, all of:

- exit `0`; the report's `schema` `azazel-nexus-offline-bundle-report@1`,
  `bundle_authenticated` false, `signature.present` false, `pip_check`
  `pass`, `imports` `pass`, `recheck` `pass`, installer `exit` 0, no filled
  slot;
- the interpreter probe passed (a mismatch refuses with
  `'x86_64 cpython 3 13'` in the message; that is a failed target ABI, not a
  skipped step);
- the installer's closing output (the report keeps the last lines of its
  standard output as `stdout_tail`): it contains
  `Azazel-Nexus installed. Operational units are masked.`, which `install.sh`
  prints after the systemd stage and follows it with two more lines, the
  last being `admitted until the required admission and health evidence is available.`;
  the script prints `installed`, `stage-ran` and that last line. **No** line
  `SERVICE-MANAGER STAGE NOT EXECUTED: no unit was masked or enabled.` may
  appear (`stage-skipped`): it means the systemd stage did not run, which
  fails this runbook.

Then read the systemd state the stage left:

```sh
systemctl --version | head -n 1
systemctl list-unit-files 'azazel-*'
for u in $(systemctl list-unit-files 'azazel-*' --no-legend | awk '{print $1}'); do printf '%s %s %s\n' "$u" "$(systemctl is-enabled "$u" 2>&1)" "$(systemctl is-active "$u" 2>&1)"; done
stat -c '%U %a' /opt/azazel-nexus/venv
```

Expect every governed operational unit masked and inactive. The installer
masks `azazel-commissiond.service`, `azazel-auditd.service` and
`azazel-watchdog.service` persistently (`masked`), and enables and masks for
this boot only (`masked-runtime`, [ADR-0025](../adr/0025-granted-units-start-after-withholding-boot.md))
the grantable `azazel-auditd-loop.service`, `azazel-edge-core.service`,
`azazel-edge-gateway.service`,
`azazel-edge-probed.service`, `azazel-incident-explaind.service`,
`azazel-edge-intaked.service`,
`azazel-mio-entryd.service`, `azazel-mio-referenced.service`,
`azazel-knowledge-lited.service`, M.I.O. advice's `azazel-mio-advised.service`
(ADR-0030), and the Edge-directed decoy's
`azazel-decoy-shape.service`, `azazel-decoy.service`,
`azazel-wan-suricata.service` and `azazel-decoy-evidence.service`
([ADR-0029](../adr/0029-edge-directed-decoy.md); they start only when the
lease names them). Of the rest, only
`azazel-activated.service` and `azazel-edge-probe-preflight.service` read
`enabled`. Cross-check the masked set against the installed
`packaging/install.sh` from the bundle, not against this list alone. The venv
must read `root 755`. Continue with [HG-01](hg-01.md) steps 3–6 (the
`az-hil-capture hg-01` acquisition, a reboot without activation, the capture
correlation); this runbook's install is HG-01's installation step done from
the bundle.

`tools/e2e.py` always reports its "units masked and disabled" stage as not
executed, also on a host with systemd; it is not a substitute for the reads
above.

## 5. Failure handling

If any refusal occurs before `install.sh`, the extracted tree and the venv
are removed: record the refusal and stop. If `install.sh` exits non-zero, the
tree and venv are kept for inspection and the host may be partly changed:
stop, keep the DUT isolated, and recover by re-imaging, not by repairing the
install. An unexpectedly active or unmasked unit fails the run as in
[HG-01](hg-01.md); remediation never turns the original install into a pass.

## 6. Record

Retain in the protected HIL archive, never in Git, an issue or a PR: the
reviewed commit, the build host class (Debian release, Python, architecture),
the bundle's custody chain, the refusals of §3 (exit status and fixed
refusal text), the report fields of §4 named above, the installer's last
line, the systemd version and the per-unit enabled/active states, and the
HG-01 capture results. Keep the bundle sha256 and the full report only inside
the protected record. Never record the rehearsal-only Edge pin, any digest
outside the protected record, boot ids, addresses, MACs or interface names.

The outcome is `passed`, `failed` or `not-run` in the
[vocabulary](../hil-evidence-records.md). A pass is the target-ABI and
systemd-stage confirmation the
[offline bundle table](../debian-live-install.md#offline-install-bundle)
says is missing. It does not sign the bundle, does not pin an Edge artifact,
admits nothing carried in a slot, and closes HG-01 only through HG-01's own
record and validator.
