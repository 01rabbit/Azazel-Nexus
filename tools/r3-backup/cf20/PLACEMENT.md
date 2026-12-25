# Offline placement review

Only a trusted owner may invoke this program on a physically isolated Mac.
Use a private, immutable root-owned code directory and trusted parents. Review
and pin every source and the compiled guard before elevation. Do not run
privileged Python from a checkout or an operator-writable path. Use isolated
Python with bytecode writing disabled. Never import modules from the data folder.
Keep an independent hardware-bound veto running across every transition.
Stop on monitor death or unexpected disk activity. A DA claim does not block
privileged raw writers. Close unrelated disk utilities and disable sleep.

The private data folder contains identity.pin (operator-owned, 0600, one link),
volume.label (one line), placement.txt and verified.txt plus the completed
combined.img. Match the physical identifiers, size, original label and media
layout against the private inventory. Require independent signature verification
of both the acquisition environment and empty store before accepting the
composition record. Check its four lines against the inventory hash, the
verified whole image SHA-256 and the approved size. Retain the record hash and
the pre-capture inventory separately. Never take the trusted hash from an
unverified image directory.

The two arguments are the mode and the independently retained record hash.
No device names are accepted. Run inspect first. An inspection with a zero
image field only tests custody. It cannot authorize place. Before place,
repeat inspect on the final record. The owner types the separately verified
record hash at the terminal. Only place opens a raw writable descriptor.
It will overwrite the selected USB device in its entirety. Do not interrupt
a transfer, remove media, change ports or stop either monitor.
Any failure invalidates the session. A partial write requires quarantine.
No automatic retry, repair or mount is permitted.

PROVISIONAL indicates completion of an in-session reread. Keep the independent
veto active. Record the original registry entry privately as previous.entry,
eject safely under supervision, reconnect at the same port, confirm no mounts
and require confirm in a fresh session. A matching full uncached read is only
one gate. Independently verify the new GPT and both filesystems under MEDIA.md
before boot. Never apply the old HFS selection rule to the new layout.

## Interrupted placement

Use a regular volume.label owned by the invoking user, mode 0600 and
link count one. If USB re-enumerates or any write, flush or readback fails,
consider the entire medium incomplete. Keep the independent guard active.
Do not mount, repair, boot or resume at an offset. Record the last stage
privately. Wait for all I/O to stop and arrange a supervised safe removal.
On reconnection independently check the same physical identity and inspect
the current layout read-only. A partial GPT may no longer match the initial
HFS checks. In that case quarantine it for a separately reviewed recovery
plan. Never bypass selection checks or reset the layout automatically.
Only if all original preconditions still hold, repeat inspection with a new
claim and verified image and start from byte zero. Repeat full cold readback.

## PT-1 exception for a completed write with failed flush

Only after independent review of the exact failure after the full write,
prior fsync success, continuous custody and verified original placement pin:
use audit on the unmounted GPT device. This opens read-only, hashes the
whole device uncached and writes nothing. AUDIT-MATCH is not PROVISIONAL
and does not establish flush success. Record its entry as previous.entry
privately. Keep the independent veto active, eject safely under supervision,
physically power-cycle the device and reconnect at the same port. Require
confirm with the same independent pin and a new entry, then independent
GPT and filesystem checks before use. Any mismatch or failure means
quarantine. Never retry place against GPT. This exception cannot be used
to report the corrected writer tested on real hardware.
