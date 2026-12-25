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
