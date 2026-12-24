# Temporary mount veto — review only

Require a successful TARGET-ONLY-PASS test on disposable images before even
considering physical use. The test script is solely for disposable macOS
runners. It never accepts a disk argument. Use a private temporary directory.
The guard reads one volume UUID on stdin and runs in the foreground. It only
refuses mount approval for that UUID. No protection from repair, raw writes,
unrecognized UUIDs or service failure. Never rely on this as a write blocker.

Check the physical USB serial, vendor/product, topology and unique volume UUID
privately at every transition. Stop on ambiguity, changed or extra volumes.
Before normal ejection and again before reconnection require REGISTERED,
a live guard process and no ERROR. Maintain supervision until host return and
safe release. Stop if it exits, ownership changes unexpectedly or a repair
or initialization prompt appears. Never force removal. No dirty-journal tests
on real storage. Never authorize formatting or repair from a prompt.

Require separate owner approval covering normal OS side effects. Observe host
unmounted state, exclusive guest ownership with parent and children read-only
and unmounted, and no host remount on return. Record these separately.
Disk image tests cannot attest real USB handoff.
