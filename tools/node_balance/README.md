# Node balance (proto branch only)

These are memory ceilings, the kill order under memory pressure and CPU
shares for the services this branch adds, and for the model host. They are
systemd drop-ins. The product's own units are rendered by Nexus
(`runtime/src/azazel_nexus_runtime/hardening.py`) and are not touched here.

| Service | MemoryHigh / Max | OOMScoreAdjust | CPUWeight | Why |
|---|---|---|---|---|
| azazel-edge-enforce | 192M / 256M | -500 | 300 | the arbiter's enforcing core; last to go |
| azazel-wan-suricata | 384M / 512M | 100 | 100 | detection that feeds Edge |
| azazel-field-console | 192M / 256M | 200 | 80 | the operator's screen; restarted if it dies |
| azazel-lure-decoy | (unit: 64M) | 300 | 30 | the decoy |
| azazel-mio-advise-watch | (unit: 256M) | 300 | 40 | advice |
| ollama | 3G / 3.5G, swap 1G | 500 | 40, nice 5 | welcome, not vital: first to give way; one model loaded, unloaded after 5 min idle |

The journal is capped at 512 MiB on disk. Printing (cups) is disabled on
the pilot node. The 持続 screen shows each service's memory against its
ceiling and the restart count. It also restarts the services in this table
on request. Governed product units are shown and never restarted from there.

Install: `sudo sh tools/node_balance/install.sh`, then restart the listed
services.
