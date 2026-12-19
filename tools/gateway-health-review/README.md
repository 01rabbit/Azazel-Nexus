# Gateway display review — #652 and #644

Python 3.10+, standard library. In a disposable checkout only, from this directory run
`python3 -B -m unittest -v test_health`.

Feed describe() a complete, ordered synthetic window starting before initial readiness
in a single boot. Never concatenate boots or infer current readiness from a partial
window. READY_OBSERVED represents external evidence only. Initial association and its
deadline belong to the existing watcher. WATCH_LOSS covers event loss and truncation.
First change is a symptom, never a root cause. A withdrawal flag is evidence of an
interruption, not proof of durable audit or its duration.

AP events assume prior signed role attribution and fixed codes. AP_REPEAT_CONFIRMED
means independently established recurrence, not a count of possibly duplicate rows.
AP_SAME_ERROR_SUPPRESSED requires attribution to that same AP error family.
Generic suppression maps to LOG_GAP. Authentication is only a sample, never proof
of radio health or recovery. Historical flags survive missing evidence within the window.

No collector, runtime import, permission check, audit writer, R4/R5 verdict or
recovery action. Never consume this as a source of authority. Text is provisional.

START_DENIED specifically represents an identity refusal (including settle timeout).
WATCH_LOSS is unavailable. Device removal and identity mismatch are terminal even at startup.
BRIDGE_LEFT before readiness represents pending membership until denial or ready.
After readiness the same signal represents immediate withdrawal.
warning_seen records individual AP_WARNING samples, independently of recurrence.
No withdrawal is claimed before ready. Later changes require independent evidence
after the watcher exits. Missing events imply nothing. Samples are historical only.
Never infer recovery from last_wan_sample or last_auth_sample.
