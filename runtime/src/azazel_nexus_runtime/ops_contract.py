"""What the operator console may ask the operations service to do (ADR-0028).

Shared by `az-ui` (which forwards a logged-in operator's request) and `az-opsd`
(which performs it), so that the two cannot disagree about the verbs, the
units a restart may name, which verbs need a fresh login, or what a result
code means. Standard library only, and nothing here performs anything.

The verbs (ADR-0028 D6, this PR's part):

| Verb | Fresh login (D4) | What it does |
| --- | --- | --- |
| `service.restart` | no | `RestartUnit` of one unit from `RESTARTABLE_UNITS` |
| `ap.details` | no | the access point's SSID and passphrase, for joining |
| `records.recent` | no | the newest operation records (read-only, not itself recorded) |

Network roles and re-commissioning (D6 a, b) are later PRs; they will be the
first verbs with `fresh=True`. The freshness mechanism is here already and is
tested with a test-only verb.

Every result code maps to one plain Japanese sentence that says what to do
next (D7, `RESULT_SENTENCES_JA`). The UI's labels take their wording from
this table; a code the UI receives that is not in it is a defect.
"""

from __future__ import annotations

__all__ = [
    "FRESH_LOGIN_S",
    "GOVERNED_RESTARTABLE_UNITS",
    "OPS_LEDGER",
    "OPS_SOCKET",
    "OPS_SOCKET_DIRECTORY",
    "OPS_STATE_DIRECTORY",
    "RECORD_FIELDS",
    "RECORDS_LIMIT",
    "RESTARTABLE_UNITS",
    "RESULT_SENTENCES_JA",
    "UI_ROUTES",
    "VERBS",
]

#: The socket `azazel-opsd.socket` listens on. systemd creates it
#: `azops:azui 0660` in a `root:azui 0710` directory, so only a process whose
#: primary or supplementary group is `azui` can reach it -- `az-ui`, whose
#: own primary group that is -- and `az-opsd` refuses any peer whose
#: `SO_PEERCRED` uid is not `azui`'s.
OPS_SOCKET_DIRECTORY = "/var/lib/azazel/run/ops"
OPS_SOCKET = f"{OPS_SOCKET_DIRECTORY}/ops.sock"

#: The operations ledger (D5): one hash-chained JSONL file, `azops` only.
OPS_STATE_DIRECTORY = "/var/lib/azazel/state/ops"
OPS_LEDGER = f"{OPS_STATE_DIRECTORY}/ops.jsonl"

#: A login made within this many seconds is fresh (D4: 15 minutes).
FRESH_LOGIN_S = 900

#: Governed loop units (they carry this boot's grant marker condition) that
#: an operator may restart. `az-opsd` refuses a restart of one whose grant
#: marker for this boot is absent, and systemd itself would skip the start
#: (`ConditionPathExists=`) and refuse a masked unit. A marker exists only
#: after this boot's activation pass, which claimed the controller's
#: once-per-boot flag, so the controller start job `Requires=` pulls in is
#: skipped by its own condition: a restart re-runs no pass.
GOVERNED_RESTARTABLE_UNITS = (
    "azazel-edge-intaked.service",
    "azazel-incident-explaind.service",
    "azazel-knowledge-lited.service",
    "azazel-mio-entryd.service",
    "azazel-mio-referenced.service",
)

#: Every unit `service.restart` may name, fixed in code (D3, D6 b). The
#: polkit rule packaging installs lists exactly these (a test compares).
#: Not here, on purpose: the activation controller, the bootstrap auditd and
#: commissiond, the loop audit writer, the watchdog, Edge Core, the gateway
#: and its watches (Edge's own processes and their lifetimes), the probe and
#: its preflight, the UI (restarting it would end the operator's session
#: mid-answer) and the operations service itself.
RESTARTABLE_UNITS = GOVERNED_RESTARTABLE_UNITS + (
    # The operator observers (U2): oneshots, so a restart runs one now.
    "azazel-units-observe.service",
    "azazel-noc-observe.service",
)

#: verb -> needs a fresh login (D4).
VERBS = {
    "service.restart": False,
    "ap.details": False,
    "records.recent": False,
}

#: The console's routes, each one verb (POST). `/api/ops/records` is a GET.
UI_ROUTES = {
    "/api/ops/service-restart": "service.restart",
    "/api/ops/ap-details": "ap.details",
}

#: How many records `records.recent` returns, newest first.
RECORDS_LIMIT = 50

#: The only fields of a ledger event `records.recent` returns.
RECORD_FIELDS = ("at", "event_type", "request_id", "verb", "unit", "result", "exit_status")

#: Result code -> one sentence that tells a non-specialist what to do next.
RESULT_SENTENCES_JA = {
    # Done.
    "restart_requested": "再起動を依頼したので、1分ほど待って状態の画面で動いているか確かめてください。",
    "ap_details_shown": "表示した接続情報は、つなぐ必要のある人にだけ見せてください。",
    "records_read": "最近の操作の記録を表示しています。",
    # Refused before acting: nothing changed.
    "login_again": "安全のため、もう一度ログインしてから同じボタンを押してください。",
    "unit_not_allowed": "このサービスはこの画面からは再起動できないので、管理者に連絡してください。",
    "not_granted": "このサービスは今回の起動で動かす許可が出ていないので、状態の画面で理由を確かめてください。",
    "request_refused": "この操作は受け付けられなかったので、画面を読み込み直してからもう一度押してください。",
    "ledger_unavailable": "操作を記録できないため何もしなかったので、管理者に連絡してください。",
    "ops_unavailable": "操作サービスが動いていないので、管理者に連絡してください。",
    "demo_no_operations": "これは保存した表示の実演なので、操作はできません。",
    # Tried, and the node said no or could not be reached.
    "restart_refused": "システムが再起動を受け付けなかったので、管理者に連絡してください。",
    "bus_unavailable": "サービスの管理に接続できなかったので、少し待ってからもう一度押してください。",
    "ap_not_configured": "アクセスポイントが設定されていないので、先にネットワークの役割を設定してください。",
    "ap_unreadable": "アクセスポイントの設定を読めなかったので、管理者に連絡してください。",
    "ap_no_passphrase": "パスフレーズが保存されていない設定なので、管理者に連絡してください。",
    # Acted, and the record of the result could not be written.
    "done_not_recorded": "操作は実行しましたが記録に失敗したので、管理者に連絡してください。",
}
