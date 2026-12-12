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
| `net.state` | no | the network devices, their roles now and a pending apply (read-only, not recorded) |
| `net.plan` | no | the operator's roles, validated, and what applying them would change (changes nothing, not recorded) |
| `net.apply` | yes | apply that plan, and undo it after `NET_ROLLBACK_S` unless confirmed |
| `net.confirm` | yes | keep the pending apply |
| `net.rollback` | no | undo the pending apply now |
| `bw.state` | no | the LAN's devices, their roles and the roles' ceilings (read-only, not recorded) |
| `bw.set` | no | change role ceilings, a device's name and role, or pause the limits, and apply |

| `recommission.state` | no | the re-commissioning run, what the console changed since the last one (read-only, not recorded) |
| `recommission.start` | yes | start a run (`full` or `renew`) and its first stage |
| `recommission.next` | yes | the current stage; a signature stage takes the pasted signature and the payload SHA-256 the operator saw |
| `recommission.payload` | no | the payload waiting for a signature, for the operator to sign off the node |
| `recommission.cancel` | no | call the run off before the activation approval is replaced |
| `mio.settings.state` | no | the model pins, the operator's M.I.O. settings and what the advice unit will use (read-only, not recorded) |
| `mio.settings.set` | no | write the operator's M.I.O. settings: route `local` or `none`, and the pinned models to try in order |

Undoing is never behind a fresh login: it is the safe direction, and the
automatic revert does it anyway. Re-commissioning (D6 b, `ops_recommission`)
sends every root step to the helper of ADR-0031 (accepted 2026-12-12), a
fixed root oneshot `az-opsd` starts through systemd; a node without it
refuses a start and nothing changes. Bandwidth (D6 d, D8)
needs the session only (D4): it is standing configuration an operator sets,
applied by `ops_bandwidth` on the protected LAN's bridge only, and undone by
setting the earlier value again or pausing.

M.I.O. settings (D6 c, unblocked by ADR-0030, `ops_mio`) only narrow the
root-owned model pins: the settings file holds a route and model names, never
a digest, and no route outside `local` and `none`.

Every result code maps to one plain Japanese sentence that says what to do
next (D7, `RESULT_SENTENCES_JA`). The UI's labels take their wording from
this table; a code the UI receives that is not in it is a defect.
"""

from __future__ import annotations

__all__ = [
    "BW_DEFAULT_ROLES",
    "BW_MAX_KBIT",
    "BW_MIN_KBIT",
    "BW_NOTES_JA",
    "BW_RECONCILE_S",
    "BW_ROLE_LABELS_JA",
    "FRESH_LOGIN_S",
    "GOVERNED_RESTARTABLE_UNITS",
    "NET_NOTES_JA",
    "NET_ROLLBACK_S",
    "OPS_LEDGER",
    "OPS_SOCKET",
    "OPS_SOCKET_DIRECTORY",
    "OPS_STATE_DIRECTORY",
    "RECORD_FIELDS",
    "RECOMMISSION_STAGES_JA",
    "RECORDS_LIMIT",
    "RESTARTABLE_UNITS",
    "RESULT_SENTENCES_JA",
    "UI_GET_ROUTES",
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

#: An applied network role assignment that is not confirmed within this many
#: seconds is undone (D6 a). The field console prototype's value: long
#: enough to walk to the protected LAN or the uplink and check a connection,
#: short enough that a change which cut the operator off comes back soon.
NET_ROLLBACK_S = 180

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
    "net.state": False,
    "net.plan": False,
    "net.apply": True,
    "net.confirm": True,
    "net.rollback": False,
    "bw.state": False,
    "bw.set": False,
    "recommission.state": False,
    "recommission.start": True,
    "recommission.next": True,
    "recommission.payload": False,
    "recommission.cancel": False,
    "mio.settings.state": False,
    "mio.settings.set": False,
}

#: The console's routes, each one verb (POST).
UI_ROUTES = {
    "/api/ops/service-restart": "service.restart",
    "/api/ops/ap-details": "ap.details",
    "/api/ops/net-plan": "net.plan",
    "/api/ops/net-apply": "net.apply",
    "/api/ops/net-confirm": "net.confirm",
    "/api/ops/net-rollback": "net.rollback",
    "/api/ops/bw-set": "bw.set",
    "/api/ops/recommission-start": "recommission.start",
    "/api/ops/recommission-next": "recommission.next",
    "/api/ops/recommission-payload": "recommission.payload",
    "/api/ops/recommission-cancel": "recommission.cancel",
    "/api/ops/mio-settings-set": "mio.settings.set",
}

#: The console's read-only routes (GET), each one verb with no arguments.
UI_GET_ROUTES = {
    "/api/ops/records": "records.recent",
    "/api/ops/net-state": "net.state",
    "/api/ops/bw-state": "bw.state",
    "/api/ops/recommission-state": "recommission.state",
    "/api/ops/mio-settings": "mio.settings.state",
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
    # Network roles (D6 a).
    "net_state_read": "ネットワークの機器と今の役割を表示しています。",
    "net_plan_ready": "変わる内容を確かめて、よければ「反映」を押してください。",
    "net_plan_blocked": "このままでは反映できないので、表示された点を直してからもう一度確かめてください。",
    "net_plan_changed": "確かめたあとで機器の状態が変わったので、もう一度確かめてから反映してください。",
    "net_pending": "前の変更がまだ確定していないので、先に「確定」か「元に戻す」を押してください。",
    "net_tools_unavailable": "ネットワークの状態を読めなかったので、管理者に連絡してください。",
    "net_not_saved": "元に戻すための情報を保存できず何も変えなかったので、管理者に連絡してください。",
    "net_applied": "反映したので、通信を確かめて3分以内に「確定」を押してください（押さなければ自動で元に戻ります）。",
    "net_apply_failed": "反映の途中で失敗して元の割り当てに戻したので、管理者に連絡してください。",
    "net_apply_failed_unrestored": "反映に失敗し元にも戻せなかったので、すぐに管理者に連絡してください。",
    "net_confirmed": "確定しましたが、装置を再起動すると前の割り当てに戻るので、再起動のあとはもう一度設定してください。",
    "net_confirm_too_late": "確定が間に合わず元の割り当てに戻したので、もう一度確かめてから反映してください。",
    "net_nothing_pending": "確定や取り消しを待っている変更はありません。",
    "net_rolled_back": "元の割り当てに戻したので、状態の画面で通信を確かめてください。",
    "net_rollback_failed": "元の割り当てに戻せなかったので、すぐに管理者に連絡してください。",
    "net_reverted_by_reboot": "装置の再起動で、確定していなかった変更は元の割り当てに戻りました。",
    # Bandwidth (D6 d, D8).
    "bw_state_read": "端末と、役割ごとの帯域の上限を表示しています。",
    "bw_saved": "保存して反映したので、端末の通信を確かめてください（戻すには前の値を選んでもう一度反映します）。",
    "bw_paused": "帯域の上限をすべて止めたので、再開するときは「上限を再開」を押してください。",
    "bw_resumed": "帯域の上限を再開したので、端末の通信を確かめてください。",
    "bw_saved_partly": "下りの上限はかけましたが上りはかけられなかったので、表示された理由を確かめてください。",
    "bw_saved_not_applied": "設定は保存しましたが今はかけられないので、表示された理由を確かめてください。",
    "bw_device_unknown": "その端末が見つからないので、画面を読み込み直してからもう一度押してください。",
    "bw_unavailable": "帯域の設定を読み書きできなかったので、管理者に連絡してください。",
    "bw_reapplied": "端末のアドレスの変化に合わせて、帯域の上限をかけ直しました。",
    "bw_reapply_failed": "帯域の上限をかけ直せなかったので、管理者に連絡してください。",
    # Re-commissioning (D6 b, ADR-0031 accepted 2026-12-12).
    "recommission_state_read": "組み直しの状態を表示しています。",
    "recommission_helper_absent": "この装置には組み直しの処理を実行する仕組みが入っておらず何も変えなかったので、管理者に連絡してください。",
    "recommission_running": "組み直しはすでに進んでいるので、下に表示された段の「進める」を押してください。",
    "recommission_no_roles": "この画面で確定したネットワークの役割がないので、先に役割を反映して確定してください。",
    "recommission_sign_needed": "署名用のデータを保存して管理用の端末で署名し、できた署名をここに貼って「進める」を押してください。",
    "recommission_stage_done": "この段が終わったので、次の段の「進める」を押してください。",
    "recommission_stage_changed": "画面の表示が古くなっていたので、読み込み直してからもう一度押してください。",
    "recommission_signature_missing": "署名が貼られていないので、管理用の端末で作った署名を貼ってから押してください。",
    "recommission_payload_changed": "署名したデータが今のものと違うので、データを保存し直して署名し直してください。",
    "recommission_signature_refused": "署名を確かめられず何も変えなかったので、登録済みの鍵で今のデータに署名し直してください。",
    "recommission_step_failed": "この段の処理が失敗したので、少し待ってからもう一度押し、また失敗したら管理者に連絡してください。",
    "recommission_step_started": "この段の処理を始めたので、終わるまでこの画面のまま待ってください（数分かかることがあります）。",
    "recommission_step_running": "この段の処理がまだ終わっていないので、終わるまで待ってから押してください。",
    "recommission_reboot_soon": "装置をまもなく再起動します（再起動のあとログインし直すと、この画面が続きから進みます）。",
    "recommission_reboot_requested": "装置の再起動を始めました（再起動のあとログインし直すと、この画面が続きから進みます）。",
    "recommission_reboot_by_hand": "装置を再起動してください（再起動のあとログインし直すと、この画面が続きから進みます）。",
    "recommission_pass_running": "起動時の承認処理がまだ終わっていないので、1分ほど待ってからもう一度押してください。",
    "recommission_boot_unknown": "装置の起動の識別を読めなかったので、管理者に連絡してください。",
    "recommission_done": "組み直しが終わったので、状態の画面で観測が動いているか確かめてください。",
    "recommission_done_withheld": "組み直しは終わりましたが起動時に止められたサービスがあるので、状態の画面で理由を確かめてください。",
    "recommission_nothing_to_sign": "いま署名するデータはないので、画面を読み込み直してください。",
    "recommission_payload_ready": "署名用のデータを保存したので、管理用の端末で署名してください。",
    "recommission_payload_too_large": "署名用のデータが大きすぎて画面から渡せないので、管理者に連絡してください。",
    "recommission_payload_unavailable": "署名用のデータを読めなかったので、管理者に連絡してください。",
    "recommission_cancelled": "組み直しを取りやめたので、必要になったらもう一度「組み直す」を押してください。",
    "recommission_cannot_cancel": "承認を入れ替えたあとは取りやめられないので、最後の段まで進めてください。",
    "recommission_cancel_failed": "取りやめの途中で失敗したので、すぐに管理者に連絡してください。",
    "recommission_not_running": "進めている組み直しはないので、画面を読み込み直してください。",
    "recommission_state_unreadable": "組み直しの記録を読めないので、管理者に連絡してください。",
    "recommission_not_saved": "組み直しの状態を保存できず何も変えなかったので、管理者に連絡してください。",
    # M.I.O. settings (D6 c, ADR-0030).
    "mio_settings_read": "助言に使うモデルの今の設定を表示しています。",
    "mio_settings_saved": "反映したので、次のインシデントの助言からこの設定を使います（戻すときは前の設定を選んでもう一度反映してください）。",
    "mio_external_not_available": "外部のモデルは使う許可の仕組みができるまで選べないので、端末内モデルかモデルなしを選んでください。",
    "mio_no_pins": "使ってよいモデルの一覧（ピンのファイル）が置かれていないので、端末内モデルを使うには管理者に配置を頼んでください。",
    "mio_pins_refused": "使ってよいモデルの一覧（ピンのファイル）を読めないので、管理者に確かめてもらってください。",
    "mio_model_not_pinned": "選んだモデルは使ってよいモデルの一覧にないので、画面を読み込み直して一覧にあるモデルから選んでください。",
    "mio_settings_not_saved": "設定を保存できず何も変えなかったので、管理者に連絡してください。",
}

#: Bandwidth (ADR-0028 D6 d, D8): the user roles, fixed in code, with the
#: ceilings a new node starts from (kbit/s, 0 = no limit; the field console
#: prototype's values). The operator changes the ceilings; nothing else does.
BW_DEFAULT_ROLES = (
    ("admin", 0, 0),
    ("operator", 20000, 10000),
    ("user", 5000, 2000),
    ("guest", 1000, 512),
    ("restricted", 1000, 512),
)
BW_ROLE_LABELS_JA = {
    "admin": "管理者",
    "operator": "運用者",
    "user": "利用者",
    "guest": "ゲスト",
    "restricted": "制限付き",
}
#: A ceiling is 0 (no limit) or within these bounds, in kbit/s.
BW_MIN_KBIT = 32
BW_MAX_KBIT = 1_000_000
#: How often `az-opsd` compares the applied limits with the DHCP leases.
BW_RECONCILE_S = 30

#: Why the limits are not on the network now: code -> one sentence.
BW_NOTES_JA = {
    "lan_missing": "保護側のブリッジがないので、帯域の上限はかけていません。",
    "lan_no_address": "保護側のブリッジにアドレスがないので、帯域の上限はかけていません。",
    "qdisc_foreign": "保護側のブリッジに別の帯域設定があるので、上書きせずに上限はかけていません。",
    "ingress_foreign": "保護側のブリッジに別の受信側の設定があるので、上りの上限はかけていません。",
    "leases_unreadable": "端末へのアドレスの割り当てを読めないので、登録した端末を見分けられません。",
    "tc_failed": "帯域の設定を入れられなかったので、少しあとで自動でやり直します。",
    "tools_unavailable": "ネットワークの状態を読めなかったので、管理者に連絡してください。",
}

#: Re-commissioning stages (`ops_recommission.STAGES`): stage -> what the
#: operator reads beside it.
RECOMMISSION_STAGES_JA = {
    "draft": "新しい構成の下書きを作る（署名が要ります）",
    "proposal": "下書きの署名を確かめ、構成の提案を作る（署名が要ります）",
    "activation": "守りの承認を作る（署名が要ります）",
    "install": "承認の署名を確かめ、承認を入れ替える",
    "reboot_1": "再起動 1/2（承認を読み込む）",
    "reboot_2": "再起動 2/2（守りを起動する）",
    "knowledge": "知識（Knowledge Lite）を登録し直す",
    "verify": "最終確認",
}

#: Plan notes (`net.plan`, `net.apply`): code -> one sentence. Errors block
#: apply; the rest are shown before the operator presses it.
NET_NOTES_JA = {
    # Errors.
    "unknown_interface": "この機器は見つかりません（外したか、つながっていません）。",
    "role_missing": "役割が決まっていない機器があります。",
    "external_count": "外部（上流）はちょうど1つ選んでください。",
    "external_is_ap": "アクセスポイントの機器は外部（上流）にできません。",
    "external_no_address": "上流にする機器にアドレスがなく、この画面では上流の接続を作れません。",
    "ap_fixed": "アクセスポイントに使う無線機はこの画面では変えられません。",
    "bridge_missing": "保護側のブリッジがないので、先にゲートウェイを設定してください。",
    "bridge_no_address": "保護側のブリッジにアドレスがないので、先にゲートウェイを設定してください。",
    # Warnings.
    "external_no_carrier": "外部（上流）にする機器にケーブルがつながっていません。",
    "management_cut": "いま管理に使っている接続が切れます。",
    "no_internal_wired": "内部の有線がないと、観測の前提（有線・アクセスポイント・上流の3つ）を満たしません。",
    "no_internal_wifi": "内部の無線がないと、観測の前提（有線・アクセスポイント・上流の3つ）を満たしません。",
    "recommission_needed": "役割を変えると署名済みのコミッショニングと合わなくなり、ゲートウェイの観測が止まることがあるので、確定したら組み直してください。",
    "until_reboot": "確定しても、装置を再起動すると前の割り当てに戻ります。",
    "edge_gateway_rules": "既にあるゲートウェイの規則が残っているため、上流を変えても新しい上流へは転送されないことがあります。",
}
