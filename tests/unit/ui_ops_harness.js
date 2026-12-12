// Drives the real app.js through the console's operations (ADR-0028 D6 a, D6 b, D6 c, D7) against a
// stub DOM and a scripted fetch. Prints one JSON object of named checks (true = held).
// Usage: node ui_ops_harness.js app.js labels.json model.json
const fs = require("fs"), vm = require("vm");
const [,, jsPath, labelsPath, modelPath] = process.argv;
const BASE = JSON.parse(fs.readFileSync(modelPath, "utf8")), LABELS = JSON.parse(fs.readFileSync(labelsPath, "utf8"));
class N {
  constructor(tag) { this.tag = tag; this.children = []; this.hidden = false; this.className = ""; this.attrs = {};
    this.ls = {}; this.value = ""; this.dataset = {}; this.disabled = false; this.type = ""; this.tabIndex = 0;
    this.parentNode = null; this.nodeValue = null; }
  get nodeType() { return this.tag === "#t" ? 3 : 1; }
  get nodeName() { return this.tag === "#t" ? "#text" : this.tag.toUpperCase(); }
  get childNodes() { return this.children; }
  get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  get isConnected() { let n = this; while (n.parentNode) { n = n.parentNode; } return Object.values(nodes).indexOf(n) >= 0; }
  detach(c) { if (c.parentNode) { c.parentNode.children = c.parentNode.children.filter(x => x !== c); } c.parentNode = null; }
  appendChild(c) { this.detach(c); this.children.push(c); c.parentNode = this; return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); c.parentNode = null; }
  replaceChild(n, o) { this.detach(n); const i = this.children.indexOf(o); this.children[i] = n; n.parentNode = this; o.parentNode = null; return o; }
  set textContent(v) { this.children.forEach(c => { c.parentNode = null; }); this.children = [];
    if (this.tag === "#t") { this.nodeValue = String(v); return; }
    if (String(v) !== "") { const t = new N("#t"); t.nodeValue = String(v); this.appendChild(t); } }
  get textContent() { return this.tag === "#t" ? this.nodeValue : this.children.map(c => c.textContent).join(""); }
  get attributes() { return Object.keys(this.attrs).map(name => ({ name, value: this.attrs[name] })); }
  setAttribute(k, v) { this.attrs[k] = String(v); } getAttribute(k) { return this.attrs[k]; } removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { this.ls[t] = f; } focus() { doc.activeElement = this; } closest() { return null; } querySelectorAll() { return []; }
}
const nodes = {}, listeners = {};
const doc = { hidden: false, getElementById: id => nodes[id] || (nodes[id] = new N(id)), createElement: t => new N(t),
  createTextNode: s => { const n = new N("#t"); n.nodeValue = String(s); return n; }, activeElement: null,
  addEventListener: (t, f) => { listeners[t] = f; } };
let clock = 1e12, timers = [], seqT = 0;
const said = [];  // everything the page passes to console.*
const quietConsole = new Proxy({}, { get: () => (...a) => { said.push(a.map(String).join(" ")); } });
const loc = { hash: "", pathname: "/" };
const sandbox = { Node: N, document: doc, console: quietConsole,
  window: { scrollY: 0, scrollTo() {}, location: loc, history: { replaceState: (s, t, u) => { loc.hash = u.indexOf("#") >= 0 ? u.slice(u.indexOf("#")) : ""; } } },
  performance: { now: () => clock - 1e12 },
  setTimeout: (f, ms) => { const t = { f, at: clock + ms, id: ++seqT }; timers.push(t); return t.id; },
  clearTimeout: id => { timers = timers.filter(t => t.id !== id); },
  Date: class extends Date { static now() { return clock; } }, AbortController, Promise, JSON, Object, Array, Math, String, Number,
  isNaN, isFinite, Error, RegExp };
const calls = [];
let routes = {};
sandbox.fetch = (p, o) => { calls.push({ path: p, method: o.method, body: o.body || null, csrf: o.headers["X-CSRF-Token"] });
  const h = routes[p]; if (!h) return Promise.reject(new TypeError("no route " + p));
  return Promise.resolve(h(o)).then(r => { if (r.reject) throw new TypeError("net");
    return { status: r.status, json: async () => r.body }; }); };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(jsPath, "utf8"), sandbox);
const flush = async () => { for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r)); };
const advance = async ms => { clock += ms; const due = timers.filter(t => t.at <= clock); timers = timers.filter(t => t.at > clock); due.forEach(t => t.f()); await flush(); };
const panel = n => doc.getElementById("panel-" + n);
const findAll = (n, f, out = []) => { if (f(n)) out.push(n); n.children.forEach(c => findAll(c, f, out)); return out; };
const buttons = (n, caption) => findAll(panel(n), x => x.tag === "button" && x.textContent === caption);
const press = b => { b.focus(); b.ls.click(); };
const opsCalls = () => calls.filter(c => c.path.indexOf("/api/ops/") === 0);
const connText = () => doc.getElementById("conn").textContent;
const allText = () => ["integrated", "soc", "noc", "loop", "sustainment", "recovery", "mio"].map(n => panel(n).textContent).join("\n");
const ok = b => ({ status: 200, body: b });
const SENT = LABELS.ops.results;

// The units snapshot: one of each case the button rule must tell apart.
const unit = (name, active, load) => ({ unit: name, status: "read", load_state: load || "loaded", active_state: active, sub_state: active === "failed" ? "failed" : "dead" });
const UNITS = [
  unit("azazel-edge-intaked.service", "failed"),        // restartable, failed: button
  unit("azazel-knowledge-lited.service", "inactive"),   // restartable, stopped: button
  unit("azazel-auditd-loop.service", "failed"),         // not on the list: never a button
  unit("azazel-noc-observe.service", "inactive"),       // on the list, idle by design: no button
  unit("azazel-mio-entryd.service", "inactive", "masked"), // withheld by this boot's pass: no button
  unit("azazel-mio-referenced.service", "active"),      // running: no button
];
const MODEL = JSON.parse(JSON.stringify(BASE));
MODEL.origin = { kind: "live", reader: "ui", account: "azui" };
MODEL.sections.services = { status: "read", snapshot: { units: UNITS, activation_pass: null }, source: { written_at: null } };
const PASS = "pw-SECRET-4711";
const QR = Array.from({ length: 21 }, (_, i) => Array.from({ length: 21 }, (_, j) => ((i * 7 + j * 3) % 2 ? "1" : "0")).join(""));
const RECORDS = { code: "records_read", message: SENT.records_read, data: { records: [
  { at: "2026-12-12T05:00:02Z", event_type: "ops.result", request_id: "r2", verb: "service.restart", unit: "azazel-edge-intaked.service", result: "restart_requested", exit_status: "ok" },
  { at: "2026-12-12T05:00:01Z", event_type: "ops.request", request_id: "r2", verb: "service.restart", unit: "azazel-edge-intaked.service", result: null, exit_status: null },
  { at: "2026-12-12T04:00:00Z", event_type: "ops.request", request_id: "r1", verb: "ap.details", unit: null, result: null, exit_status: null }] } };

async function boot(kind) {
  const model = JSON.parse(JSON.stringify(MODEL));
  if (kind === "fixture") { model.origin = { kind: "fixture", notice: "n" }; }
  routes = { "/static/labels.json": () => ok(LABELS), "/api/session": () => ok({ authenticated: true, csrf: "c" }),
    "/api/view": () => ok(model), "/api/logout": () => ok({ authenticated: false }) };
  listeners.DOMContentLoaded(); await flush();
}

const res = {};
(async () => {
  const mode = process.env.MODE || "live";
  ["integrated", "soc", "noc", "loop", "sustainment", "recovery", "mio"].forEach(n => { doc.getElementById("tab-" + n); doc.getElementById("panel-" + n); });
  if (mode === "live") {
    await boot("live");
    res.screens_render = !/この画面を表示できません/.test(allText());
    // Only units from RESTARTABLE_UNITS that are failed or stopped get a button.
    const tiles = findAll(panel("sustainment"), x => x.tag === "li" && /\bu\b/.test(x.className));
    const withButton = tiles.filter(t => findAll(t, x => x.tag === "button" && x.textContent === "再起動").length)
      .map(t => findAll(t, x => x.className === "u-name")[0].textContent).sort();
    res.only_listed_units_get_a_button = JSON.stringify(withButton) === JSON.stringify(["edge-intaked", "knowledge-lited"]);
    res.recovery_offers_restart_for_the_failed_listed_unit = buttons("recovery", "再起動").length === 1;
    // The 5-second redraw patches the screen (owner, 2026-12-12): a button whose data did not change is the same node.
    const firstRestart = buttons("sustainment", "再起動")[0];
    firstRestart.focus();
    await advance(5000);
    res.button_same_node_across_a_tick = buttons("sustainment", "再起動")[0] === firstRestart && firstRestart.isConnected &&
      doc.activeElement === firstRestart;
    // A read-only part still updates: a unit read as running loses its button, the other keeps its node.
    const running = JSON.parse(JSON.stringify(MODEL));
    running.sections.services.snapshot.units[1] = unit("azazel-knowledge-lited.service", "active");
    routes["/api/view"] = () => ok(running);
    await advance(5000);
    res.read_only_parts_still_update = buttons("sustainment", "再起動").length === 1 && buttons("sustainment", "再起動")[0] === firstRestart;
    routes["/api/view"] = () => ok(MODEL);
    await advance(5000);
    // One press opens one confirmation and sends nothing.
    let answer = () => ok({ code: "restart_requested", message: SENT.restart_requested, request_id: "r9" });
    routes["/api/ops/service-restart"] = () => answer();
    routes["/api/ops/records"] = () => ok(RECORDS);
    press(buttons("sustainment", "再起動")[0]);
    await flush();
    // (The network state is read with the view on every screen; that GET is not an operation.)
    res.first_press_sends_nothing = opsCalls().filter(c => c.method === "POST").length === 0;
    const ask = findAll(panel("sustainment"), x => x.className === "op-ask")[0];
    res.confirmation_says_what_changes_and_how_undone = !!ask && /edge-intaked/.test(ask.textContent) && /起動し直します/.test(ask.textContent) && /元に戻す/.test(ask.textContent);
    res.no_typed_word = findAll(panel("sustainment"), x => x.tag === "input").length === 0;
    const askNode = ask, yesNode = buttons("sustainment", "再起動する")[0];
    await advance(5000);  // the periodic repaint keeps the confirmation open
    res.confirmation_survives_repaint = buttons("sustainment", "再起動する").length === 1 &&
      buttons("sustainment", "再起動する")[0] === yesNode && findAll(panel("sustainment"), x => x.className === "op-ask")[0] === askNode;
    press(buttons("sustainment", "再起動する")[0]);
    await flush();
    const posts = opsCalls().filter(c => c.method === "POST");
    res.one_post_with_csrf_and_unit = posts.length === 1 && posts[0].path === "/api/ops/service-restart" && posts[0].csrf === "c" &&
      posts[0].body === JSON.stringify({ unit: "azazel-edge-intaked.service" });
    res.result_sentence_inline = panel("sustainment").textContent.indexOf(SENT.restart_requested) >= 0;
    res.state_and_record_reread = calls.slice(-3).some(c => c.path === "/api/view") && calls.some(c => c.path === "/api/ops/records");
    // A refusal shows its one sentence.
    answer = () => ok({ code: "not_granted", message: SENT.not_granted, request_id: "r10" });
    press(buttons("sustainment", "再起動")[0]); await flush();
    press(buttons("sustainment", "再起動する")[0]); await flush();
    res.refusal_sentence_shown = panel("sustainment").textContent.indexOf(SENT.not_granted) >= 0;
    // A body without a known code is shown as the fixed refusal, never its own text.
    answer = () => ({ status: 403, body: { error: "csrf_refused", message: "<b>raw</b>" } });
    press(buttons("sustainment", "再起動")[0]); await flush();
    press(buttons("sustainment", "再起動する")[0]); await flush();
    res.unknown_answer_is_request_refused = panel("sustainment").textContent.indexOf(SENT.request_refused) >= 0 && !/raw/.test(allText());
    // やめる closes the confirmation and sends nothing.
    const before = opsCalls().filter(c => c.method === "POST").length;
    press(buttons("sustainment", "再起動")[0]); await flush();
    press(buttons("sustainment", "やめる")[0]); await flush();
    res.cancel_sends_nothing = opsCalls().filter(c => c.method === "POST").length === before && buttons("sustainment", "再起動する").length === 0;
    // The record view on 復旧: verb in Japanese, the result sentence, an unfinished request said as such.
    doc.getElementById("tab-recovery").ls.click(); await flush();
    const rec = panel("recovery").textContent;
    res.records_listed = /サービスの再起動：edge-intaked/.test(rec) && rec.indexOf(SENT.restart_requested) >= 0 &&
      /Wi-Fi 接続情報の表示/.test(rec) && /結果の記録がありません/.test(rec);
    // The access point's joining details: one press, no confirmation.
    doc.getElementById("tab-noc").ls.click(); await flush();
    let hold = null;
    routes["/api/ops/ap-details"] = () => (hold ? new Promise(r => { hold.release = () => r(hold.answer); }) :
      ok({ code: "ap_details_shown", message: SENT.ap_details_shown, request_id: "r11",
        data: { ssid: "azazel-field", passphrase: PASS, security: "WPA2-PSK", qr_rows: QR } }));
    const apBefore = opsCalls().filter(c => c.path === "/api/ops/ap-details").length;
    press(buttons("noc", "接続用のパスワードを表示")[0]); await flush();
    const apPosts = opsCalls().filter(c => c.path === "/api/ops/ap-details");
    res.ap_one_press = apPosts.length === apBefore + 1 && apPosts[apPosts.length - 1].method === "POST" && apPosts[apPosts.length - 1].csrf === "c";
    res.ap_shows_ssid_passphrase_sentence = panel("noc").textContent.indexOf(PASS) >= 0 && /azazel-field/.test(panel("noc").textContent) &&
      panel("noc").textContent.indexOf(SENT.ap_details_shown) >= 0;
    const cells = findAll(panel("noc"), x => x.className === "qr-d" || x.className === "qr-l");
    res.qr_drawn_with_dom_cells = cells.length === 21 * 21 && cells.filter(x => x.className === "qr-d").length === QR.join("").split("1").length - 1 &&
      findAll(panel("noc"), x => x.tag === "img" || x.tag === "canvas").length === 0;
    await advance(5000);
    res.ap_survives_repaint_on_noc = panel("noc").textContent.indexOf(PASS) >= 0;
    // Leaving the screen drops the passphrase: not in any panel, and not back on return.
    doc.getElementById("tab-soc").ls.click(); await flush();
    res.passphrase_gone_after_leaving = allText().indexOf(PASS) < 0;
    doc.getElementById("tab-noc").ls.click(); await flush(); await advance(5000);
    res.passphrase_not_kept_on_return = allText().indexOf(PASS) < 0 && buttons("noc", "接続用のパスワードを表示").length === 1;
    // An answer that arrives after the operator left is dropped.
    hold = { answer: ok({ code: "ap_details_shown", message: SENT.ap_details_shown, data: { ssid: "s", passphrase: PASS, security: null, qr_rows: QR } }) };
    press(buttons("noc", "接続用のパスワードを表示")[0]); await flush();
    doc.getElementById("tab-sustainment").ls.click(); await flush();
    hold.release(); await flush();
    doc.getElementById("tab-noc").ls.click(); await flush();
    res.late_answer_after_leaving_dropped = allText().indexOf(PASS) < 0;
    // The details hide themselves after two minutes on the screen.
    hold = null;
    press(buttons("noc", "接続用のパスワードを表示")[0]); await flush();
    const shown = allText().indexOf(PASS) >= 0;
    await advance(120000);
    res.ap_hides_itself = shown && allText().indexOf(PASS) < 0;
    // Logout drops it too.
    press(buttons("noc", "接続用のパスワードを表示")[0]); await flush();
    routes["/api/session"] = () => ok({ authenticated: false, login_token: "t" });
    doc.getElementById("logout").ls.click(); await flush();
    res.logout_drops_passphrase = allText().indexOf(PASS) < 0;
    res.never_logged = said.every(s => s.indexOf(PASS) < 0) && said.length === 0;
  } else if (mode === "net") {
    // Network roles (D6 a, D7) against a scripted az-opsd that keeps a pending apply.
    await boot("live");
    const NOTES = LABELS.ops.net_notes;
    const dev = (name, label, kind, extra) => Object.assign({ interface: name, label: label, kind: kind, carrier: true,
      operstate: "up", bridge_port: false, ipv4: [], management: false, permaddr: "HW-SENTINEL" }, extra || {});
    const DEVICES = [dev("eth0", "本体 LAN", "builtin-wired", { management: true, ipv4: ["192.0.2.10/24"] }),
      dev("eth1", "USB LAN", "usb-wired", { bridge_port: true }), dev("wlan0", "本体 Wi-Fi", "builtin-wifi"),
      dev("wlan1", "USB Wi-Fi", "usb-wifi", { carrier: null })];
    const srv = { current: { eth0: "external", eth1: "internal", wlan0: "internal", wlan1: "unused" }, pending: null, appliedAt: 0 };
    const left = () => Math.max(0, 180 - Math.floor((clock - srv.appliedAt) / 1000));
    let fresh = true;
    srv.ap = { state: "read", kind: "usb-wifi", ssid: "azazel-field", security: "WPA2", broadcasting: true, channel: 36,
      band: "5 GHz", width_mhz: 80, txpower_dbm: 20, stations: 0 };
    routes["/api/ops/net-state"] = () => ok({ code: "net_state_read", message: SENT.net_state_read, data: {
      devices: DEVICES, current_roles: Object.assign({}, srv.current), ap_interface: "wlan0", ap: srv.ap,
      bridge: { name: "br0", exists: true, address: "198.51.100.1/24" }, edge_gateway_rules: true,
      role_labels: LABELS.ops.net_roles, rollback_seconds: 180,
      pending: srv.pending ? { applied_at: "t", deadline_at: "t", remaining_seconds: left(), roles: srv.pending } : null } });
    const planFor = roles => {
      const ext = Object.keys(roles).filter(k => roles[k] === "external");
      const errors = ext.length === 1 ? [] : [{ code: "external_count", interface: null, message: "x" }];
      const warnings = roles.eth0 !== "external" ? [{ code: "management_cut", interface: "eth0", message: "x" }] : [];
      warnings.push({ code: "edge_gateway_rules", interface: null, message: "x" }, { code: "until_reboot", interface: null, message: "x" });
      return { plan: "digest-" + ext.join("+"), roles: [], errors: errors, warnings: warnings,
        steps: ["/usr/sbin/nft -f -"], ruleset: "", rollback_seconds: 180 };
    };
    routes["/api/ops/net-plan"] = o => { const p = planFor(JSON.parse(o.body).roles);
      return ok({ code: p.errors.length ? "net_plan_blocked" : "net_plan_ready", message: "x", data: p }); };
    routes["/api/ops/net-apply"] = o => {
      if (!fresh) { return { status: 403, body: { code: "login_again", message: SENT.login_again } }; }
      const b = JSON.parse(o.body); srv.pending = b.roles; srv.appliedAt = clock;
      return ok({ code: "net_applied", message: SENT.net_applied, request_id: "r20", data: { remaining_seconds: 180, deadline_at: "t", plan: b.plan } }); };
    routes["/api/ops/net-confirm"] = () => { srv.current = srv.pending; srv.pending = null;
      return ok({ code: "net_confirmed", message: SENT.net_confirmed, request_id: "r21" }); };
    routes["/api/ops/net-rollback"] = () => { srv.pending = null; return ok({ code: "net_rolled_back", message: SENT.net_rolled_back, request_id: "r22" }); };
    routes["/api/ops/records"] = () => ok(RECORDS);
    doc.getElementById("tab-noc").ls.click(); await flush();
    const card = () => findAll(panel("noc"), x => x.tag === "article" && /\bnet-card\b/.test(x.className))[0];
    const row = label => findAll(card(), x => x.tag === "li" && /\bnet-device\b/.test(x.className) && x.children[0].children[0].textContent === label)[0];
    const sel = label => findAll(row(label), x => x.tag === "select")[0];
    const pick = async (label, role) => { const s = sel(label); s.value = role; s.ls.change(); await flush(); };
    const posts = path => calls.filter(c => c.path === path && c.method === "POST");
    const netButtons = caption => findAll(card(), x => x.tag === "button" && x.textContent === caption);
    res.state_read_on_entering_noc = calls.some(c => c.path === "/api/ops/net-state" && c.method === "GET");
    // The access point card (owner, 2026-12-12): one bold state line, a short table, one button, one note.
    const apc = () => findAll(panel("noc"), x => x.tag === "article" && /\bap-card\b/.test(x.className))[0];
    const apRow = name => { const dl = findAll(apc(), x => x.tag === "dl")[0]; const i = dl.children.findIndex(x => x.tag === "dt" && x.textContent === name);
      return i >= 0 ? dl.children[i + 1].textContent : null; };
    const head = () => (findAll(apc(), x => x.className === "ap-head")[0] || { textContent: "" }).textContent;
    res.ap_headline_state_ssid_count = /^電波を出しています/.test(head()) && /SSID azazel-field/.test(head()) &&
      /つながっている端末 0 台/.test(head()) && /\btone-ok\b/.test(apc().className);
    res.ap_table_channel_encryption_power_device = apRow("チャンネル") === "36（5 GHz・幅 80 MHz）" && apRow("暗号化") === "WPA2" &&
      apRow("送信出力") === "20 dBm" && apRow("使っている機器") === "USB の Wi-Fi アダプター";
    res.ap_empty_line_one_button_one_note = /いまつながっている端末はありません。/.test(apc().textContent) &&
      findAll(apc(), x => x.tag === "button").length === 1 && findAll(apc(), x => x.tag === "button")[0].textContent === "接続用のパスワードを表示" &&
      /端末の MAC アドレスは表示しません/.test(apc().textContent) && /30 秒/.test(apc().textContent);
    res.ap_no_interface_name_or_address = !/wlan\d|eth\d|\b[a-z]{2,4}[0-9a-f]{12}\b/.test(apc().textContent) &&
      !/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i.test(apc().textContent) && apc().textContent.indexOf("HW-SENTINEL") < 0;
    srv.ap = Object.assign({}, srv.ap, { broadcasting: false, stations: 3, kind: "builtin-wifi", txpower_dbm: null });
    await advance(30001);
    res.ap_stopped_said_and_count_shown = /^止まっています/.test(head()) && /つながっている端末 3 台/.test(head()) &&
      !/いまつながっている端末はありません/.test(apc().textContent) && apRow("使っている機器") === "内蔵の Wi-Fi" &&
      apRow("送信出力") === "不明" && /\btone-bad\b/.test(apc().className);
    srv.ap = { state: "ap_not_configured" };
    await advance(30001);
    res.ap_not_configured_one_line = /アクセスポイントは設定されていません/.test(apc().textContent) && findAll(apc(), x => x.tag === "button").length === 0;
    srv.ap = { state: "read", kind: "usb-wifi", ssid: "azazel-field", security: "WPA2", broadcasting: true, channel: 36,
      band: "5 GHz", width_mhz: 80, txpower_dbm: 20, stations: 0 };
    await advance(30001);
    res.selectors_preset_to_current_roles = sel("本体 LAN").value === "external" && sel("USB LAN").value === "internal" &&
      sel("本体 Wi-Fi").value === "internal" && sel("USB Wi-Fi").value === "unused";
    res.labels_kind_and_small_interface_shown = /本体・有線/.test(card().textContent) && findAll(card(), x => x.className === "net-if" && x.textContent === "eth1").length === 1;
    res.ap_radio_not_changeable = sel("本体 Wi-Fi").disabled === true && sel("USB LAN").disabled === false;
    res.edge_gateway_warning_plain = card().textContent.indexOf(NOTES.edge_gateway_rules) >= 0;
    res.no_plan_without_a_change = posts("/api/ops/net-plan").length === 0 && netButtons("反映").length === 0;
    // A change is checked at once: one plan POST, with the session's token, nothing applied.
    await pick("本体 LAN", "internal");
    const p1 = posts("/api/ops/net-plan");
    res.plan_on_change = p1.length === 1 && p1[0].csrf === "c" &&
      JSON.stringify(JSON.parse(p1[0].body)) === JSON.stringify({ roles: { eth0: "internal", eth1: "internal", wlan0: "internal", wlan1: "unused" } });
    res.blocked_plan_shows_error_and_no_apply = card().textContent.indexOf(NOTES.external_count) >= 0 && netButtons("反映").length === 0;
    await pick("USB LAN", "external");
    res.ready_plan_notes_name_the_device = posts("/api/ops/net-plan").length === 2 &&
      card().textContent.indexOf("本体 LAN：" + NOTES.management_cut) >= 0 && card().textContent.indexOf(NOTES.until_reboot) >= 0 &&
      netButtons("反映").length === 1;
    res.one_press_rechecks = (press(netButtons("確認")[0]), await flush(), posts("/api/ops/net-plan").length === 3);
    // 反映: one press opens one confirmation and sends nothing.
    press(netButtons("反映")[0]); await flush();
    const ask = findAll(card(), x => x.className === "op-ask")[0];
    res.apply_first_press_sends_nothing = posts("/api/ops/net-apply").length === 0;
    res.apply_confirmation_says_change_timeout_and_restart = !!ask && /本体 LAN を「外部（上流）」から「内部」に/.test(ask.textContent) &&
      /USB LAN を「内部」から「外部（上流）」に/.test(ask.textContent) && /3 分以内/.test(ask.textContent) &&
      /自動で元の割り当てに戻ります/.test(ask.textContent) && /再起動すると前の割り当てに戻ります/.test(ask.textContent);
    await advance(5000);
    res.apply_confirmation_survives_repaint = netButtons("反映する").length === 1;
    // An old login: the one sentence, nothing pending, the same button again.
    fresh = false;
    press(netButtons("反映する")[0]); await flush();
    res.login_again_sentence = card().textContent.indexOf(SENT.login_again) >= 0 && netButtons("確定").length === 0 && netButtons("反映").length === 1;
    fresh = true;
    press(netButtons("反映")[0]); await flush();
    press(netButtons("反映する")[0]); await flush();
    const applies = posts("/api/ops/net-apply");
    res.apply_one_post_with_roles_and_digest = applies.length === 2 && applies[1].csrf === "c" &&
      JSON.stringify(JSON.parse(applies[1].body)) === JSON.stringify({ roles: { eth0: "internal", eth1: "external", wlan0: "internal", wlan1: "unused" }, plan: "digest-eth1" });
    res.applied_sentence_and_countdown = card().textContent.indexOf(SENT.net_applied) >= 0 &&
      findAll(card(), x => x.className === "net-clock")[0].textContent === "残り 3分00秒";
    res.pending_hides_selectors = findAll(card(), x => x.tag === "select").length === 0 && netButtons("確定").length === 1 && netButtons("元に戻す").length === 1;
    await advance(1000);
    res.countdown_ticks = findAll(card(), x => x.className === "net-clock")[0].textContent === "残り 2分59秒";
    // The bar above every screen (owner, 2026-12-12): another screen shows it, with 確定 and a way to NOC.
    const bar = () => doc.getElementById("net-bar");
    const barButtons = caption => findAll(bar(), x => x.tag === "button" && x.textContent === caption);
    doc.getElementById("tab-soc").ls.click(); await flush();
    res.bar_visible_on_another_screen = bar().hidden === false && /ネットワークの割り当てを確定待ち/.test(bar().textContent) &&
      /残り 2分5\d秒/.test(bar().textContent) && barButtons("確定").length === 1 && barButtons("NOC で確かめる").length === 1;
    await advance(1000);
    res.bar_counts_down = /残り 2分5[0-8]秒/.test(bar().textContent);
    press(barButtons("NOC で確かめる")[0]); await flush();
    res.bar_leads_to_noc = !panel("noc").hidden && netButtons("確定").length === 1;
    // 確定: one press, no confirmation.
    press(netButtons("確定")[0]); await flush();
    const confirms = posts("/api/ops/net-confirm");
    res.confirm_one_press = confirms.length === 1 && confirms[0].csrf === "c" && confirms[0].body === "{}";
    res.confirmed_sentence_and_new_roles = card().textContent.indexOf(SENT.net_confirmed) >= 0 &&
      sel("USB LAN").value === "external" && sel("本体 LAN").value === "internal" && netButtons("確定").length === 0;
    res.bar_gone_after_confirm = bar().hidden === true && bar().textContent === "";
    // Another apply, confirmed from the bar on another screen with one press.
    await pick("USB Wi-Fi", "external"); await pick("USB LAN", "unused");
    press(netButtons("反映")[0]); await flush(); press(netButtons("反映する")[0]); await flush();
    doc.getElementById("tab-sustainment").ls.click(); await flush();
    press(barButtons("確定")[0]); await flush();
    res.confirm_from_bar_one_press = posts("/api/ops/net-confirm").length === 2 && posts("/api/ops/net-confirm")[1].csrf === "c" &&
      bar().hidden === true && srv.pending === null;
    // Back to the earlier roles for the rest.
    doc.getElementById("tab-noc").ls.click(); await flush();
    await pick("USB LAN", "external"); await pick("USB Wi-Fi", "unused");
    press(netButtons("反映")[0]); await flush(); press(netButtons("反映する")[0]); await flush();
    press(netButtons("確定")[0]); await flush();
    // Another apply, undone with one press.
    await pick("USB Wi-Fi", "external"); await pick("USB LAN", "unused");
    press(netButtons("反映")[0]); await flush(); press(netButtons("反映する")[0]); await flush();
    press(netButtons("元に戻す")[0]); await flush();
    const rollbacks = posts("/api/ops/net-rollback");
    res.rollback_one_press = rollbacks.length === 1 && rollbacks[0].csrf === "c" && card().textContent.indexOf(SENT.net_rolled_back) >= 0 &&
      sel("USB LAN").value === "external" && sel("USB Wi-Fi").value === "unused";
    // No confirmation: the countdown ends, the page says so and reads the state again.
    await pick("USB Wi-Fi", "external"); await pick("USB LAN", "unused");
    press(netButtons("反映")[0]); await flush(); press(netButtons("反映する")[0]); await flush();
    await advance(180000);
    res.countdown_end_said = /時間切れのため、自動で元の割り当てに戻しています/.test(card().textContent);
    srv.pending = null;  // az-opsd reverted it by itself
    await advance(5000); await advance(5000);  // the next tick, then the read 5 s after it
    res.revert_seen_after_reload = /確定を待っていた変更はなくなりました/.test(card().textContent) && sel("USB LAN").value === "external";
    res.bar_gone_after_revert = bar().hidden === true;
    // A reload restores the bar from net-state, with the server's remaining time.
    await pick("USB Wi-Fi", "external"); await pick("USB LAN", "unused");
    press(netButtons("反映")[0]); await flush(); press(netButtons("反映する")[0]); await flush();
    doc.getElementById("tab-loop").ls.click(); await flush();
    await advance(30000);
    timers = [];
    Object.keys(nodes).forEach(k => { delete nodes[k]; });
    ["integrated", "soc", "noc", "loop", "sustainment", "recovery", "mio"].forEach(n => { doc.getElementById("tab-" + n); doc.getElementById("panel-" + n); });
    vm.runInContext(fs.readFileSync(jsPath, "utf8"), sandbox);
    listeners.DOMContentLoaded(); await flush();
    res.reload_restores_bar = !panel("loop").hidden && bar().hidden === false && /残り 2分(2[5-9]|30)秒/.test(bar().textContent) &&
      barButtons("確定").length === 1;
    res.no_hardware_address_in_dom = !/HW-SENTINEL/.test(allText()) && !/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i.test(allText());
    res.never_logged = said.length === 0;
  } else if (mode === "bw") {
    // Bandwidth limits (D6 d, D8, D7) against a scripted az-opsd that keeps the settings.
    await boot("live");
    const NOTES = LABELS.ops.bw_notes;
    const A = "0123456789abcdef", B = "fedcba9876543210";
    const srv = { enabled: true, configured: false, default_role: "user", reason: null, answer: null,
      roles: { admin: [0, 0], operator: [20000, 10000], user: [5000, 2000], guest: [1000, 512], restricted: [1000, 512] },
      devices: { [A]: { host: "laptop-a", address: "172.16.0.10", reg: null }, [B]: { host: null, address: "172.16.0.11", reg: null } } };
    routes["/api/ops/bw-state"] = () => ok({ code: "bw_state_read", message: SENT.bw_state_read, data: {
      configured: srv.configured, enabled: srv.enabled, default_role: srv.default_role,
      roles: Object.keys(srv.roles).map(id => ({ id: id, down_kbit: srv.roles[id][0], up_kbit: srv.roles[id][1] })),
      devices: Object.keys(srv.devices).map(id => { const d = srv.devices[id]; return { id: id, name: d.reg ? d.reg.name : "",
        registered: !!d.reg, role: d.reg ? d.reg.role : srv.default_role, address: d.address, host: d.host, present: true,
        hw: "HW-SENTINEL" }; }),
      in_force: srv.configured && srv.enabled && !srv.reason, upload_in_force: false, reason: srv.reason, limits: srv.configured,
      min_kbit: 32, max_kbit: 1000000, reconcile_seconds: 30 } });
    routes["/api/ops/bw-set"] = o => {
      if (srv.answer) { return ok({ code: srv.answer, message: SENT[srv.answer], request_id: "r40" }); }
      const b = JSON.parse(o.body); let code = "bw_saved";
      srv.configured = true;
      if ("enabled" in b) { srv.enabled = b.enabled; code = b.enabled ? "bw_resumed" : "bw_paused"; }
      Object.keys(b.roles || {}).forEach(r => { srv.roles[r] = [b.roles[r].down_kbit, b.roles[r].up_kbit]; });
      if ("default_role" in b) { srv.default_role = b.default_role; }
      Object.keys(b.devices || {}).forEach(id => { srv.devices[id].reg = b.devices[id]; });
      return ok({ code: code, message: SENT[code], request_id: "r30", data: { status: "applied" } }); };
    routes["/api/ops/records"] = () => ok(RECORDS);
    routes["/api/ops/net-state"] = () => ({ reject: true });
    doc.getElementById("tab-noc").ls.click(); await flush();
    const card = () => findAll(panel("noc"), x => x.tag === "article" && /\bbw-card\b/.test(x.className))[0];
    const byKey = k => findAll(card(), x => x.dataset && x.dataset.focusKey === k)[0];
    const bwButtons = caption => findAll(card(), x => x.tag === "button" && x.textContent === caption);
    const posts = () => calls.filter(c => c.path === "/api/ops/bw-set" && c.method === "POST");
    const pick = async (key, value) => { const s = byKey(key); s.value = value; s.ls.change(); await flush(); };
    const ask = () => (findAll(card(), x => x.className === "op-ask")[0] || { textContent: "" }).textContent;
    res.state_read_on_entering_noc = calls.some(c => c.path === "/api/ops/bw-state" && c.method === "GET");
    res.devices_by_host_and_address = /laptop-a/.test(card().textContent) && /172\.16\.0\.10/.test(card().textContent) &&
      /名前のない端末/.test(card().textContent) && /いまは、どの端末にも上限をかけていません/.test(card().textContent);
    res.no_change_no_button = bwButtons("変更").length === 0 && bwButtons("上限を反映").length === 0 &&
      bwButtons("上限をすべて止める").length === 0 && posts().length === 0;
    // A device's role: one press opens one confirmation that names it, its address, the ceilings and the undo.
    await pick("bw-dev-" + A, "guest");
    res.pick_sends_nothing = posts().length === 0 && bwButtons("変更").length === 1;
    press(bwButtons("変更")[0]); await flush();
    res.device_confirmation_says_what_and_undo = posts().length === 0 && /「laptop-a」（172\.16\.0\.10）/.test(ask()) &&
      /「ゲスト」（下り 1 Mbps・上り 512 kbps）/.test(ask()) && /戻すには/.test(ask()) &&
      findAll(card(), x => x.tag === "input" && findAll(x, () => false).length === 0 && x.className.indexOf("bw-name") < 0).length === 0;
    await advance(5000);
    res.device_confirmation_survives_repaint = bwButtons("変更する").length === 1;
    press(bwButtons("変更する")[0]); await flush();
    res.device_one_post_with_csrf = posts().length === 1 && posts()[0].csrf === "c" &&
      posts()[0].body === JSON.stringify({ devices: { [A]: { name: "", role: "guest" } } });
    res.saved_sentence_and_new_role = card().textContent.indexOf(SENT.bw_saved) >= 0 && /今の役割：ゲスト/.test(card().textContent);
    // A name typed by the operator, then 変更 with one confirmation.
    const field = byKey("bw-name-" + A);
    field.value = "受付の PC"; field.ls.input(); field.ls.change(); await flush();
    await advance(5000);
    res.typed_name_survives_repaint = byKey("bw-name-" + A).value === "受付の PC";
    press(bwButtons("変更")[0]); await flush();
    res.name_in_confirmation = /名前を「受付の PC」/.test(ask());
    press(bwButtons("変更する")[0]); await flush();
    res.name_posted = posts().length === 2 && JSON.parse(posts()[1].body).devices[A].name === "受付の PC" &&
      /受付の PC/.test(card().textContent);
    // A role's ceilings: one press and one confirmation, the old and new values in plain words.
    await pick("bw-down-guest", "2000");
    press(bwButtons("上限を反映")[0]); await flush();
    res.roles_confirmation_old_and_new = posts().length === 2 &&
      /「ゲスト」を下り 1 Mbps・上り 512 kbps から下り 2 Mbps・上り 512 kbps に/.test(ask()) && /1 台ごと/.test(ask()) &&
      /このコンソールとの通信は制限しません/.test(ask());
    press(bwButtons("反映する")[0]); await flush();
    res.roles_one_post = posts().length === 3 && posts()[2].body === JSON.stringify({ roles: { guest: { down_kbit: 2000, up_kbit: 512 } } }) &&
      bwButtons("上限を反映").length === 0;
    // The default role for a device nobody registered.
    await pick("bw-default", "guest");
    press(bwButtons("上限を反映")[0]); await flush();
    res.default_confirmation = /登録していない端末を「利用者」から「ゲスト」に/.test(ask());
    press(bwButtons("反映する")[0]); await flush();
    res.default_posted = posts().length === 4 && posts()[3].body === JSON.stringify({ default_role: "guest" });
    // Forgetting a device.
    press(bwButtons("登録を外す")[0]); await flush();
    res.forget_confirmation = posts().length === 4 && /登録を外して/.test(ask()) && /ゲスト・下り 2 Mbps/.test(ask());
    press(findAll(card(), x => x.tag === "button" && x.textContent === "登録を外す" && /primary/.test(x.className))[0]); await flush();
    res.forget_posted = posts().length === 5 && posts()[4].body === JSON.stringify({ devices: { [A]: null } });
    // Pause and resume, each one press and one confirmation.
    press(bwButtons("上限をすべて止める")[0]); await flush();
    res.pause_confirmation = posts().length === 5 && /設定は残り/.test(ask());
    press(bwButtons("止める")[0]); await flush();
    res.paused = posts()[5].body === JSON.stringify({ enabled: false }) && card().textContent.indexOf(SENT.bw_paused) >= 0 &&
      /帯域の上限は止めています/.test(card().textContent) && bwButtons("上限を再開").length === 1;
    press(bwButtons("上限を再開")[0]); await flush();
    press(bwButtons("再開する")[0]); await flush();
    res.resumed = posts()[6].body === JSON.stringify({ enabled: true }) && card().textContent.indexOf(SENT.bw_resumed) >= 0;
    // A refusal shows its one sentence; a reason from the state shows its sentence.
    srv.answer = "bw_device_unknown";
    await pick("bw-dev-" + B, "guest");
    press(bwButtons("変更")[0]); await flush(); press(bwButtons("変更する")[0]); await flush();
    res.refusal_sentence = card().textContent.indexOf(SENT.bw_device_unknown) >= 0;
    srv.answer = null; srv.reason = "qdisc_foreign";
    await advance(30000); await advance(5000);
    res.reason_sentence = card().textContent.indexOf(NOTES.qdisc_foreign) >= 0;
    res.edge_named_as_the_authority = /不審な通信を止めるのは Edge です/.test(card().textContent);
    res.no_hardware_address_in_dom = !/HW-SENTINEL/.test(allText()) && !/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i.test(allText());
    res.never_logged = said.length === 0;
  } else if (mode === "recommission") {
    // Re-commissioning (D6 b, D7) against a scripted az-opsd: one press and one confirmation per stage.
    await boot("live");
    N.prototype.click = function () { this.clicked = (this.clicked || 0) + 1; };
    doc.body = new N("body");
    const saved = [];
    sandbox.Blob = class { constructor(parts, o) { this.parts = parts; this.type = o.type; } };
    sandbox.URL = { createObjectURL: b => { saved.push(b); return "blob:x"; }, revokeObjectURL() {} };
    sandbox.atob = s => Buffer.from(s, "base64").toString("binary");
    const STAGES = ["draft", "proposal", "activation", "install", "reboot_1", "reboot_2", "knowledge", "verify"];
    const SHA = "c".repeat(64), SIGN = "ab".repeat(64);
    const srv = { helper: "absent", needed: true, run: null, completed: null, reboot: "by_hand" };
    const runOf = (current, awaiting, extra) => Object.assign({ mode: "full", status: "running", current: current,
      stages: STAGES.map(n => ({ name: n, status: STAGES.indexOf(n) < STAGES.indexOf(current) ? "done" : "todo", at: null })),
      awaiting: awaiting, waiting_for_boot: false, cancellable: true, last: null, result: null }, extra || {});
    routes["/api/ops/recommission-state"] = () => ok({ code: "recommission_state_read", message: SENT.recommission_state_read, data: {
      run: srv.run, needed: srv.needed, roles_confirmed_at: "2026-12-12T01:00:00Z", confirmed_roles: { eth0: "external" },
      last_completed_at: srv.completed, helper: srv.helper, reboot: srv.reboot, net_pending: false } });
    routes["/api/ops/records"] = () => ok(RECORDS);
    routes["/api/ops/recommission-start"] = o => { if (JSON.parse(o.body).mode === "renew") { srv.run = null; return ok({ code: "recommission_sign_needed", message: SENT.recommission_sign_needed, request_id: "r34" }); }
      srv.run = runOf("proposal", { purpose: "commissioning", sha256: SHA, size: 9 });
      return ok({ code: "recommission_sign_needed", message: SENT.recommission_sign_needed, request_id: "r30" }); };
    routes["/api/ops/recommission-payload"] = () => ok({ code: "recommission_payload_ready", message: SENT.recommission_payload_ready,
      request_id: "r31", data: { purpose: "commissioning", payload_sha256: SHA, size: 9, file_name: "commissioning-cccc.json",
        payload_base64: Buffer.from("{\"a\":1}\n").toString("base64") } });
    routes["/api/ops/recommission-next"] = o => { const b = JSON.parse(o.body);
      srv.run = runOf("activation", { purpose: "commissioning-proposal", sha256: SHA, size: 9 });
      return ok({ code: "recommission_sign_needed", message: SENT.recommission_sign_needed, request_id: "r32", data: b }); };
    routes["/api/ops/recommission-cancel"] = () => { srv.run = Object.assign({}, srv.run, { status: "cancelled", current: null });
      return ok({ code: "recommission_cancelled", message: SENT.recommission_cancelled, request_id: "r33" }); };
    doc.getElementById("tab-noc").ls.click(); await flush();
    const card = () => findAll(panel("noc"), x => x.tag === "article" && /\brc-card\b/.test(x.className))[0];
    const rcButtons = caption => card() ? findAll(card(), x => x.tag === "button" && x.textContent === caption) : [];
    const posts = path => calls.filter(c => c.path === path && c.method === "POST");
    res.state_read_on_entering_noc = calls.some(c => c.path === "/api/ops/recommission-state" && c.method === "GET");
    res.needed_said_with_time = !!card() && /署名済みのコミッショニングと合わなくなっています/.test(card().textContent);
    res.helper_absent_said_no_button = /仕組みが入っていません/.test(card().textContent) && findAll(card(), x => x.tag === "button").length === 0;
    srv.helper = "available";
    await advance(30001);
    res.no_renew_button_when_needed = rcButtons("組み直す").length === 1 && rcButtons("承認を更新").length === 0;
    res.one_press_opens_one_confirmation = (press(rcButtons("組み直す")[0]), await flush(),
      posts("/api/ops/recommission-start").length === 0 && /署名が 3 回/.test(card().textContent) && /再起動が 2 回/.test(card().textContent) &&
      /取りやめる/.test(card().textContent));
    res.no_typed_word_before_start = findAll(card(), x => x.tag === "input").length === 0;
    press(rcButtons("始める")[0]); await flush();
    const starts = posts("/api/ops/recommission-start");
    res.start_one_post_with_csrf = starts.length === 1 && starts[0].csrf === "c" && starts[0].body === JSON.stringify({ mode: "full" });
    res.stages_listed_with_current = /済　新しい構成の下書きを作る/.test(card().textContent) && /次　下書きの署名を確かめ/.test(card().textContent) &&
      card().textContent.indexOf(SENT.recommission_sign_needed) >= 0;
    res.digest_and_purpose_shown = card().textContent.indexOf(SHA) >= 0 && /--purpose commissioning/.test(card().textContent);
    press(rcButtons("署名用データを保存")[0]); await flush();
    const pays = posts("/api/ops/recommission-payload");
    res.payload_one_press_saved = pays.length === 1 && pays[0].csrf === "c" && saved.length === 1 &&
      saved[0].parts[0].length === 8 && /commissioning-cccc\.json/.test(card().textContent);
    // A malformed signature is said in one sentence and not sent.
    const input = () => findAll(card(), x => x.tag === "input")[0];
    input().value = "not hex"; input().ls.input();
    press(rcButtons("進める：下書きの署名を確かめ、構成の提案を作る（署名が要ります）")[0]); await flush();
    press(rcButtons("進める")[0]); await flush();
    res.bad_signature_not_sent = posts("/api/ops/recommission-next").length === 0 && /128 桁の 16 進数/.test(card().textContent);
    // A value typed but not yet seen by the page, in the focused field, survives a tick in the same field.
    const field = input(), saveButton = rcButtons("署名用データを保存")[0];
    field.focus(); field.value = "typed-before-the-event";
    await advance(5000);
    res.typed_signature_survives_a_tick_in_the_same_field = input() === field && field.value === "typed-before-the-event" &&
      doc.activeElement === field && rcButtons("署名用データを保存")[0] === saveButton;
    input().value = SIGN.toUpperCase().replace(/(.{32})/g, "$1 "); input().ls.input();
    await advance(5000);
    res.pasted_signature_survives_repaint = input().value === SIGN.toUpperCase().replace(/(.{32})/g, "$1 ");
    press(rcButtons("進める：下書きの署名を確かめ、構成の提案を作る（署名が要ります）")[0]); await flush();
    const ask = findAll(card(), x => x.className === "op-ask")[0], goNode = rcButtons("進める")[0];
    await advance(5000);
    res.open_confirmation_survives_a_tick_as_the_same_nodes = findAll(card(), x => x.className === "op-ask")[0] === ask &&
      rcButtons("進める")[0] === goNode && input().value === SIGN.toUpperCase().replace(/(.{32})/g, "$1 ");
    res.stage_confirmation_says_what_changes = !!ask && /署名が合わなければ何も変えません/.test(ask.textContent) && posts("/api/ops/recommission-next").length === 0;
    press(rcButtons("進める")[0]); await flush();
    const nexts = posts("/api/ops/recommission-next");
    res.next_one_post_with_signature_and_digest = nexts.length === 1 && nexts[0].csrf === "c" &&
      nexts[0].body === JSON.stringify({ stage: "proposal", signature: SIGN, payload_sha256: SHA });
    res.signature_field_cleared_after = input().value === "";
    // Waiting for a boot: the card says so, and offers no press.
    srv.run = runOf("reboot_1", null, { waiting_for_boot: true, cancellable: false });
    srv.run.stages[4].status = "rebooting";
    await advance(30001);
    res.waiting_for_boot_said_no_press = /起動したらログインし直すと/.test(card().textContent) && /再起動待ち　再起動 1\/2/.test(card().textContent) &&
      findAll(card(), x => x.tag === "button").length === 0;
    // 取りやめる: one press, one confirmation, one POST.
    srv.run = runOf("proposal", { purpose: "commissioning", sha256: SHA, size: 9 });
    await advance(30001);
    press(rcButtons("取りやめる")[0]); await flush();
    res.cancel_confirmation_says_undo = /元の構成に戻します/.test(card().textContent) && posts("/api/ops/recommission-cancel").length === 0;
    press(rcButtons("取りやめる")[0]); await flush();
    res.cancel_one_post = posts("/api/ops/recommission-cancel").length === 1 && posts("/api/ops/recommission-cancel")[0].csrf === "c" &&
      card().textContent.indexOf(SENT.recommission_cancelled) >= 0;
    // Nothing needed and no run: the card stays, says so, and offers renewing the approval alone.
    srv.needed = false; srv.run = null; srv.completed = "2026-12-12T03:00:00Z"; srv.reboot = "automatic";
    doc.getElementById("tab-soc").ls.click(); await flush();
    doc.getElementById("tab-noc").ls.click(); await flush();
    res.card_shown_when_nothing_needed = !!card() && /署名済みのコミッショニングに反映済みです/.test(card().textContent) &&
      /前回の組み直しの完了/.test(card().textContent);
    res.no_full_button_when_not_needed = rcButtons("組み直す").length === 0 && rcButtons("承認を更新").length === 1;
    const before = posts("/api/ops/recommission-start").length;
    press(rcButtons("承認を更新")[0]); await flush();
    const renewAsk = findAll(card(), x => x.className === "op-ask")[0];
    res.renew_confirmation_says_what_happens = !!renewAsk && /今の承認と入れ替えます/.test(renewAsk.textContent) &&
      /署名が 1 回/.test(renewAsk.textContent) && /再起動が 2 回/.test(renewAsk.textContent) && /自動で/.test(renewAsk.textContent) &&
      /取りやめる/.test(renewAsk.textContent) && posts("/api/ops/recommission-start").length === before;
    press(rcButtons("更新を始める")[0]); await flush();
    const renews = posts("/api/ops/recommission-start").slice(before);
    res.renew_one_post_with_mode_renew = renews.length === 1 && renews[0].csrf === "c" && renews[0].body === JSON.stringify({ mode: "renew" });
    srv.helper = "absent";
    await advance(30001);
    res.helper_absent_said_when_not_needed = card().textContent.indexOf(SENT.recommission_helper_absent) >= 0 &&
      rcButtons("承認を更新").length === 0;
    // A reboot stage with the automatic reboot (owner, 2026-12-12): the connection lost after it is the reboot,
    // said as such, never as "press again".
    const NO_SERVER = "UI サーバーに接続できなかったので";
    const REBOOTING = "再起動しています。起動したらログインし直してください。";
    const up = Object.assign({}, routes);
    const down = () => ["/api/view", "/api/ops/recommission-state", "/api/ops/records", "/api/ops/net-state", "/api/ops/bw-state"]
      .forEach(p => { routes[p] = () => ({ reject: true }); });
    const rebootStage = () => rcButtons("進める：" + LABELS.ops.recommission_stages.reboot_1)[0];
    srv.needed = true; srv.helper = "available"; srv.reboot = "automatic";
    srv.run = runOf("reboot_1", null, { cancellable: false });
    await advance(30001);
    press(rebootStage()); await flush();
    routes["/api/ops/recommission-next"] = () => { down(); return ok({ code: "recommission_reboot_soon", message: SENT.recommission_reboot_soon, request_id: "r35" }); };
    press(rcButtons("進める")[0]); await flush();
    await advance(5000); await advance(30001);
    res.reboot_answer_then_lost_connection_is_the_reboot = card().textContent.indexOf(SENT.recommission_reboot_soon) >= 0 &&
      /起動したらログインし直す/.test(card().textContent) && card().textContent.indexOf(NO_SERVER) < 0 && !rebootStage() &&
      connText().indexOf(REBOOTING) >= 0 && !/UI サーバーに接続できません/.test(connText());
    // Back up, nothing waiting: the flag is dropped, and a failure is said as before.
    Object.assign(routes, up);
    srv.run = runOf("reboot_1", null, { cancellable: false });
    srv.reboot = "by_hand";
    await advance(5000); await advance(30001);
    routes["/api/ops/recommission-next"] = () => ({ reject: true });
    press(rebootStage()); await flush();
    press(rcButtons("進める")[0]); await flush();
    res.other_failures_still_ask_to_press_again = card().textContent.indexOf(NO_SERVER) >= 0;
    // The request itself lost with the automatic reboot: the reboot again, not an error.
    srv.reboot = "automatic";
    await advance(30001);
    press(rebootStage()); await flush();
    press(rcButtons("進める")[0]); await flush();
    res.reboot_request_lost_is_the_reboot = /起動したらログインし直/.test(card().textContent) && card().textContent.indexOf(NO_SERVER) < 0 &&
      !rebootStage();
    // Waiting for a boot: a lost state read is not said again under the banner.
    srv.run = runOf("reboot_1", null, { waiting_for_boot: true, cancellable: false });
    srv.reboot = "by_hand";
    await advance(30001);
    down();
    await advance(30001);
    res.waiting_for_boot_suppresses_the_connection_error = /起動したらログインし直すと/.test(card().textContent) &&
      card().textContent.indexOf(NO_SERVER) < 0 && connText().indexOf(REBOOTING) >= 0 && !/UI サーバーに接続できません/.test(connText());
    Object.assign(routes, up);
    res.never_logged = said.length === 0 && !/[0-9a-f]{128}/.test(allText());
  } else if (mode === "mio") {
    // M.I.O. settings (D6 c, D7) against a scripted az-opsd: one press and one confirmation.
    await boot("live");
    const A = "a".repeat(64), B = "b".repeat(64);
    const srv = { settings: null, granted: false, pins: [{ name: "qwen3.5:2b", digest: A }, { name: "qwen3:1.7b", digest: B }] };
    const effective = () => !srv.settings ? { route: "local", models: srv.pins.map(p => p.name), reason: null }
      : srv.settings.route === "none" ? { route: "none", models: [], reason: "model_off_by_operator" }
      : { route: "local", models: srv.settings.models, reason: null };
    routes["/api/ops/mio-settings"] = () => ok({ code: "mio_settings_read", message: SENT.mio_settings_read, data: {
      pins: { state: "loaded", models: srv.pins },
      settings: srv.settings ? Object.assign({ state: "loaded" }, srv.settings) : { state: "absent", route: null, models: [] },
      effective: effective(), allowed_models: ["qwen3.5:2b", "qwen3:1.7b"], advice_unit: srv.granted ? "granted" : "not_granted",
      model_host: "not_in_this_build", external: "not_available" } });
    routes["/api/ops/mio-settings-set"] = o => {
      const b = JSON.parse(o.body); srv.settings = { route: b.route, models: b.models };
      return ok({ code: "mio_settings_saved", message: SENT.mio_settings_saved, request_id: "r40", data: { settings: srv.settings } }); };
    routes["/api/ops/records"] = () => ok(RECORDS);
    doc.getElementById("tab-mio").ls.click(); await flush();
    const P = () => panel("mio");
    const btn = caption => findAll(P(), x => x.tag === "button" && x.textContent === caption);
    const radio = v => findAll(P(), x => x.tag === "input" && x.type === "radio" && x.value === v)[0];
    const box = name => findAll(P(), x => x.tag === "input" && x.type === "checkbox" && x.dataset.focusKey === "mio-model-" + name)[0];
    const earlier = name => findAll(findAll(P(), x => x.tag === "li" && /\bmio-model\b/.test(x.className) &&
      findAll(x, y => y.className === "mio-name" && y.textContent === name).length)[0], x => x.tag === "button" && x.textContent === "先に試す")[0];
    const posts = () => calls.filter(c => c.path === "/api/ops/mio-settings-set" && c.method === "POST");
    res.own_screen_with_hash = !P().hidden && loc.hash === "#mio" && /M\.I\.O\. 設定/.test(P().textContent);
    res.state_read_on_entering = calls.some(c => c.path === "/api/ops/mio-settings" && c.method === "GET");
    res.state_card_says_unit_and_host_not_granted = /動かす許可が出ていません/.test(P().textContent) &&
      /この版にはまだありません/.test(P().textContent) && /HG-05/.test(P().textContent) && /M\.I\.O\. 助言のユニットは動いていません/.test(P().textContent);
    res.state_card_says_what_is_used_next = /qwen3\.5:2b → qwen3:1\.7b の順に試す/.test(P().textContent) && /sha256:aaaaaaaaaaaa/.test(P().textContent);
    res.edge_alone_decides_said = /判断と遮断は Edge だけが行います/.test(P().textContent);
    res.external_shown_and_disabled = !!radio("external") && radio("external").disabled === true &&
      /外部の AI（使う許可の仕組みができるまで選べません）/.test(P().textContent);
    res.form_preset_to_what_is_used = radio("local").checked === true && radio("none").checked === false &&
      box("qwen3.5:2b").checked === true && box("qwen3:1.7b").checked === true;
    res.apply_disabled_until_a_change = btn("反映").length === 1 && btn("反映")[0].disabled === true && btn("今の設定に戻す")[0].disabled === true;
    radio("external").ls.change(); await flush();
    res.external_cannot_be_picked = radio("local").checked === true && radio("external").checked === false;
    // A change, then 今の設定に戻す: back to what is used, nothing sent.
    radio("none").ls.change(); await flush();
    res.change_said_not_applied = /変更はまだ反映していません/.test(P().textContent) && btn("反映")[0].disabled === false &&
      box("qwen3.5:2b").disabled === true;
    press(btn("今の設定に戻す")[0]); await flush();
    res.reset_returns_to_current = radio("local").checked === true && btn("反映")[0].disabled === true && posts().length === 0;
    // Order: qwen3:1.7b first.
    press(earlier("qwen3:1.7b")); await flush();
    const orders = findAll(P(), x => x.className === "mio-order").map(x => x.textContent).join(",");
    res.reorder_moves_the_model = orders === "1.,2." && findAll(P(), x => x.className === "mio-name")[0].textContent === "qwen3:1.7b";
    // No model ticked: apply stays off and says why.
    box("qwen3:1.7b").ls.change(); await flush(); box("qwen3.5:2b").ls.change(); await flush();
    res.local_needs_one_model = btn("反映")[0].disabled === true && /モデルを 1 つ以上選んでください/.test(P().textContent);
    box("qwen3:1.7b").ls.change(); await flush(); box("qwen3.5:2b").ls.change(); await flush();
    // 反映: one press opens one confirmation and sends nothing.
    press(btn("反映")[0]); await flush();
    const ask = findAll(P(), x => x.className === "op-ask")[0];
    res.first_press_sends_nothing = posts().length === 0;
    res.confirmation_says_change_and_undo = !!ask && /「端末内モデル（qwen3\.5:2b → qwen3:1\.7b の順に試す）」から「端末内モデル（qwen3:1\.7b → qwen3\.5:2b の順に試す）」に変えます/.test(ask.textContent) &&
      /元に戻すときは/.test(ask.textContent) && /Edge だけ/.test(ask.textContent);
    res.no_typed_word = findAll(P(), x => x.tag === "input" && x.type !== "radio" && x.type !== "checkbox").length === 0;
    await advance(5000);
    res.confirmation_survives_repaint = btn("反映する").length === 1;
    // The session is enough (owner, 2026-12-12): 反映する sends at once, no login step.
    press(btn("反映する")[0]); await flush();
    const sent = posts();
    res.session_only_no_login_step = sent.length === 1 && !/ログイン/.test(P().textContent);
    res.one_post_with_csrf_route_and_order = sent.length === 1 && sent[0].csrf === "c" &&
      sent[0].body === JSON.stringify({ route: "local", models: ["qwen3:1.7b", "qwen3.5:2b"] }) && !/digest/.test(sent[0].body);
    res.saved_sentence_and_state_reread = P().textContent.indexOf(SENT.mio_settings_saved) >= 0 &&
      /この画面で反映した設定（端末内モデル（qwen3:1\.7b → qwen3\.5:2b の順に試す））/.test(P().textContent) &&
      btn("反映")[0].disabled === true && calls.some(c => c.path === "/api/ops/records");
    // モデルなし: one press, one confirmation, one POST with no model.
    radio("none").ls.change(); await flush();
    press(btn("反映")[0]); await flush();
    res.none_confirmation = /「モデルなし」に変えます/.test(findAll(P(), x => x.className === "op-ask")[0].textContent);
    press(btn("反映する")[0]); await flush();
    res.none_one_post = posts().length === 2 && posts()[1].body === JSON.stringify({ route: "none", models: [] }) &&
      /運用者が「モデルなし」を選んでいる/.test(P().textContent);
    // やめる sends nothing.
    radio("local").ls.change(); await flush();
    press(btn("反映")[0]); await flush(); press(btn("やめる")[0]); await flush();
    res.cancel_sends_nothing = posts().length === 2 && btn("反映する").length === 0;
    // Granted: the warning goes.
    srv.granted = true;
    doc.getElementById("tab-soc").ls.click(); await flush(); doc.getElementById("tab-mio").ls.click(); await flush();
    res.granted_said = /今回の起動で動かす許可が出ています/.test(P().textContent) && !/M\.I\.O\. 助言のユニットは動いていません/.test(P().textContent);
    res.never_logged = said.length === 0;
  } else if (mode === "demo") {
    await boot("fixture");
    const demo = () => ({ status: 409, body: { code: "demo_no_operations", message: SENT.demo_no_operations } });
    routes["/api/ops/service-restart"] = demo; routes["/api/ops/ap-details"] = demo; routes["/api/ops/records"] = demo;
    routes["/api/ops/net-state"] = demo; routes["/api/ops/bw-state"] = demo; routes["/api/ops/mio-settings"] = demo;
    press(buttons("sustainment", "再起動")[0]); await flush();
    press(buttons("sustainment", "再起動する")[0]); await flush();
    const viewsBefore = calls.filter(c => c.path === "/api/view").length;
    res.demo_restart_sentence = panel("sustainment").textContent.indexOf(SENT.demo_no_operations) >= 0;
    res.demo_restart_does_nothing_else = calls.filter(c => c.path === "/api/view").length === viewsBefore &&
      calls.filter(c => c.path === "/api/ops/records").length === 0;
    doc.getElementById("tab-noc").ls.click(); await flush();
    press(buttons("noc", "接続用のパスワードを表示")[0]); await flush();
    res.demo_ap_sentence_only = panel("noc").textContent.indexOf(SENT.demo_no_operations) >= 0 &&
      findAll(panel("noc"), x => x.className === "qr-d").length === 0 && buttons("noc", "接続用のパスワードを表示").length === 1 &&
      calls.filter(c => c.path === "/api/ops/records").length === 0;
    const netCard = findAll(panel("noc"), x => x.tag === "article" && /\bnet-card\b/.test(x.className))[0];
    res.demo_net_sentence_only = !!netCard && netCard.textContent.indexOf(SENT.demo_no_operations) >= 0 &&
      findAll(netCard, x => x.tag === "select" || x.tag === "button").length === 0 &&
      calls.filter(c => c.path.indexOf("/api/ops/net-") === 0 && c.method === "POST").length === 0;
    const bwCard = findAll(panel("noc"), x => x.tag === "article" && /\bbw-card\b/.test(x.className))[0];
    res.demo_bw_sentence_only = !!bwCard && bwCard.textContent.indexOf(SENT.demo_no_operations) >= 0 &&
      findAll(bwCard, x => x.tag === "select" || x.tag === "button" || x.tag === "input").length === 0 &&
      calls.filter(c => c.path === "/api/ops/bw-set").length === 0;
    res.demo_never_shows_the_bar = doc.getElementById("net-bar").hidden !== false && doc.getElementById("net-bar").textContent === "";
    doc.getElementById("tab-recovery").ls.click(); await flush();
    res.demo_records_sentence = panel("recovery").textContent.indexOf(SENT.demo_no_operations) >= 0;
    doc.getElementById("tab-mio").ls.click(); await flush();
    res.demo_mio_sentence_only = panel("mio").textContent.indexOf(SENT.demo_no_operations) >= 0 &&
      findAll(panel("mio"), x => x.tag === "input" || x.tag === "button").length === 0 &&
      calls.filter(c => c.path === "/api/ops/mio-settings-set").length === 0;
  }
  process.stdout.write(JSON.stringify(res) + "\n");
})().catch(e => { process.stdout.write(JSON.stringify({ harness_error: String(e && e.stack || e) }) + "\n"); });
