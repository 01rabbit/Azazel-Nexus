// Drives the real app.js through the console's operations (ADR-0028 D6 b, D7) against a
// stub DOM and a scripted fetch. Prints one JSON object of named checks (true = held).
// Usage: node ui_ops_harness.js app.js labels.json model.json
const fs = require("fs"), vm = require("vm");
const [,, jsPath, labelsPath, modelPath] = process.argv;
const BASE = JSON.parse(fs.readFileSync(modelPath, "utf8")), LABELS = JSON.parse(fs.readFileSync(labelsPath, "utf8"));
class N {
  constructor(tag) { this.tag = tag; this.children = []; this._t = ""; this.hidden = false; this.className = ""; this.attrs = {};
    this.ls = {}; this.value = ""; this.dataset = {}; this.disabled = false; this.type = ""; this.tabIndex = 0; }
  get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  appendChild(c) { this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); }
  set textContent(v) { this.children = []; this._t = String(v); }
  get textContent() { return this._t + this.children.map(c => c.textContent).join(""); }
  setAttribute(k, v) { this.attrs[k] = v; } getAttribute(k) { return this.attrs[k]; }
  addEventListener(t, f) { this.ls[t] = f; } focus() {} closest() { return null; } querySelectorAll() { return []; }
}
const nodes = {}, listeners = {};
const doc = { hidden: false, getElementById: id => nodes[id] || (nodes[id] = new N(id)), createElement: t => new N(t),
  createTextNode: s => { const n = new N("#t"); n._t = String(s); return n; },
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
const press = b => b.ls.click();
const opsCalls = () => calls.filter(c => c.path.indexOf("/api/ops/") === 0);
const allText = () => ["integrated", "soc", "noc", "loop", "sustainment", "recovery"].map(n => panel(n).textContent).join("\n");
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
  ["integrated", "soc", "noc", "loop", "sustainment", "recovery"].forEach(n => { doc.getElementById("tab-" + n); doc.getElementById("panel-" + n); });
  if (mode === "live") {
    await boot("live");
    res.screens_render = !/この画面を表示できません/.test(allText());
    // Only units from RESTARTABLE_UNITS that are failed or stopped get a button.
    const tiles = findAll(panel("sustainment"), x => x.tag === "li" && /\bu\b/.test(x.className));
    const withButton = tiles.filter(t => findAll(t, x => x.tag === "button" && x.textContent === "再起動").length)
      .map(t => findAll(t, x => x.className === "u-name")[0].textContent).sort();
    res.only_listed_units_get_a_button = JSON.stringify(withButton) === JSON.stringify(["edge-intaked", "knowledge-lited"]);
    res.recovery_offers_restart_for_the_failed_listed_unit = buttons("recovery", "再起動").length === 1;
    // One press opens one confirmation and sends nothing.
    let answer = () => ok({ code: "restart_requested", message: SENT.restart_requested, request_id: "r9" });
    routes["/api/ops/service-restart"] = () => answer();
    routes["/api/ops/records"] = () => ok(RECORDS);
    press(buttons("sustainment", "再起動")[0]);
    await flush();
    res.first_press_sends_nothing = opsCalls().length === 0;
    const ask = findAll(panel("sustainment"), x => x.className === "op-ask")[0];
    res.confirmation_says_what_changes_and_how_undone = !!ask && /edge-intaked/.test(ask.textContent) && /起動し直します/.test(ask.textContent) && /元に戻す/.test(ask.textContent);
    res.no_typed_word = findAll(panel("sustainment"), x => x.tag === "input").length === 0;
    await advance(5000);  // the periodic repaint keeps the confirmation open
    res.confirmation_survives_repaint = buttons("sustainment", "再起動する").length === 1;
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
    press(buttons("noc", "接続情報を表示")[0]); await flush();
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
    res.passphrase_not_kept_on_return = allText().indexOf(PASS) < 0 && buttons("noc", "接続情報を表示").length === 1;
    // An answer that arrives after the operator left is dropped.
    hold = { answer: ok({ code: "ap_details_shown", message: SENT.ap_details_shown, data: { ssid: "s", passphrase: PASS, security: null, qr_rows: QR } }) };
    press(buttons("noc", "接続情報を表示")[0]); await flush();
    doc.getElementById("tab-sustainment").ls.click(); await flush();
    hold.release(); await flush();
    doc.getElementById("tab-noc").ls.click(); await flush();
    res.late_answer_after_leaving_dropped = allText().indexOf(PASS) < 0;
    // The details hide themselves after two minutes on the screen.
    hold = null;
    press(buttons("noc", "接続情報を表示")[0]); await flush();
    const shown = allText().indexOf(PASS) >= 0;
    await advance(120000);
    res.ap_hides_itself = shown && allText().indexOf(PASS) < 0;
    // Logout drops it too.
    press(buttons("noc", "接続情報を表示")[0]); await flush();
    routes["/api/session"] = () => ok({ authenticated: false, login_token: "t" });
    doc.getElementById("logout").ls.click(); await flush();
    res.logout_drops_passphrase = allText().indexOf(PASS) < 0;
    res.never_logged = said.every(s => s.indexOf(PASS) < 0) && said.length === 0;
  } else if (mode === "demo") {
    await boot("fixture");
    const demo = () => ({ status: 409, body: { code: "demo_no_operations", message: SENT.demo_no_operations } });
    routes["/api/ops/service-restart"] = demo; routes["/api/ops/ap-details"] = demo; routes["/api/ops/records"] = demo;
    press(buttons("sustainment", "再起動")[0]); await flush();
    press(buttons("sustainment", "再起動する")[0]); await flush();
    const viewsBefore = calls.filter(c => c.path === "/api/view").length;
    res.demo_restart_sentence = panel("sustainment").textContent.indexOf(SENT.demo_no_operations) >= 0;
    res.demo_restart_does_nothing_else = calls.filter(c => c.path === "/api/view").length === viewsBefore &&
      calls.filter(c => c.path === "/api/ops/records").length === 0;
    doc.getElementById("tab-noc").ls.click(); await flush();
    press(buttons("noc", "接続情報を表示")[0]); await flush();
    res.demo_ap_sentence_only = panel("noc").textContent.indexOf(SENT.demo_no_operations) >= 0 &&
      findAll(panel("noc"), x => x.className === "qr-d").length === 0 && buttons("noc", "接続情報を表示").length === 1 &&
      calls.filter(c => c.path === "/api/ops/records").length === 0;
    doc.getElementById("tab-recovery").ls.click(); await flush();
    res.demo_records_sentence = panel("recovery").textContent.indexOf(SENT.demo_no_operations) >= 0;
  }
  process.stdout.write(JSON.stringify(res) + "\n");
})().catch(e => { process.stdout.write(JSON.stringify({ harness_error: String(e && e.stack || e) }) + "\n"); });
