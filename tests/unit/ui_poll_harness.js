// Drives the real app.js against a stub DOM and a scripted fetch. Prints one JSON object of named checks.
const fs = require("fs"), vm = require("vm"), path = require("path");
const [,, jsPath, labelsPath, modelPath] = process.argv;
const MODEL = JSON.parse(fs.readFileSync(modelPath, "utf8")), LABELS = JSON.parse(fs.readFileSync(labelsPath, "utf8"));
class N {
  constructor(tag) { this.tag = tag; this.children = []; this.hidden = false; this.className = ""; this.attrs = {}; this.ls = {}; this.value = ""; this.dataset = {};
    this.parentNode = null; this.nodeValue = null; }
  // Enough of the DOM for the page's patching redraw: node types, text nodes as children, attributes, replaceChild.
  get nodeType() { return this.tag === "#t" ? 3 : 1; }
  get nodeName() { return this.tag === "#t" ? "#text" : this.tag.toUpperCase(); }
  get childNodes() { return this.children; }
  get firstChild() { return this.children[0] || null; }
  detach(c) { if (c.parentNode) { c.parentNode.children = c.parentNode.children.filter(x => x !== c); } c.parentNode = null; }
  appendChild(c) { this.detach(c); this.children.push(c); c.parentNode = this; return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); c.parentNode = null; }
  replaceChild(n, o) { this.detach(n); const i = this.children.indexOf(o); this.children[i] = n; n.parentNode = this; o.parentNode = null; return o; }
  set textContent(v) { this.children.forEach(c => { c.parentNode = null; }); this.children = [];
    if (this.tag === "#t") { this.nodeValue = String(v); return; }
    if (String(v) !== "") { const t = new N("#t"); t.nodeValue = String(v); this.appendChild(t); } }
  get textContent() { return this.tag === "#t" ? this.nodeValue : this.children.map(c => c.textContent).join(""); }
  get innerText() { return this.textContent; }
  get attributes() { return Object.keys(this.attrs).map(name => ({ name, value: this.attrs[name] })); }
  setAttribute(k, v) { this.attrs[k] = String(v); } getAttribute(k) { return this.attrs[k]; } removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { this.ls[t] = f; } focus() {} closest() { return null; } querySelectorAll() { return []; }
}
const listeners = {};
const nodes = {}; const doc = { hidden: false, getElementById: id => nodes[id] || (nodes[id] = new N(id)), createElement: t => new N(t),
  createTextNode: s => { const n = new N("#t"); n.nodeValue = String(s); return n; }, addEventListener() {} };
let clock = 1e12, timers = [], timerSequence = 0;
const sandbox = { Node: N, document: doc, window: { scrollY: 0, scrollTo() {} }, console,
  performance: { now: () => clock - 1e12 },
  setTimeout: (f, ms) => { const t = { f, at: clock + ms, id: ++timerSequence }; timers.push(t); return t.id; },
  clearTimeout: id => { timers = timers.filter(t => t.id !== id); },
  Date: class extends Date { static now() { return clock; } }, AbortController, Promise, JSON, Object, Array, Math, String, Number, isNaN, isFinite, Error };
let script = {}; // path -> async function(opts) -> {status, body|invalid}
sandbox.fetch = async (p, o) => { const h = script[p]; if (!h) throw new TypeError("no route " + p); const r = await h(o);
  if (r.reject) throw new TypeError("net"); return { status: r.status, json: async () => { if (r.invalid) throw new SyntaxError("bad"); return r.body; } }; };
vm.createContext(sandbox); vm.runInContext(fs.readFileSync(jsPath, "utf8"), sandbox);
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r)); };
const advance = async ms => { clock += ms; const due = timers.filter(t => t.at <= clock); timers = timers.filter(t => t.at > clock); for (const t of due) t.f(); await flush(); };
const T = id => doc.getElementById(id).textContent;
// The page's screens (ADR-0019). The environment may name others; the checks
// themselves do not change.
const env = process.env;
const PANELS = (env.UI_PANELS || "integrated,soc,noc,loop,sustainment,recovery,mio").split(",");
const OBS_PANELS = (env.UI_OBSERVATION_PANELS || "soc,noc").split(",");
const SOC_PANEL = env.UI_SOC_PANEL || "soc";
const LAYOUT_ON = env.UI_LAYOUT_ON || "全件をカードで表示";   // shown while the incident table is on
const LAYOUT_OFF = env.UI_LAYOUT_OFF || "一覧表に戻す";       // shown while it is off
const TABLE_BY_DEFAULT = (env.UI_TABLE_BY_DEFAULT || "1") === "1";
const panelChars = () => PANELS.map(n => T("panel-" + n).length).reduce((a, b) => a + b, 0);
const obsText = () => OBS_PANELS.map(n => T("panel-" + n)).join("\n");
const ok = (b) => ({ status: 200, body: b });
const res = {};
(async () => {
  let view = () => ok(MODEL), gate = null;
  script = { "/static/labels.json": async () => ok(LABELS), "/api/session": async () => ok({ authenticated: true, csrf: "c" }),
    "/api/view": async () => (gate ? gate() : view()), "/api/logout": async () => ok({ authenticated: false }) };
  sandbox.document.getElementById("logout"); doc.getElementById("tab-" + PANELS[0]);
  // fire DOMContentLoaded handler registered via document.addEventListener: grab it by re-running with spy
  doc.addEventListener = (type, listener) => { listeners[type] = listener; };
  vm.runInContext(fs.readFileSync(jsPath, "utf8"), sandbox);
  const start = listeners.DOMContentLoaded;
  PANELS.forEach(n => { doc.getElementById("tab-" + n); doc.getElementById("panel-" + n); });
  if (process.env.MODE === "start_retry") {
    let n = 0; script["/static/labels.json"] = async () => (n++ < 1 ? { reject: true } : ok(LABELS));
    script["/api/session"] = async () => ok({ authenticated: false, login_token: "t" });
    start(); await flush();
    res.start_fail_flagged = /更新停止/.test(T("conn"));
    res.conn_debug = T("conn").slice(0, 40);
    await advance(5000);
    res.start_retried_and_cleared = !/更新停止/.test(T("conn")) && doc.getElementById("login").hidden === false;
    console.log(JSON.stringify(res)); return;
  }
  if (process.env.MODE === "unauth") {
    start(); await flush(); view = () => ({ status: 401, body: { error: "login_required" } });
    script["/api/session"] = async () => ok({ authenticated: false, login_token: "t" });
    await advance(5000);
    res.s401_login_and_cleared = doc.getElementById("login").hidden === false && panelChars() === 0 && T("live") === "" && doc.getElementById("panels").hidden === true;
    console.log(JSON.stringify(res)); return;
  }
  if (process.env.MODE === "observation_freshness") {
    const fresh = Object.assign({}, MODEL, { sections: Object.assign({}, MODEL.sections, {
      enforcement: { commissioning_record: "verified_observation" },
      observation: { available: true, status: "ready", reason_code: "unique_signed_observation_match", valid_for_ms: 1000 },
    }) });
    const verified = () => obsText().includes("verified_observation");
    const ready = () => obsText().includes("unique_signed_observation_match");
    view = () => ok(fresh);
    start(); await flush();
    res.fresh_observation_shown = verified() && ready();
    await advance(1000);
    res.readiness_expires_before_poll = !verified() && !ready() && obsText().includes("observation_status_stale");

    let release;
    gate = () => new Promise(done => { release = done; });
    await advance(4000);
    res.in_flight_poll_still_unavailable = !verified() && !ready();
    await advance(1200);
    gate = null; release(ok(fresh)); await flush();
    res.delayed_response_cannot_extend_readiness = !verified() && !ready();

    listeners.visibilitychange(); await flush();
    res.visible_tab_uses_fresh_response = verified() && ready();
    doc.hidden = true; listeners.visibilitychange();
    res.hidden_tab_withdraws_ready_immediately = !verified() && !ready();
    view = () => ({ status: 503, body: {} });
    doc.hidden = false; listeners.visibilitychange(); await flush();
    res.failed_resume_poll_keeps_observation_unavailable = !verified() && !ready() && /更新停止/.test(T("conn"));
    console.log(JSON.stringify(res)); return;
  }
  if (process.env.MODE === "mio_advice") {
    // ADR-0030 D9: the selected incident's card shows its M.I.O. advice, advice only.
    const find = (n, f) => { if (f(n)) return n; for (const c of n.children) { const r = find(c, f); if (r) return r; } return null; };
    const panel = () => doc.getElementById("panel-" + SOC_PANEL);
    const click = key => find(panel(), n => n.dataset && n.dataset.focusKey === key).ls.click();
    const shows = (w) => panel().textContent.includes(w);
    start(); await flush();
    if (!TABLE_BY_DEFAULT) click("layout");
    click("incident:inc-00000000000000b2");
    res.model_label = shows("AI 助言（M.I.O. 経由・端末内モデル・未検証）") && shows("qwen3.5:2b");
    res.advice_only = shows("助言のみ・判断は Edge と運用者");
    res.unverified_listed = shows("入力に無い値があります") && shows("ポート 8443");
    res.parts_shown = shows("仮説（M.I.O.・未検証）") && shows("M.I.O. が勧める確認") && shows("T1059");
    res.no_done_words = !/contained|blocked|遮断しました|隔離しました|封じ込め/.test(panel().textContent);
    click("incident:inc-00000000000000a1");
    res.deterministic_label = shows("決定論の案内（M.I.O.・モデルなし）") && shows("モデルの固定ファイルが無い");
    click("incident:inc-00000000000000c3");
    res.none_yet = shows("このインシデントへの助言はまだありません");
    console.log(JSON.stringify(res)); return;
  }
  if (process.env.MODE === "soc_state") {
    // #419 selection/layout state and #416 stale/refusal handling must not leak into one another.
    const row = id => ({ incident_id: id, state: "open", most_severe: 1, last_seen: 1 });
    const withRows = ids => { const m = JSON.parse(JSON.stringify(MODEL)); m.sections = m.sections || {};
      m.sections.edge_loop = { intake: { status: "ok" }, recent: { status: "ok", snapshot: { incidents: ids.map(row) } } }; return m; };
    const find = (n, f) => { if (f(n)) return n; for (const c of n.children) { const r = find(c, f); if (r) return r; } return null; };
    const panel = () => doc.getElementById("panel-" + SOC_PANEL);
    const click = key => find(panel(), n => n.dataset && n.dataset.focusKey === key).ls.click();
    const shows = (w) => panel().textContent.includes(w);
    view = () => ok(withRows(["inc-a", "inc-b"]));
    start(); await flush();
    if (!TABLE_BY_DEFAULT) click("layout");
    click("incident:inc-a");
    res.selected_detail_shown = shows("インシデント inc-a") && shows(LAYOUT_ON);
    view = () => ({ status: 503, body: {} }); await advance(5000);
    res.temp_failure_keeps_selection_and_layout = shows("インシデント inc-a") && shows(LAYOUT_ON) && /更新停止/.test(T("conn"));
    view = () => ok(withRows(["inc-b"])); await advance(5000);
    res.vanished_target_not_replaced = shows("現在の保持一覧にありません") && !shows("インシデント inc-a") && !shows("インシデント inc-b");
    view = () => ok(withRows(["inc-a", "inc-b"])); await advance(5000);
    res.reappearing_target_selection_kept = shows("インシデント inc-a");
    view = () => ({ status: 403, body: {} }); await advance(5000);
    res.s403_clears_everything = panelChars() === 0;
    view = () => ok(withRows(["inc-a", "inc-b"])); await advance(5000);
    res.after403_layout_and_selection_reset = TABLE_BY_DEFAULT ? shows(LAYOUT_ON) && !shows(LAYOUT_OFF)
      : shows(LAYOUT_OFF) && !shows(LAYOUT_ON);
    if (!TABLE_BY_DEFAULT) click("layout");
    res.after403_no_selected_detail = shows("一覧からインシデントを選んで") && !shows("選択した行は現在の保持一覧にありません");
    click("incident:inc-b"); view = () => ({ status: 401, body: {} }); script["/api/session"] = async () => ok({ authenticated: false, login_token: "t" });
    await advance(5000);
    res.s401_clears_panels = panelChars() === 0;
    console.log(JSON.stringify(res)); return;
  }
  start(); await flush();
  res.initial_valid = panelChars() > 0 && /最終取得/.test(T("conn"));
  const okConn = T("conn"), chars0 = panelChars();
  view = () => ({ status: 500, body: { error: "SECRET-DETAIL" } }); await advance(5000);
  res.temp_keeps_content = panelChars() > 0 && /更新停止/.test(T("conn")) && /現在の状態を確認できたものではありません/.test(T("conn"));
  res.temp_last_ok_not_advanced = T("conn").includes(new Date(1e12).toLocaleTimeString("ja-JP"));
  res.no_secret = !T("conn").includes("SECRET-DETAIL") && !T("panels").includes("SECRET-DETAIL");
  view = () => ok(MODEL); await advance(5000);
  res.recovers = /最終取得/.test(T("conn")) && !/更新停止/.test(T("conn"));
  for (const [name, r] of [["s404", { status: 404, body: {} }], ["badjson", { status: 200, invalid: true }], ["wrongschema", ok({ schema: "x", sections: {}, pending: {} })], ["s400", { status: 400, body: {} }], ["net", { reject: true }]]) {
    view = () => r; await advance(5000);
    res[name + "_keeps_and_flags"] = panelChars() > 0 && /更新停止/.test(T("conn"));
    view = () => ok(MODEL); await advance(5000);
  }
  view = () => ({ status: 403, body: {} }); await advance(5000);
  res.s403_discards = panelChars() === 0 && /破棄/.test(T("conn")) && T("live") === "" && doc.getElementById("panels").hidden === true;
  view = () => ok(MODEL); await advance(5000);
  res.after403_restores = panelChars() > 0 && doc.getElementById("panels").hidden === false;
  // late response after logout must not repaint
  let release; gate = () => new Promise(r => { release = () => r(ok(MODEL)); });
  await advance(5000); // poll in flight, waiting
  script["/api/session"] = async () => ok({ authenticated: false, login_token: "t" });
  doc.getElementById("logout").ls.click(); await flush();
  gate = null; release(); await flush(); await advance(5000);
  res.late_after_logout_no_repaint = panelChars() === 0 && T("live") === "" && doc.getElementById("login").hidden === false;
  console.log(JSON.stringify(res));
})().catch(e => { console.log(JSON.stringify({ harness_error: String(e && e.stack || e) })); });
