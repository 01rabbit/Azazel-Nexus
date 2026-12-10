// OBSIDIAN field console (prototype). Builds the page from /api/dashboard,
// /api/state and /api/net. The five Field COP screens (#535) are drawn by
// cop.js. Text from the host is always set as text, never
// parsed as HTML.
"use strict";

const TOKEN = document.querySelector('meta[name="field-console-token"]').content;
const UNKNOWN = "不明";

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}
const show = (v) => (v === null || v === undefined || v === "" ? UNKNOWN : String(v));
const badge = (tone, word) => h("span", { class: `badge tone-${tone}` }, word);

async function api(path, body) {
  const init = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Field-Console-Token": TOKEN },
    body: JSON.stringify(body),
  };
  const res = await fetch(path, { cache: "no-store", credentials: "same-origin", ...init });
  const value = await res.json().catch(() => ({ error: "応答が読めません。" }));
  return { ok: res.ok, status: res.status, value };
}

// -- detail level and display mode ------------------------------------------------
// 現場 (field) by default with 詳細 (detail) one press away, and 昼 (light, the
// default) or 夜 (dark), as on the Field COP. Presentation only, kept in memory.
const view = { level: "field", mode: "day" };
function applyView() {
  // The pilot's Firefox reports no coarse pointer while its touch screen works
  // (Field COP measurement, 2026-12-09): touch points count as well.
  const coarse = Boolean(window.matchMedia && window.matchMedia("(pointer: coarse)").matches) ||
    (typeof navigator !== "undefined" && navigator.maxTouchPoints > 0);
  document.documentElement.className = `view-${view.level} mode-${view.mode}${coarse ? " pointer-coarse" : ""}`;
  for (const m of ["day", "night"]) {
    document.getElementById(`mode-${m}`).setAttribute("aria-pressed", view.mode === m ? "true" : "false");
  }
  for (const v of ["field", "analyst"]) {
    document.getElementById(`view-${v}`).setAttribute("aria-pressed", view.level === v ? "true" : "false");
  }
  if (window.FieldCop) window.FieldCop.setView(view.level);
}
function setLevel(level) { view.level = level; applyView(); }
for (const m of ["day", "night"]) {
  document.getElementById(`mode-${m}`).addEventListener("click", () => { view.mode = m; applyView(); });
}
for (const v of ["field", "analyst"]) {
  document.getElementById(`view-${v}`).addEventListener("click", () => setLevel(v));
}
if (window.matchMedia) {
  const mq = window.matchMedia("(pointer: coarse)");
  if (mq.addEventListener) mq.addEventListener("change", applyView);
}
applyView();

// -- tabs ----------------------------------------------------------------------
// The five Field COP screens share one read (/api/dashboard); the linked loop
// reads /api/state; network roles read /api/net when opened.
const COP_TABS = new Set(["dashboard", "soc", "noc", "sustainment", "recovery"]);
const tabs = [...document.querySelectorAll('[role="tab"]')];
let current = "dashboard";
let pollTimer = null;
function schedule() {
  clearTimeout(pollTimer);
  const ms = COP_TABS.has(current) ? 5000 : current === "loop" ? 10000 : 0;
  if (!ms) return;
  pollTimer = setTimeout(async () => {
    await (COP_TABS.has(current) ? refreshDashboard() : refresh());
    schedule();
  }, ms);
}
function select(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on ? "true" : "false");
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
  }
  const name = tab.id.replace(/^tab-/, "");
  if (name !== current) window.scrollTo(0, 0);
  current = name;
  // The address follows the screen, so a reload stays where the user is.
  if (location.hash !== `#${name}`) history.replaceState(null, "", `#${name}`);
  document.getElementById("conn").replaceChildren();
  if (name === "net") loadNet();
  else if (name === "mio") loadMio();
  else if (COP_TABS.has(name)) refreshDashboard();
  else refresh();
  schedule();
}
function go(name) {
  const tab = document.getElementById(`tab-${name}`);
  if (tab) { select(tab); tab.focus(); }
}
tabs.forEach((t, i) => {
  t.addEventListener("click", () => select(t));
  t.addEventListener("keydown", (e) => {
    const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = tabs[(i + step + tabs.length) % tabs.length];
    next.focus();
    select(next);
  });
});

// -- views 1-5: the Field COP screens (drawn by cop.js) ----------------------------
const dash = { labels: null, model: null, lastOk: null, fail: null, advice: null, loop: null };
if (window.FieldCop) window.FieldCop.hooks({ go, applyView: (level) => setLevel(level) });

function originLine() {
  const box = document.getElementById("origin");
  const m = dash.model;
  if (!m) { box.replaceChildren(); return; }
  const origin = m.origin || {};
  const parts = [];
  if (origin.kind === "fixture") {
    parts.push(h("p", { class: "banner" }, "保存済みの記録を表示しています（fixture）。このノードの今の状態ではありません。"));
  } else {
    parts.push(h("p", { class: "small analyst-only" }, `出所：このノードの ${show(origin.reader)}（${show(origin.account)} で読取）と、この画面が直接読んだ資源`));
  }
  if (m.read_model && m.read_model.status !== "read") {
    parts.push(h("p", { class: "banner bad" }, "状態の読み取りモデルを取得できません。状態はすべて「不明」として扱います。"));
  }
  box.replaceChildren(...parts);
}

function connLine() {
  const box = document.getElementById("conn");
  if (!COP_TABS.has(current)) return;
  if (dash.fail) {
    const kept = dash.model && dash.lastOk
      ? `下の内容は ${new Date(dash.lastOk).toLocaleTimeString("ja-JP")} に取得した前回の表示です。現在の状態を確かめたものではありません。`
      : "表示できる前回の内容はありません。";
    box.replaceChildren(h("p", { class: "banner bad" }, `更新停止：${dash.fail}${kept}自動で再試行しています。`));
  } else if (dash.lastOk) {
    box.replaceChildren(h("span", { class: "small" }, `最終取得：${new Date(dash.lastOk).toLocaleTimeString("ja-JP")}`));
  }
}

function drawUnread() {
  for (const name of COP_TABS) {
    const panel = document.getElementById(`panel-${name}`);
    if (panel.querySelector(".headline, .card")) continue;
    panel.replaceChildren(h("div", { class: "headline tone-unknown" },
      h("div", { class: "headline-body" }, h("p", { class: "headline-text" }, "状態を読めていません"),
        h("p", { class: "headline-where" }, "読めるまでは、どの項目も正常とは扱いません。"))));
  }
}

async function refreshDashboard() {
  const started = { wall: Date.now(), monotonic: performance.now() };
  try {
    if (!dash.labels) {
      const l = await api("/static/labels.json");
      if (!l.ok || !l.value || !l.value.words) throw new Error("labels");
      dash.labels = l.value;
    }
    const { ok, value } = await api("/api/dashboard");
    if (!ok) {
      dash.fail = value && value.error ? value.error : "サーバーから状態を読めませんでした。";
    } else if (!value || value.schema !== "azazel-nexus/ui-model/1" || typeof value.sections !== "object") {
      dash.fail = "応答の形式が想定と違うため、表示に使いませんでした。";
    } else {
      dash.model = value;
      dash.lastOk = Date.now();
      dash.fail = null;
    }
  } catch (e) {
    dash.fail = "サーバーに接続できません。";
  }
  // The newest M.I.O. advice record, for the SOC screen's M.I.O. panel. A
  // failed read shows nothing from M.I.O.; it never keeps an old record.
  try {
    const a = await api("/api/advice");
    dash.advice = a.ok && a.value ? a.value.advice || null : null;
    dash.loop = a.ok && a.value ? { light: a.value.loop || null, route: a.value.mio_route || null } : null;
  } catch (e) {
    dash.advice = null;
    dash.loop = null;
  }
  originLine();
  connLine();
  if (!dash.model || !dash.labels || !window.FieldCop) { drawUnread(); return; }
  try {
    window.FieldCop.update(dash.model, dash.labels, { lastOk: dash.lastOk, fail: Boolean(dash.fail), started,
      advice: dash.advice, loop: dash.loop });
  } catch (e) {
    document.getElementById("panel-dashboard").replaceChildren(
      h("p", { class: "banner bad" }, "この画面を表示できません（表示側の内部エラー）。"));
  }
}

// -- view 6: linked loop ----------------------------------------------------------
// A state word from the node in Japanese, through the Field COP's vocabulary
// when it has the word; otherwise as written.
function ja(v) {
  const words = dash.labels && dash.labels.words;
  return words && typeof v === "string" && Object.prototype.hasOwnProperty.call(words, v) ? words[v][0] : show(v);
}
function reasonJa(code) {
  const reasons = dash.labels && dash.labels.reasons;
  return reasons && Object.prototype.hasOwnProperty.call(reasons, code) ? reasons[code] : show(code);
}
const SUB_STATES = { running: "実行中", exited: "終了済み", dead: "停止", failed: "失敗", waiting: "待機", listening: "待ち受け", start: "起動中" };
function unitWord(u) {
  if (!u || u.active === null) return ["unknown", UNKNOWN];
  if (u.active === "active") return ["ok", `動作中（${SUB_STATES[u.sub] || show(u.sub)}）`];
  if (u.active === "failed") return ["bad", "失敗"];
  if (u.active === "activating" || u.active === "reloading") return ["warn", "起動中"];
  if (u.load === "not-found") return ["unknown", "未導入"];
  return ["warn", `停止（${ja(u.active)}）`];
}

function nodeLines(node, state) {
  const s = state.status || {};
  const line = (text) => h("span", { class: "node-line" }, text);
  switch (node.key) {
    case "upstream": return [line(`既定経路: ${show(node.detail && node.detail.default_route_interface)}`)];
    case "edge": return [
      line(`ゲートウェイ観測: ${ja(s.gateway_observation && s.gateway_observation.status)}` +
        (s.gateway_observation && s.gateway_observation.reason_code ? `（${reasonJa(s.gateway_observation.reason_code)}）` : "")),
      line(`観測: ${ja(s.observation && s.observation.status)}`),
      line(`遮断の準備: ${s.enforcement && s.enforcement.ready === true ? "整っている（Edge 側）" : s.enforcement && s.enforcement.ready === false ? "整っていない" : UNKNOWN}`),
    ];
    case "intake": return [line("Edge のイベントを記録へ取り込む")];
    case "explain": return [
      line(`説明済み: ${show(s.explainer && s.explainer.explained)}`),
      line(`待ち: ${show(s.explainer && s.explainer.pending)}`),
    ];
    case "knowledge": return [
      line(`準備: ${ja(s.knowledge && s.knowledge.readiness)}`),
      line(`静的項目: ${show(s.knowledge && s.knowledge.static_count)}`),
      line(`状態: ${ja(s.knowledge && s.knowledge.status)}`),
    ];
    case "mio": {
      const o = state.ollama || {};
      return [
        line(`上限: ${ja(s.mio && s.mio.ceiling)}`),
        line(`Ollama: ${o.reachable ? `応答あり・モデル ${o.models.length} 個・読み込み中 ${o.loaded.length} 個` : "応答なし"}`),
      ];
    }
    case "audit": return [
      line(`監査の連鎖: ${s.audit && s.audit.chain_verified === true ? "起動時に検証済み（auditd の記録）" : s.audit && s.audit.chain_verified === false ? "検証できていない" : UNKNOWN}`),
    ];
    default: return [];
  }
}

// Deception (prototype): upstream Suricata -> Edge redirects (decides, applies,
// expires) -> relay -> decoy namespace. Nexus shows it; it applies nothing.
function deceptionNode(d) {
  const line = (text) => h("span", { class: "node-line" }, text);
  const units = d.units || {};
  const names = [["azazel-wan-suricata", "上流の見張り"], ["azazel-edge-enforce", "Edge の誘導"],
    ["azazel-decoy-relay", "中継"], ["azazel-lure-decoy", "おとり"]];
  const down = names.filter(([u]) => !units[u] || units[u].active !== "active").map(([, w]) => w);
  const edge = d.edge || {};
  const redirects = d.redirects || [];
  const evidenceOk = typeof d.evidence_age_s === "number" && d.evidence_age_s < 600;
  let tone = "ok", word = "待受中";
  if (down.length || !evidenceOk) [tone, word] = ["bad", "使えない"];
  else if (redirects.length) [tone, word] = ["warn", "誘導中"];
  else if (edge.redirects_24h) [tone, word] = ["warn", "誘導あり"];
  const lines = [];
  if (down.length) lines.push(line(`止まっている：${down.join("・")}`));
  if (!evidenceOk) lines.push(line("おとりの切り離しを確かめられていません"));
  lines.push(line(redirects.length ? `いま誘導中 ${redirects.length} 件` : "いま誘導中の送信元はありません"),
    line(`24 時間：検知 ${edge.alerts_24h || 0}・誘導 ${edge.redirects_24h || 0}`),
    line("誘導を決めて実行するのは Edge だけ"));
  return h("div", { class: `node tone-${tone}` },
    h("span", { class: "kicker" }, "おとり"),
    h("span", { class: "node-name" }, d.name || "Deception"),
    badge(tone, word), lines);
}

function renderLoop(state) {
  const loop = document.getElementById("loop");
  const parts = [];
  state.nodes.forEach((node, i) => {
    if (i > 0) {
      const link = state.links[i - 1];
      parts.push(h("div", { class: `link${link.active ? " is-on" : ""}`, role: "img",
        "aria-label": link.active ? "両端が動作中" : "片方以上が動作中でない" }));
    }
    let tone = "unknown", word = UNKNOWN;
    if (node.key === "upstream") {
      if (node.active === true) [tone, word] = ["ok", "既定経路あり"];
      else if (node.active === false) [tone, word] = ["warn", "既定経路なし"];
    }
    else if (node.active === true) [tone, word] = ["ok", "動作中"];
    else if (node.active === false) {
      const bad = Object.values(node.units).some((u) => u.active === "failed");
      [tone, word] = bad ? ["bad", "失敗あり"] : ["warn", "停止あり"];
    }
    parts.push(h("div", { class: `node tone-${tone}` },
      h("span", { class: "kicker" }, node.kicker),
      h("span", { class: "node-name" }, node.name),
      badge(tone, word),
      nodeLines(node, state)));
  });
  parts.push(h("div", { class: "link-gap", "aria-hidden": "true" }));
  parts.push(deceptionNode(state.deception || {}));
  loop.replaceChildren(...parts);
  const legend = h("div", { class: "legend" },
    h("span", { class: "on" }, "両端とも動作中"), h("span", {}, "どちらかが動作中でない・不明"));
  if (!loop.nextElementSibling || !loop.nextElementSibling.classList.contains("legend")) loop.after(legend);
}

const ROUTE_WORDS = { local: "端末内モデル", external: "外部（無効）", none: "モデルなし" };

function adviceList(title, items) {
  if (!items || !items.length) return null;
  return h("div", {}, h("p", { class: "small" }, title), h("ul", {}, items.map((x) => h("li", {}, x))));
}

function renderAdvice(advice) {
  const box = document.getElementById("advice");
  if (!advice) {
    box.replaceChildren(h("p", {}, "まだ助言はありません（インシデント待ち）"));
    return;
  }
  const notes = [];
  if (advice.demo) notes.push(h("p", { class: "small" }, "デモ入力への助言です。実際のインシデントではありません。"));
  if (advice.version !== 2) {
    // A record from before M.I.O. became the only gateway (v1): shown as written.
    const meta = h("p", { class: "small" },
      `旧形式の記録 ・ モデル: ${show(advice.model)} ・ 生成: ${show(advice.generated_at)} ・ インシデント: ${show(advice.incident_id)}`);
    box.replaceChildren(meta, ...notes, h("div", { class: "advice-text" }, (advice.ja && advice.ja.text) || advice.text || "（本文なし）"));
    return;
  }
  const used = advice.route_used === "local" ? `${ROUTE_WORDS.local}（${show(advice.model)}）` : ROUTE_WORDS.none;
  const asked = advice.route_requested ? ROUTE_WORDS[advice.route_requested] : "設定を読めません";
  const meta = h("p", { class: "small" },
    `${show(advice.label)} ・ 経路: ${used}（設定: ${asked}）・ 生成: ${show(advice.generated_at)} ・ インシデント: ${show(advice.incident_id)}`);
  if (advice.route_used !== "local") {
    notes.push(h("p", { class: "small" },
      `モデルは使っていません（${show(advice.fallback_reason || advice.route_refusal)}）。M.I.O. の決定論の案内です。`));
  }
  if (advice.grounded_techniques && advice.grounded_techniques.length) {
    notes.push(h("p", { class: "small" }, `M.I.O. に渡した Knowledge の技法: ${advice.grounded_techniques.join(", ")}`));
  }
  if (advice.unverified && advice.unverified.length) {
    const words = advice.unverified.map((v) => `${v.kind === "port" ? "ポート" : "アドレス"} ${v.value}`).join("、");
    notes.push(h("p", { class: "small" }, `入力に無い値があります（そのまま信じないでください）: ${words}`));
  }
  const ja = advice.ja || {};
  const parts = [
    adviceList("仮説（M.I.O.・未検証）", ja.hypotheses || (advice.hypotheses || []).map((x) => x.statement)),
    adviceList("足りない証拠・不明な点", ja.evidence_gaps || advice.evidence_gaps),
    adviceList("M.I.O. が勧める確認", ja.recommendations || advice.recommendations),
    ja.untranslated ? h("p", { class: "small" }, `訳語の用意がない文 ${ja.untranslated} 件は英語のまま表示しています。`) : null,
  ].filter(Boolean);
  box.replaceChildren(meta, ...notes, ...parts,
    h("p", { class: "small" }, "M.I.O. の出力で、内容は確かめられていません。Edge の判断を変えるものではありません。"));
}

function renderIncidents(inc) {
  const box = document.getElementById("incidents");
  const c = inc.counts || {};
  const head = h("p", { class: "small" },
    inc.status_readable ? `説明済み ${show(c.explained)} ・ 拒否 ${show(c.refused)} ・ 待ち ${show(c.pending)}` : "説明器の状態ファイルは読めませんでした。");
  if (!inc.recent_readable) {
    box.replaceChildren(head, h("p", {}, "最近のインシデントの記録は読めませんでした（不明）。"));
    return;
  }
  if (!inc.rows.length) {
    box.replaceChildren(head, h("p", {}, "最近のインシデントはありません。"));
    return;
  }
  box.replaceChildren(head, h("table", { class: "kv" },
    h("thead", {}, h("tr", {}, ["ID", "状態", "件数", "重大度", "Edge の判断", "最終"].map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, inc.rows.map((r) => h("tr", {},
      h("td", { class: "mono" }, show(r.incident_id)), h("td", {}, show(r.state)), h("td", {}, show(r.count)),
      h("td", {}, show(r.most_severe)), h("td", {}, r.edge_would ? `未実行の判断：${r.edge_would}` : UNKNOWN),
      h("td", { class: "mono" }, show(r.last_seen)))))));
}

function renderServices(state) {
  const units = {};
  for (const n of state.nodes) Object.assign(units, n.units);
  document.getElementById("services").replaceChildren(h("table", { class: "kv" },
    h("tbody", {}, Object.entries(units).map(([name, u]) => {
      const [tone, word] = unitWord(u);
      return h("tr", {}, h("th", { scope: "row", class: "mono" }, name), h("td", {}, badge(tone, word)));
    }))));
}

function renderNexus(state) {
  const s = state.status || {};
  const o = state.ollama || {};
  const rows = [
    ["status --json", s.readable ? `読めた（${show(s.as_of)}）` : "読めなかった"],
    ["Edge の判断・遮断", s.enforcement && s.enforcement.observe_only === true ? "観測のみ" : reasonJa(s.enforcement && s.enforcement.reason_code)],
    ["監査", ja(s.audit && s.audit.status)],
    ["M.I.O. 状態", ja(s.mio && s.mio.status)],
    ["Ollama のモデル", o.models && o.models.length ? o.models.join(", ") : UNKNOWN],
    ["読み込み中のモデル", o.loaded && o.loaded.length ? o.loaded.join(", ") : "なし"],
  ];
  document.getElementById("nexus").replaceChildren(
    h("table", { class: "kv" }, h("tbody", {}, rows.map(([k, v]) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, v))))),
    h("p", { class: "small" }, state.authority));
}

async function refresh() {
  try {
    const { ok, value } = await api("/api/state");
    if (!ok) throw new Error();
    renderLoop(value);
    renderAdvice(value.advice);
    renderIncidents(value.incidents);
    renderServices(value);
    renderNexus(value);
    if (current === "loop") {
      document.getElementById("conn").replaceChildren(h("span", { class: "small" },
        `最終取得：${new Date(value.at * 1000).toLocaleTimeString("ja-JP")}`));
    }
  } catch (e) {
    if (current === "loop") {
      document.getElementById("conn").replaceChildren(h("p", { class: "banner bad" }, "サーバーから状態を読めませんでした。"));
    }
  }
}

// -- view 7: network roles ---------------------------------------------------------
const net = { data: null, roles: {}, uplinkMode: "", lastPlanOk: false, timer: null };

function kindWord(d) {
  return `${d.wireless ? "無線" : "有線"}・${d.bus === "usb" ? "USB" : "本体"}`;
}

function markStale() {
  net.lastPlanOk = false;
  document.getElementById("btn-apply").disabled = true;
}

function renderDevices() {
  const tbody = document.querySelector("#devices tbody");
  const d = net.data;
  if (!d.devices.length) {
    tbody.replaceChildren(h("tr", {}, h("td", { colspan: "5" }, "物理的なネットワーク機器が見つかりませんでした。")));
    return;
  }
  tbody.replaceChildren(...d.devices.map((dev) => {
    const seg = h("div", { class: "segctl", role: "group", "aria-label": `${dev.label} の役割` },
      ["external", "internal", "unused"].map((role) => h("button", {
        type: "button", "aria-pressed": net.roles[dev.interface] === role ? "true" : "false",
        onclick: () => { net.roles[dev.interface] = role; markStale(); renderDevices(); renderUplink(); },
      }, d.role_labels[role])));
    const differs = d.default_roles[dev.interface] !== net.roles[dev.interface];
    return h("tr", {},
      h("td", {}, h("strong", {}, dev.label), h("div", { class: "mono" }, dev.interface),
        dev.management ? h("div", { class: "small" }, "SSH／既定経路に使用中") : null,
        dev.nm_connected ? h("div", { class: "small" }, "NetworkManager で接続中") : null),
      h("td", {}, kindWord(dev)),
      h("td", {}, dev.carrier === true ? badge("ok", "リンクあり") : dev.carrier === false ? badge("warn", "リンクなし") : badge("unknown", UNKNOWN),
        h("div", { class: "small" }, show(dev.operstate))),
      h("td", {}, dev.wireless ? (dev.ap_capable === true ? "できる" : dev.ap_capable === false ? "できない" : UNKNOWN) : "—"),
      h("td", {}, seg, differs ? h("div", { class: "small" }, `既定: ${d.role_labels[d.default_roles[dev.interface]] || UNKNOWN}`) : null));
  }));
}

function externalDevice() {
  const name = Object.keys(net.roles).find((k) => net.roles[k] === "external");
  return net.data.devices.find((d) => d.interface === name) || null;
}

function renderUplink() {
  const box = document.getElementById("uplink");
  const wan = externalDevice();
  if (!wan || !wan.wireless) { box.hidden = true; box.replaceChildren(); return; }
  if (!net.uplinkMode) net.uplinkMode = wan.nm_connected ? "wifi-keep" : "wifi-new";
  if (!wan.nm_connected && net.uplinkMode === "wifi-keep") net.uplinkMode = "wifi-new";
  const radio = (mode, text, disabled) => h("label", { class: "choice" },
    h("input", { type: "radio", name: "uplink-mode", value: mode, checked: net.uplinkMode === mode, disabled,
      onchange: () => { net.uplinkMode = mode; markStale(); renderUplink(); } }), text);
  const fields = net.uplinkMode === "wifi-new" ? [
    h("label", { for: "ssid" }, "SSID"),
    h("input", { type: "text", id: "ssid", autocomplete: "off", spellcheck: "false", maxlength: "32", oninput: markStale }),
    h("label", { for: "psk" }, "パスフレーズ"),
    h("input", { type: "password", id: "psk", autocomplete: "off", maxlength: "64", oninput: markStale }),
    h("p", { class: "small" }, "パスフレーズは root だけが読める NetworkManager の設定ファイル（0600）にだけ書き、画面にも記録にも残しません。"),
  ] : [];
  const keep = box.querySelector("#ssid");
  const ssid = keep ? keep.value : "";
  box.hidden = false;
  box.replaceChildren(h("h3", {}, `外部の Wi-Fi（${wan.label}）`),
    radio("wifi-keep", "今の接続をそのまま使う", !wan.nm_connected),
    radio("wifi-new", "SSID とパスフレーズを入れる", false), ...fields);
  if (box.querySelector("#ssid")) box.querySelector("#ssid").value = ssid;
}

function requestBody() {
  const wan = externalDevice();
  const uplink = {};
  if (wan && wan.wireless) {
    uplink.mode = net.uplinkMode;
    if (net.uplinkMode === "wifi-new") {
      uplink.ssid = (document.getElementById("ssid") || {}).value || "";
      uplink.passphrase = (document.getElementById("psk") || {}).value || "";
    }
  }
  return { roles: { ...net.roles }, uplink };
}

function renderPlan(plan, title) {
  const box = document.getElementById("plan");
  const parts = [h("h3", {}, title)];
  if (plan.errors && plan.errors.length) parts.push(h("p", {}, badge("bad", "反映できません")), h("ul", { class: "msgs errors" }, plan.errors.map((m) => h("li", {}, m))));
  if (plan.warnings && plan.warnings.length) parts.push(h("p", {}, badge("warn", "注意")), h("ul", { class: "msgs warnings" }, plan.warnings.map((m) => h("li", {}, m))));
  if (plan.files && plan.files.length) {
    parts.push(h("h3", {}, "書き換えるファイル"));
    for (const f of plan.files) {
      parts.push(h("p", {}, badge(f.action === "write" ? "info" : "warn", f.action === "write" ? "書く" : "消す"), " ",
        h("code", {}, f.path), f.mode ? h("span", { class: "small" }, ` ${f.mode}`) : null, f.note ? h("span", { class: "small" }, ` — ${f.note}`) : null));
      if (f.display) parts.push(h("pre", {}, f.display));
    }
  }
  if (plan.commands && plan.commands.length) {
    parts.push(h("h3", {}, "実行するコマンド"), h("pre", {}, plan.commands.map((c) => `$ ${c}`).join("\n")));
  }
  box.replaceChildren(h("div", { class: `card${plan.errors && plan.errors.length ? " tone-bad" : plan.warnings && plan.warnings.length ? " tone-warn" : ""}` }, parts));
}

function renderPending() {
  const box = document.getElementById("pending");
  const p = net.data && net.data.pending;
  clearInterval(net.timer);
  if (!p) { box.replaceChildren(); return; }
  let left = p.remaining_seconds;
  const clock = h("span", { class: "countdown" }, left === null ? UNKNOWN : `${left} 秒`);
  const confirmBtn = h("button", { type: "button", class: "primary", onclick: () => netAction("/api/net/confirm", "確定しました。") }, "この設定で確定");
  const backBtn = h("button", { type: "button", class: "danger", onclick: () => netAction("/api/net/rollback", "元に戻しました。") }, "今すぐ元に戻す");
  box.replaceChildren(h("div", { class: "card tone-warn" },
    h("h3", {}, "確定を待っています"),
    h("p", {}, "確定しないと自動で元に戻るまで: ", clock),
    h("p", { class: "small" }, `バックアップ: ${show(p.backup)}`),
    h("div", { class: "actions" }, confirmBtn, backBtn)));
  if (left !== null) {
    net.timer = setInterval(() => {
      left = Math.max(0, left - 1);
      clock.textContent = `${left} 秒`;
      if (left === 0) { clearInterval(net.timer); setTimeout(loadNet, 5000); }
    }, 1000);
  }
}

async function netAction(path, done) {
  const { ok, value } = await api(path, {});
  document.getElementById("plan").replaceChildren(h("div", { class: `card${ok ? "" : " tone-bad"}` },
    h("p", {}, ok ? done : value.error || "失敗しました。")));
  await loadNet(true);
}

async function loadNet(keepRoles) {
  const { ok, value } = await api("/api/net");
  if (!ok) { document.getElementById("plan").replaceChildren(h("p", {}, "機器の一覧を読めませんでした。")); return; }
  net.data = value;
  if (!keepRoles || !Object.keys(net.roles).length) {
    net.roles = { ...(value.current_roles || value.default_roles) };
    // Saved roles can name a device that has since been unplugged: drop it.
    const present = new Set(value.devices.map((d) => d.interface));
    for (const name of Object.keys(net.roles)) if (!present.has(name)) delete net.roles[name];
    for (const dev of value.devices) if (!(dev.interface in net.roles)) net.roles[dev.interface] = value.default_roles[dev.interface];
  }
  renderDevices();
  renderUplink();
  renderPending();
}

document.getElementById("btn-default").addEventListener("click", () => {
  if (!net.data) return;
  net.roles = { ...net.data.default_roles };
  net.uplinkMode = "";
  markStale();
  renderDevices();
  renderUplink();
});

document.getElementById("btn-plan").addEventListener("click", async () => {
  const { value } = await api("/api/net/plan", requestBody());
  if (value.error) { renderPlan({ errors: [value.error] }, "計画"); return; }
  renderPlan(value, "計画");
  net.lastPlanOk = !(value.errors && value.errors.length);
  document.getElementById("btn-apply").disabled = !net.lastPlanOk || Boolean(net.data && net.data.pending);
});

document.getElementById("btn-apply").addEventListener("click", async () => {
  if (!net.lastPlanOk) return;
  const button = document.getElementById("btn-apply");
  button.disabled = true;
  const { ok, value } = await api("/api/net/apply", requestBody());
  const psk = document.getElementById("psk");
  if (psk) psk.value = "";
  if (!ok) {
    renderPlan(value.errors ? value : { errors: [value.error || "反映できませんでした。"] }, "反映できませんでした");
  } else {
    renderPlan({ ...value.plan, commands: value.result.commands.map((c) => `${c.command}  → 終了コード ${c.rc}`) }, "反映しました（まだ確定していません）");
  }
  markStale();
  await loadNet(true);
});

// -- M.I.O. route (writes the route file the advice prototype reads) -------------
const mio = { data: null, route: null, models: [], saved: "", timer: null };
const mioKey = () => JSON.stringify(mio.route === "local" ? [mio.route, mio.models] : [mio.route]);
const MIO_SOURCE = { file: "設定ファイル", default: "既定（ファイルなし）", refused: "設定ファイルを読めません（モデルを使いません）" };

function mioInstalledWord(m) {
  if (m.installed === true) return badge("ok", "● 入っています");
  if (m.installed === false) return badge("bad", "■ 入っていません");
  return badge("unknown", "？ 不明（Ollama が応答しません）");
}

function renderMioNow(advice) {
  const cur = mio.data.current;
  const routeWord = cur.route ? ROUTE_WORDS[cur.route] : "モデルなし";
  const rows = [
    ["今の設定", cur.route === "local" ? `${routeWord}（${cur.models.join(" → ")}）` : routeWord],
    ["読んだ所", `${MIO_SOURCE[cur.source] || show(cur.source)} ・ ${mio.data.file}`],
  ];
  if (advice && advice.version === 2) {
    const used = advice.route_used === "local" ? `${ROUTE_WORDS.local}（${show(advice.model)}）` : ROUTE_WORDS.none;
    const why = advice.route_used === "local" ? "" : `（${show(advice.fallback_reason || advice.route_refusal)}）`;
    rows.push(["最新の助言", `${used}${why} ・ ${show(advice.generated_at)}`]);
  } else {
    rows.push(["最新の助言", "まだありません"]);
  }
  document.getElementById("mio-now").replaceChildren(
    h("h3", {}, "いまの状態"),
    h("table", { class: "kv" }, h("tbody", {}, rows.map(([k, v]) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, v))))));
}

function renderMioForm() {
  const dirty = mioKey() !== mio.saved;
  document.getElementById("mio-dirty").hidden = !dirty;
  document.getElementById("mio-save").disabled = !dirty;
  const running = mio.data && mio.data.trial === "running";
  const trial = document.getElementById("mio-trial");
  trial.disabled = dirty || running;
  trial.textContent = running ? "試行中（終わると最新の助言が変わります）" : dirty ? "先に「反映」してください" : "反映した設定で試す";
  for (const r of document.querySelectorAll('input[name="mio-route"]')) r.checked = r.value === mio.route;
  document.getElementById("mio-models").disabled = mio.route !== "local";
  const order = [...mio.models, ...mio.data.allowed_models.map((m) => m.name).filter((n) => !mio.models.includes(n))];
  const info = Object.fromEntries(mio.data.allowed_models.map((m) => [m.name, m]));
  document.getElementById("mio-model-list").replaceChildren(...order.map((name) => {
    const on = mio.models.includes(name);
    const pos = mio.models.indexOf(name);
    const box = h("input", { type: "checkbox", checked: on, onchange: () => {
      mio.models = on ? mio.models.filter((n) => n !== name) : [...mio.models, name];
      renderMioForm();
    } });
    const up = h("button", { type: "button", disabled: !on || pos === 0, "aria-label": `${name} を先に試す`, onclick: () => {
      const next = [...mio.models];
      [next[pos - 1], next[pos]] = [next[pos], next[pos - 1]];
      mio.models = next;
      renderMioForm();
    } }, "先に試す");
    return h("li", {}, h("span", { class: "order" }, on ? `${pos + 1}.` : "－"),
      h("label", { class: "choice" }, box, h("span", { class: "mono" }, name)), mioInstalledWord(info[name]), up);
  }));
}

async function loadMio() {
  const [{ ok, value }, adv] = await Promise.all([api("/api/mio-route"), api("/api/advice")]);
  if (!ok) { document.getElementById("mio-result").replaceChildren(h("p", {}, "M.I.O. の設定を読めませんでした。")); return; }
  mio.data = value;
  mio.route = value.current.route === "local" ? "local" : "none";
  mio.models = value.current.route === "local" ? [...value.current.models] : value.allowed_models.map((m) => m.name);
  mio.saved = mioKey();
  clearTimeout(mio.timer);
  if (value.trial === "running" && current === "mio") mio.timer = setTimeout(loadMio, 15000);
  renderMioNow(adv.ok ? adv.value.advice : null);
  renderMioForm();
}

for (const r of document.querySelectorAll('input[name="mio-route"]')) {
  r.addEventListener("change", () => { mio.route = r.value; renderMioForm(); });
}
document.getElementById("mio-trial").addEventListener("click", async () => {
  const out = document.getElementById("mio-result");
  const { ok, value } = await api("/api/mio-trial", {});
  out.replaceChildren(h("div", { class: ok ? "card" : "card tone-bad" }, h("p", {}, ok
    ? "試行を始めました。終わると「最新の助言」が新しくなります。この画面は 15 秒ごとに読み直します。"
    : value.error || "試行を始められませんでした。")));
  await loadMio();
});
document.getElementById("mio-reset").addEventListener("click", () => {
  document.getElementById("mio-result").replaceChildren();
  loadMio();
});
document.getElementById("mio-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("mio-result");
  if (mio.route === "local" && !mio.models.length) {
    out.replaceChildren(h("div", { class: "card tone-bad" }, h("p", {}, "端末内モデルを使うときは、モデルを 1 つ以上選んでください。")));
    return;
  }
  const body = mio.route === "local" ? { route: "local", models: mio.models } : { route: mio.route };
  const button = document.getElementById("mio-save");
  button.disabled = true;
  const { ok, value } = await api("/api/mio-route", body);
  button.disabled = false;
  if (!ok) {
    out.replaceChildren(h("div", { class: "card tone-bad" }, h("p", {}, value.error || "反映できませんでした。")));
  } else {
    const cur = value.current;
    const word = cur.route === "local" ? `${ROUTE_WORDS.local}（${cur.models.join(" → ")}）` : ROUTE_WORDS[cur.route] || "モデルなし";
    out.replaceChildren(h("div", { class: "card" }, h("p", {}, `反映しました: ${word}。次のインシデントの助言から使います。`),
      h("p", { class: "small" }, `変更の記録: ${value.history.at}（前: ${value.history.before.route ? ROUTE_WORDS[value.history.before.route] : "読めない設定"}）`)));
  }
  await loadMio();
  const first = out.querySelector("p");
  if (first) document.getElementById("live").textContent = first.textContent;
});

// A link such as #soc opens that screen; anything else opens the dashboard.
const named = /^#[a-z]+$/.test(location.hash) ? document.getElementById(`tab-${location.hash.slice(1)}`) : null;
select(named && named.getAttribute("role") === "tab" ? named : document.getElementById("tab-dashboard"));

// -- one-button re-commissioning (runs on the node; the banner shows on every screen) --
// The field user presses one button. The node checks, records, signs, reboots twice
// and verifies by itself; on a stop it names the step and a short code to read out.
const rc = { data: null, arming: null, lost: 0, dismissed: "" };

function rcSteps(run) {
  const total = run.steps.length;
  const doneCount = run.steps.filter((s) => s.status === "done").length;
  const pips = h("ol", { class: "rc-pips", "aria-label": `手順 ${total} 段のうち ${doneCount} 段が終わりました` },
    run.steps.map((s, i) => h("li", { class: `rc-pip rc-${s.status}`, title: `${i + 1}. ${s.label}` },
      h("span", { class: "rc-num" }, String(i + 1)), h("span", { class: "rc-label" }, s.label))));
  return pips;
}

function rcStartButtons(mode, label, note) {
  if (rc.arming === mode) {
    return h("div", { class: "rc-confirm" },
      h("p", {}, note),
      h("div", { class: "actions" },
        h("button", { type: "button", class: "primary rc-big", onclick: () => rcStart(mode) }, "始める"),
        h("button", { type: "button", onclick: () => { rc.arming = null; renderRc(); } }, "やめる")));
  }
  return h("button", { type: "button", class: "primary rc-big", onclick: () => { rc.arming = mode; renderRc(); } }, label);
}

function renderRc() {
  const box = document.getElementById("rc-banner");
  const d = rc.data;
  if (!d) { box.hidden = true; return; }
  const run = d.run;
  const note = "再起動が 2 回あり、20 分ほどかかります。その間 Wi-Fi は一時的に切れます。電源は抜かないでください。";
  let tone = "", body = [];
  if (rc.lost && run && run.status === "pending") {
    tone = "warn";
    body = [h("h2", {}, "再起動しています"), h("p", {}, "画面がしばらく応答しません。そのまま待ってください。戻ると続きから自動で進みます。")];
  } else if (run && run.status === "pending") {
    const i = run.steps.findIndex((s) => s.status !== "done");
    const step = run.steps[i] || {};
    tone = "info";
    body = [h("h2", {}, "守りを組み直しています"),
      h("p", { class: "rc-now" }, `手順 ${i + 1}/${run.steps.length}：${step.label || ""}`),
      rcSteps(run),
      h("p", { class: "small" }, "触らずに待ってください。再起動しても続きから自動で進みます。")];
  } else if (run && run.status === "failed") {
    const e = run.error || {};
    const i = run.steps.findIndex((s) => s.status === "failed");
    tone = "bad";
    body = [h("h2", {}, `手順 ${i + 1}/${run.steps.length}「${e.label || ""}」で止まりました`),
      h("p", { class: "rc-code" }, "本部に伝える番号：", h("strong", {}, e.code || UNKNOWN)),
      h("p", {}, e.message || ""),
      rcSteps(run),
      rcStartButtons(run.mode, "もう一度試す", "止まった所から、または最初から安全な所までやり直します。" + note),
      h("details", { class: "analyst-only" }, h("summary", {}, "記録の末尾（詳しい人向け）"), h("pre", {}, (d.log || []).join("\n")))];
  } else if (run && run.status === "done" && rc.dismissed !== run.finished_at
             && Date.now() - Date.parse(run.finished_at) < 3600 * 1000) {
    const r = run.result || {};
    tone = "ok";
    body = [h("h2", {}, "組み直しが終わりました。守りは動いています"),
      h("p", {}, `ゲートウェイ観測：${show(r.gateway_observation)}・知識：${show(r.knowledge_lite)}・承認：${show(r.activation)}`),
      h("button", { type: "button", onclick: () => { rc.dismissed = run.finished_at; renderRc(); } }, "閉じる")];
  } else if (d.needed && d.ready) {
    tone = "warn";
    body = [h("h2", {}, "経路を変えたので、守りの組み直しが必要です"),
      h("p", {}, "新しい経路を記録し直し、署名して、守りを起動し直します。ボタンを押せば最後まで自動で進みます。"),
      rcStartButtons("full", "守りを組み直す", note)];
  } else if (d.ready && d.approval_seconds_left !== null && d.approval_seconds_left < 24 * 3600) {
    const hours = Math.max(0, Math.floor(d.approval_seconds_left / 3600));
    tone = d.approval_seconds_left <= 0 ? "bad" : "warn";
    body = [h("h2", {}, d.approval_seconds_left <= 0 ? "守りの承認の期限が切れています" : `守りの承認の期限まであと ${hours} 時間です`),
      h("p", {}, "期限が切れると、次の起動で守りが起動しません。更新すると 3 日延びます。"),
      rcStartButtons("renew", "承認を更新する", note)];
  }
  box.className = `rc-banner tone-${tone}`;
  box.hidden = !body.length;
  box.replaceChildren(...body);
}

async function rcStart(mode) {
  rc.arming = null;
  const { ok, value } = await api("/api/recommission/start", { mode });
  if (!ok) {
    document.getElementById("rc-banner").replaceChildren(h("h2", {}, "始められませんでした"), h("p", {}, value.error || ""));
    return;
  }
  await loadRc();
}

async function loadRc() {
  try {
    const { ok, value } = await api("/api/recommission");
    if (ok) { rc.data = value; rc.lost = 0; }
  } catch (err) {
    rc.lost += 1;
  }
  renderRc();
}
loadRc();
setInterval(loadRc, 5000);
