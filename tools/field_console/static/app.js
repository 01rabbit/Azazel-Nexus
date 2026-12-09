// OBSIDIAN field console (prototype). Builds the page from /api/state and /api/net.
// Text from the host is always set as text, never parsed as HTML.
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

// -- tabs ----------------------------------------------------------------------
const tabs = [...document.querySelectorAll('[role="tab"]')];
function select(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on ? "true" : "false");
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
  }
  if (tab.id === "tab-net") loadNet();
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

// -- view 1: linked loop ----------------------------------------------------------
function unitWord(u) {
  if (!u || u.active === null) return ["unknown", UNKNOWN];
  if (u.active === "active") return ["ok", `動作中（${show(u.sub)}）`];
  if (u.active === "failed") return ["bad", "失敗"];
  if (u.active === "activating" || u.active === "reloading") return ["warn", "起動中"];
  if (u.load === "not-found") return ["unknown", "未導入"];
  return ["warn", `停止（${show(u.active)}）`];
}

function nodeLines(node, state) {
  const s = state.status || {};
  const line = (text) => h("span", { class: "node-line" }, text);
  switch (node.key) {
    case "upstream": return [line(`既定経路: ${show(node.detail && node.detail.default_route_interface)}`)];
    case "edge": return [
      line(`ゲートウェイ観測: ${show(s.gateway_observation && s.gateway_observation.status)}` +
        (s.gateway_observation && s.gateway_observation.reason_code ? `（${s.gateway_observation.reason_code}）` : "")),
      line(`観測: ${show(s.observation && s.observation.status)}`),
      line(`遮断の準備: ${s.enforcement && s.enforcement.ready === true ? "整っている（Edge 側）" : s.enforcement && s.enforcement.ready === false ? "整っていない" : UNKNOWN}`),
    ];
    case "intake": return [line("Edge のイベントを記録へ取り込む")];
    case "explain": return [
      line(`説明済み: ${show(s.explainer && s.explainer.explained)}`),
      line(`待ち: ${show(s.explainer && s.explainer.pending)}`),
    ];
    case "knowledge": return [
      line(`準備: ${show(s.knowledge && s.knowledge.readiness)}`),
      line(`静的項目: ${show(s.knowledge && s.knowledge.static_count)}`),
      line(`状態: ${show(s.knowledge && s.knowledge.status)}`),
    ];
    case "mio": {
      const o = state.ollama || {};
      return [
        line(`上限: ${show(s.mio && s.mio.ceiling)}`),
        line(`Ollama: ${o.reachable ? `応答あり・モデル ${o.models.length} 個・読み込み中 ${o.loaded.length} 個` : "応答なし"}`),
      ];
    }
    case "audit": return [
      line(`監査の連鎖: ${s.audit && s.audit.chain_verified === true ? "起動時に検証済み（auditd の記録）" : s.audit && s.audit.chain_verified === false ? "検証できていない" : UNKNOWN}`),
    ];
    default: return [];
  }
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
  parts.push(h("div", { class: "node design" },
    h("span", { class: "kicker" }, "DECEPTION"),
    h("span", { class: "node-name" }, state.deception.name),
    badge("unknown", state.deception.state),
    h("span", { class: "node-line" }, "この試作は何も動かしません。")));
  loop.replaceChildren(...parts);
  const legend = h("div", { class: "legend" },
    h("span", { class: "on" }, "両端とも動作中"), h("span", {}, "どちらかが動作中でない・不明"));
  if (!loop.nextElementSibling || !loop.nextElementSibling.classList.contains("legend")) loop.after(legend);
}

function renderAdvice(advice) {
  const box = document.getElementById("advice");
  if (!advice) {
    box.replaceChildren(h("p", {}, "まだ助言はありません（インシデント待ち）"));
    return;
  }
  const meta = h("p", { class: "small" },
    `モデル: ${show(advice.model)} ・ 生成: ${show(advice.generated_at)} ・ インシデント: ${show(advice.incident_id)}`);
  if (advice.state !== "advice") {
    box.replaceChildren(meta, h("p", {}, `助言は得られませんでした（${show(advice.reason)}）。`));
    return;
  }
  const notes = [];
  if (advice.demo) notes.push(h("p", { class: "small" }, "デモ入力への助言です。実際のインシデントではありません。"));
  if (advice.grounded_techniques && advice.grounded_techniques.length) {
    notes.push(h("p", { class: "small" }, `Knowledge で根拠にした技法: ${advice.grounded_techniques.join(", ")}`));
  }
  if (advice.unverified_values) {
    notes.push(h("p", { class: "small" }, `入力に無い番号やアドレスが ${advice.unverified_values} 件あります。そのまま信じないでください。`));
  }
  box.replaceChildren(meta, ...notes,
    h("div", { class: "advice-text" }, advice.text + (advice.truncated ? "\n（長いため途中で切っています）" : "")),
    h("p", { class: "small" }, "ローカルモデルの文章で、内容は確かめられていません。Edge の判断を変えるものではありません。"));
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
      h("td", {}, show(r.most_severe)), h("td", {}, r.edge_would ? `Edge would ${r.edge_would}` : UNKNOWN),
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
    ["Edge の判断・遮断", s.enforcement && s.enforcement.observe_only === true ? "観測のみ（observe-only）" : show(s.enforcement && s.enforcement.reason_code)],
    ["監査", show(s.audit && s.audit.status)],
    ["M.I.O. 状態", show(s.mio && s.mio.status)],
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
    document.getElementById("updated").textContent = `最終更新 ${new Date(value.at * 1000).toLocaleTimeString("ja-JP")}`;
    document.getElementById("conn").textContent = "";
  } catch (e) {
    document.getElementById("conn").textContent = "サーバーから状態を読めませんでした。";
  }
}

// -- view 2: network roles ---------------------------------------------------------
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
    const seg = h("div", { class: "seg", role: "group", "aria-label": `${dev.label} の役割` },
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

if (location.hash === "#net") select(document.getElementById("tab-net"));
refresh();
setInterval(refresh, 10000);
