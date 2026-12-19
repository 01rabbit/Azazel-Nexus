/*
 * Azazel-Nexus operator console.
 *
 * Every string from the server is written with textContent. No innerHTML,
 * outerHTML, insertAdjacentHTML, document.write, eval or Function
 * constructor is used anywhere (tests/unit/test_ui_serve.py checks this
 * file). The requests are GET of the read model, POST of login/logout and
 * the operations ADR-0028 allows (/api/ops/...): a restart of a unit from
 * the fixed list, the access point's joining details, the operations
 * record and the network role assignment (state, plan, apply, confirm,
 * rollback). The page itself performs nothing; az-opsd does, and decides.
 *
 * The console launcher (packaging/console/azazel-nexus-console) opens this
 * page at #login=<code>. The fragment is never sent to the server; the page
 * removes it from the address before its first request and posts the code
 * as the login form would (ADR-0028 D7).
 */
(function () {
  "use strict";

  var POLL_MS = 5000;
  var VIEW_TIMEOUT_MS = 8000; // shorter than the server's own 10 s cut-off, so a hung server reads as a timeout
  var UI_MODEL_SCHEMA = "azazel-nexus/ui-model/1";
  // gen: every login/logout/refusal/poll bumps it, so a response that arrives late never repaints.
  var state = { labels: null, csrf: null, loginToken: null, model: null,
    lastOk: null, timer: null, announced: "", failing: false, open: {}, gen: 0, fail: null, epoch: 0, hseq: 0, handoff: null,
    observationWindows: {}, observationTimers: [],
    socLayout: true, incidentFilter: "all", incidentSort: "severity", selectedIncident: null,
    tput: [], screen: "integrated", ops: freshOps(), view: "field", mode: "day" };

  /* Operation state (ADR-0028). Kept out of the redrawn panels so the 5-second
     repaint keeps an open confirmation or a result; dropped with the view. */
  function freshOps() {
    return { confirm: null, busy: {}, results: {}, ap: null, apBusy: false, apResult: null, apSeq: 0, apTimer: null,
      records: null, recSeq: 0, net: freshNet(), rc: freshRc(), bw: freshBw(), mio: freshMio() };
  }

  var LOGIN_ERRORS = {
    login_refused: "コードが違うか、使用済み・期限切れです。デスクトップの「Azazel-Nexus コンソール」をもう一度押すか、端末で azazel-nexus ui-login を実行して新しいコードを入力してください。",
    login_throttled: "誤ったコードが続けて送られたため、ログインを一時的に受け付けていません（最大 30 秒）。このホストの別のアカウントが送っている可能性があります。少し待ってから、新しいコードで試してください。",
    csrf_refused: "ページの有効期限が切れました。再読み込みしてください。",
    origin_refused: "このページ以外からの送信は受け付けません。",
    host_refused: "このアドレスでは受け付けません。http://127.0.0.1 で開いてください。"
  };
  var SESSION_ENDED = "セッションが終了しました。デスクトップの「Azazel-Nexus コンソール」を押すと、もう一度ログインします。";

  /* The launcher's code, taken once when the script runs: before wire(),
     begin() or any request. The address is rewritten without the fragment
     first, so the code does not stay in the address bar, the tab's history
     entry or a reload. A fragment that is not exactly login=<code> is
     removed the same way and ignored. Without history.replaceState the code
     is not used, since it could not be removed. */
  var LAUNCH_FRAGMENT = /^#login=([A-Za-z0-9-]{1,32})$/;
  var launchCode = takeLaunchCode();

  function takeLaunchCode() {
    var loc = typeof window !== "undefined" ? window.location : null;
    var hash = loc && typeof loc.hash === "string" ? loc.hash : "";
    if (hash.indexOf("#login=") !== 0) { return null; }
    if (!window.history || typeof window.history.replaceState !== "function") { return null; }
    window.history.replaceState(null, "", loc.pathname || "/");
    var match = LAUNCH_FRAGMENT.exec(hash);
    return match ? match[1] : null;
  }

  // -- DOM helpers (textContent only) ---------------------------------------

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      if (arguments[i]) { parent.appendChild(arguments[i]); }
    }
    return parent;
  }

  /* An icon from the inline sprite in index.html (Lucide, third_party/lucide).
     Decorative: the word beside it carries the meaning. Returns null where SVG
     cannot be made, so a missing icon never hides text. */
  var SVG_NS = "http://www.w3.org/2000/svg";

  function icon(name, cls) {
    if (!document.createElementNS) { return null; }
    try {
      var svg = document.createElementNS(SVG_NS, "svg");
      var use = document.createElementNS(SVG_NS, "use");
      use.href.baseVal = "#i-" + name;
      svg.appendChild(use);
      svg.classList.add("ic");
      if (cls) { svg.classList.add(cls); }
      svg.setAttribute("aria-hidden", "true");
      return svg;
    } catch (e) {
      return null;
    }
  }

  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  /* The screens are rebuilt every 5 seconds, then patched into the page
     (owner, 2026-12-12): a node whose kind, class and focus key match is
     kept and only its words, attributes and handlers are brought up to
     date, so a button the operator is about to press, an open confirmation,
     a field being typed in and the focus stay the same elements. Handlers
     go through listen(), which reads the handler at the time of the event, so
     a kept node runs the newest one; a handler is given the live node.
     A builder that keeps a reference to a node it drew uses kept(), which
     is told the node actually on the page. */
  function listen(node, type, fn) {
    if (!node._on) { node._on = {}; }
    if (!node._on[type]) {
      node.addEventListener(type, function (event) {
        var f = node._on && node._on[type];
        if (f) { f(node, event); }
      });
    }
    node._on[type] = fn;
  }

  function kept(node, fn) { node._kept = fn; fn(node); return node; }

  /* Brought up to date as properties. Any other attribute (aria-*, role, a
     link's href, a meter's value …) must already be equal, or the node is
     replaced: the patch never writes an attribute by name. */
  var PATCHED_PROPS = ["className", "id", "hidden", "disabled", "type", "tabIndex", "open", "checked"];
  var PATCHED_ATTRS = { "class": true, "id": true, "hidden": true, "disabled": true, "type": true, "tabindex": true, "open": true };

  function focusKeyOf(n) { return n.dataset ? n.dataset.focusKey : undefined; }

  function samePlace(a, b) {
    return a.nodeType === b.nodeType && a.nodeName === b.nodeName &&
      (a.nodeType !== 1 || (focusKeyOf(a) === focusKeyOf(b) && otherAttributes(a) === otherAttributes(b)));
  }

  function otherAttributes(n) {
    var out = [];
    var list = n.attributes || [];
    for (var i = 0; i < list.length; i++) {
      var name = list[i].name;
      if (!PATCHED_ATTRS[name] && name.indexOf("data-") !== 0) { out.push(name + "=" + list[i].value); }
    }
    return out.sort().join("\n");
  }

  /* Brings `old` to look like `neu` and returns true, or returns false when
     it is another kind of node and must be replaced. */
  function patchNode(old, neu) {
    if (!samePlace(old, neu)) { return false; }
    if (old.nodeType === 3) {
      if (old.nodeValue !== neu.nodeValue) { old.nodeValue = neu.nodeValue; }
      return true;
    }
    if (old.nodeType !== 1) { return false; }
    var value = neu.value, typing = old === document.activeElement;
    if (old.dataset && neu.dataset) {
      Object.keys(old.dataset).forEach(function (k) { if (!(k in neu.dataset)) { delete old.dataset[k]; } });
      Object.keys(neu.dataset).forEach(function (k) { if (old.dataset[k] !== neu.dataset[k]) { old.dataset[k] = neu.dataset[k]; } });
    }
    PATCHED_PROPS.forEach(function (p) {
      var v = neu[p];
      if (v !== undefined && typeof v !== "object" && typeof v === typeof old[p] && old[p] !== v) { old[p] = v; }
    });
    patchChildren(old, neu);
    // A field being typed in keeps what is in it; a select is set after its options.
    if (!typing && typeof value === "string" && typeof old.value === "string" && old.value !== value) { old.value = value; }
    var handlers = neu._on || {}, mine = old._on || {};
    Object.keys(mine).forEach(function (t) { if (!handlers[t]) { mine[t] = null; } });
    Object.keys(handlers).forEach(function (t) { listen(old, t, handlers[t]); });
    if (neu._kept) { old._kept = neu._kept; neu._kept(old); }
    return true;
  }

  function patchChildren(parent, fresh) {
    var olds = Array.prototype.slice.call(parent.childNodes), news = Array.prototype.slice.call(fresh.childNodes);
    news.forEach(function (n, i) {
      var o = olds[i];
      if (o && patchNode(o, n)) { return; }
      if (o) { parent.replaceChild(n, o); } else { parent.appendChild(n); }
    });
    for (var i = news.length; i < olds.length; i++) { parent.removeChild(olds[i]); }
  }

  // -- vocabulary ------------------------------------------------------------

  function word(value) {
    var entry = state.labels && Object.prototype.hasOwnProperty.call(state.labels.words, value)
      ? state.labels.words[value] : null;
    if (value === null || value === undefined) { return { ja: "値なし", tone: "unknown", en: "null" }; }
    if (!entry) { return { ja: "未定義の語", tone: "unknown", en: String(value) }; }
    return { ja: entry[0], tone: entry[1], en: String(value) };
  }

  /* Incident state (05 section 3b): its own symbols, apart from the data-state badge. Only incident views call this. */
  function incidentState(value) {
    var table = state.labels && state.labels.incident_states ? state.labels.incident_states : {};
    var known = typeof value === "string" && Object.prototype.hasOwnProperty.call(table, value);
    var node = el("span", "badge tone-" + (known ? "info" : "unknown") + " incident-state");
    var m = el("span", "mark", known ? table[value][0] : "？");
    m.setAttribute("aria-hidden", "true");
    var ja = known ? table[value][1] : ((state.labels && state.labels.incident_state_unknown) || "不明");
    add(node, m, el("span", "ja", ja), el("span", "en", value === null || value === undefined ? "null" : String(value)));
    return node;
  }

  function reasonText(code) {
    if (code === null || code === undefined) { return null; }
    var table = state.labels ? state.labels.reasons : {};
    return Object.prototype.hasOwnProperty.call(table, code) ? table[code] : "（説明未登録の理由コード）";
  }

  function badge(value, toneOverride, displayWord) {
    var w = displayWord || word(value);
    var tone = toneOverride || w.tone;
    var mark = state.labels && state.labels.tones[tone] ? state.labels.tones[tone].mark : "？";
    var denied = state.labels && Array.isArray(state.labels.denied_words) && state.labels.denied_words.indexOf(value) !== -1;
    if (denied) { mark = "⊘"; }
    var node = el("span", "badge tone-" + tone);
    var m = el("span", "mark", mark);
    m.setAttribute("aria-hidden", "true");
    var toneWord = denied ? "権限なし" : state.labels && state.labels.tones[tone] ? state.labels.tones[tone].ja : "不明";
    add(node, m, denied && w.ja === toneWord ? null : el("span", "sr-only", toneWord + "："), el("span", "ja", w.ja), el("span", "en", w.en));
    return node;
  }

  function reasonLine(code) {
    if (code === null || code === undefined) { return null; }
    var node = el("span", "reason");
    add(node, el("span", null, "理由：" + reasonText(code)), el("span", "en", code));
    return node;
  }

  /* A field name: its Japanese label with the name itself in small type. */
  function keyLabel(key) {
    var table = state.labels && state.labels.keys ? state.labels.keys : {};
    var known = Object.prototype.hasOwnProperty.call(table, key);
    var node = el("span", "key");
    add(node, el("span", null, known ? table[key] : "（未登録の項目名）"), el("span", "en", key));
    return node;
  }

  function knownText(value) {
    var table = state.labels && state.labels.texts ? state.labels.texts : {};
    return typeof value === "string" && Object.prototype.hasOwnProperty.call(table, value) ? table[value] : null;
  }

  /* A sentence from the node. A fixed one is shown in Japanese with the
     original in small type; any other is shown as the original, labelled so. */
  function prose(value) {
    if (value === null || value === undefined || value === "") { return null; }
    var original = String(value);
    var ja = knownText(original);
    var node = el("div", "prose");
    if (ja !== null) { add(node, el("p", null, ja), el("p", "small orig", "原文：" + original)); }
    else { node.appendChild(el("p", "small orig", "詳細（英語の原文）：" + original)); }
    return node;
  }

  function humanBytes(n) {
    if (typeof n !== "number" || !isFinite(n) || n < 0) { return null; }
    var units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    var i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? String(n) : n.toFixed(n < 10 ? 2 : 1)) + " " + units[i];
  }

  function toEpoch(value) {
    if (typeof value === "number" && isFinite(value)) { return value * 1000; }
    if (typeof value === "string") { var t = Date.parse(value); return isNaN(t) ? null : t; }
    return null;
  }

  function age(ms) {
    var s = Math.round((Date.now() - ms) / 1000);
    if (s < -5) { return "未来の時刻（" + (-s) + " 秒先）"; }
    if (s < 0) { s = 0; }
    if (s < 120) { return s + " 秒前"; }
    if (s < 7200) { return Math.round(s / 60) + " 分前"; }
    if (s < 172800) { return Math.round(s / 3600) + " 時間前"; }
    return Math.round(s / 86400) + " 日前";
  }

  function duration(s) {
    if (typeof s !== "number" || !isFinite(s) || s < 0) { return "不明"; }
    if (s < 120) { return s + " 秒"; }
    if (s < 7200) { return Math.round(s / 60) + " 分"; }
    if (s < 172800) { return Math.round(s / 3600) + " 時間"; }
    return Math.round(s / 86400) + " 日";
  }

  function when(label, value, missingReason) {
    var ms = toEpoch(value);
    if (ms === null) {
      return el("span", "when", label + "：なし" + (missingReason ? "（" + reasonText(missingReason) + "）" : ""));
    }
    var d = new Date(ms);
    return el("span", "when", label + "：" + d.toLocaleString("ja-JP") + "（" + age(ms) + "）");
  }

  function kv(rows) {
    var dl = el("dl", "kv");
    rows.forEach(function (row) {
      if (!row) { return; }
      var dd = el("dd");
      if (row[1] instanceof Node) { dd.appendChild(row[1]); } else { dd.textContent = text(row[1]); }
      var dt = el("dt");
      if (row[0] instanceof Node) { dt.appendChild(row[0]); } else { dt.textContent = text(row[0]); }
      add(dl, dt, dd);
    });
    return dl;
  }

  function text(value) {
    if (value === null || value === undefined) { return "なし"; }
    if (value === true) { return "はい"; }
    if (value === false) { return "いいえ"; }
    if (Array.isArray(value)) { return value.length ? value.map(text).join("、") : "なし"; }
    if (typeof value === "object") { return JSON.stringify(value); }
    return String(value);
  }

  function card(title, value, opts) {
    opts = opts || {};
    var w = word(value);
    var tone = opts.tone || w.tone;
    var node = el("article", "card tone-" + tone + (opts.wide ? " wide" : ""));
    if (opts.gatewayAmbiguous) {
      add(node, el("h3", null, title), badge(value, tone, {
        ja: "観測許可なし（原因未確定）", en: "commissioning_required / observation_identity_changed"
      }));
    } else {
      add(node, el("h3", null, title), badge(value, opts.tone), reasonLine(opts.reason));
    }
    if (opts.time) { node.appendChild(opts.time); }
    (opts.children || []).forEach(function (child) { if (child) { node.appendChild(child); } });
    return node;
  }

  function block(title) {
    var node = el("div", "block");
    node.appendChild(el("h4", null, title));
    return node;
  }

  function list(items) {
    var ul = el("ul", "plain");
    items.forEach(function (item) {
      var li = el("li");
      if (item instanceof Node) { li.appendChild(item); } else { li.textContent = text(item); }
      ul.appendChild(li);
    });
    return ul;
  }

  // -- read model access ----------------------------------------------------

  function section(name) { return state.model && state.model.sections ? state.model.sections[name] : undefined; }

  function accessWord(name) {
    var access = state.model && state.model.access ? state.model.access[name] : undefined;
    return access || null;
  }

  /* A section the account could not read is "permission denied", not "absent". */
  function statusWithAccess(status, reason, accessName) {
    var a = accessName ? accessWord(accessName) : null;
    var unknownish = status === "unavailable" || status === "unknown" || status === "not_collected";
    if (a === "permission_denied" && unknownish) {
      return { status: "permission_denied", reason: "access_permission_denied", original: reason };
    }
    return { status: status, reason: reason, original: null };
  }

  function evaluatedAt() { return when("評価時刻（status の実行）", state.model ? state.model.as_of : null, "clock_unknown"); }

  function pendingCard(title, name) {
    var reason = state.model && state.model.pending ? state.model.pending[name] : "section_absent_from_read_model";
    return card(title, "not_collected", { reason: reason, time: evaluatedAt() });
  }

  /* Keys whose string value is a word of the vocabulary (labelled, never raw),
     and keys whose value is a reason code. Everything else is shown as data. */
  var WORD_KEYS = { status: true, state: true, freshness: true, collection: true };
  var REASON_KEYS = { reason_code: true, reason: true };

  function tree(value, depth) {
    if (value === null || typeof value !== "object") { return document.createTextNode(text(value)); }
    if (depth > 6) { return document.createTextNode("（省略）"); }
    if (Array.isArray(value)) {
      if (!value.length) { return document.createTextNode("なし"); }
      return list(value.map(function (item) {
        return item !== null && typeof item === "object" ? tree(item, depth + 1) : text(item);
      }));
    }
    var rows = [];
    Object.keys(value).sort().forEach(function (key) {
      var v = value[key];
      if (WORD_KEYS[key] && typeof v === "string") { rows.push([keyLabel(key), badge(v)]); }
      else if (REASON_KEYS[key] && typeof v === "string") { rows.push([keyLabel(key), reasonLine(v)]); }
      else if (key === "conditions" && Array.isArray(v) && v.length) { rows.push([keyLabel(key), list(v.map(reasonLine))]); }
      else if (/_at$/.test(key) && typeof v === "number") { rows.push([keyLabel(key), when("時刻", v)]); }
      else if (knownText(v) !== null) { rows.push([keyLabel(key), prose(v)]); }
      else if (v !== null && typeof v === "object") { rows.push([keyLabel(key), tree(v, depth + 1)]); }
      else { rows.push([keyLabel(key), v]); }
    });
    return kv(rows);
  }

  /* A read-model section: its word (permission denied when this account could
     not open its source), its reason, when it was written, and its fields --
     the scalar ones only when `compact`, otherwise all of them, each word
     through the label table. */
  function genericCard(title, sec, opts) {
    opts = opts || {};
    var s = statusWithAccess(sec.status, sec.reason_code, opts.access || null);
    var rows = {};
    Object.keys(sec).forEach(function (key) {
      var v = sec[key];
      if (key === "status" || key === "reason_code" || key === "source") { return; }
      if (opts.compact && v !== null && typeof v === "object" &&
          !(Array.isArray(v) && v.every(function (item) { return item === null || typeof item !== "object"; }))) { return; }
      rows[key] = v;
    });
    var source = sec.source || {};
    return card(title, s.status, { reason: s.reason,
      time: when("観測時刻", source.written_at || source.observed_at, source.reason_code),
      children: (opts.notes || []).concat([tree(rows, 0)]) });
  }

  /* A wide table scrolls inside its own box on a narrow screen instead of
     widening the page; the box takes focus so the keyboard can scroll it. */
  function scrollable(table) {
    var wrap = el("div", "table-wrap");
    wrap.tabIndex = 0;
    wrap.appendChild(table);
    return wrap;
  }

  /* Storage: one row per location -- where, its word, available / total in
     readable units. A null value is left out, never shown as "なし". */
  function storageCard(title, sec) {
    var source = sec.source || {};
    var table = el("table", "loc");
    var head = el("tr");
    ["場所", "状態", "空き / 全体"].forEach(function (h) { head.appendChild(el("th", null, h)); });
    table.appendChild(head);
    var keys = state.labels && state.labels.keys ? state.labels.keys : {};
    (sec.locations || []).forEach(function (loc) {
      var tr = el("tr");
      var where = el("td");
      var name = Object.prototype.hasOwnProperty.call(keys, loc.label) ? keys[loc.label] : text(loc.label);
      add(where, el("span", null, name), el("span", "en", loc.label));
      if (loc.read_only === true) { where.appendChild(el("span", "note", "読取専用")); }
      if (loc.same_filesystem_as) {
        var same = Object.prototype.hasOwnProperty.call(keys, loc.same_filesystem_as) ? keys[loc.same_filesystem_as] : loc.same_filesystem_as;
        where.appendChild(el("span", "note", "「" + same + "」と同じファイルシステム"));
      }
      var st = el("td");
      add(st, badge(loc.status), loc.reason_code ? reasonLine(loc.reason_code) : null);
      var size = el("td", "num");
      var avail = humanBytes(loc.available_bytes);
      var total = humanBytes(loc.total_bytes);
      if (avail !== null || total !== null) { size.textContent = (avail !== null ? avail : "") + (total !== null ? " / " + total : ""); }
      // The share of the total that is available, drawn from the same two numbers.
      // No low/high threshold: the bar shows an amount, not a judgement.
      if (typeof loc.available_bytes === "number" && typeof loc.total_bytes === "number" &&
          loc.total_bytes > 0 && loc.available_bytes >= 0 && loc.available_bytes <= loc.total_bytes) {
        var share = loc.available_bytes / loc.total_bytes;
        var gauge = el("span", "gauge");
        var meter = el("meter");
        meter.min = 0; meter.max = 1; meter.value = share;
        add(gauge, meter, el("span", "gauge-label", "空き " + (share * 100).toFixed(1) + "%"));
        size.appendChild(gauge);
      }
      add(tr, where, st, size);
      table.appendChild(tr);
    });
    var s = statusWithAccess(sec.status, sec.reason_code, null);
    return card(title, s.status, { reason: s.reason, wide: true,
      time: when("観測時刻", source.observed_at, source.reason_code),
      children: [scrollable(table), el("p", "small", "空きは root 以外が使える量（available）。")] });
  }

  /* Units: one row per unit -- its word, systemd's three states, the reason. */
  function unitsCard(title, sec) {
    var s = statusWithAccess(sec.status, sec.reason_code, "units_status");
    var source = sec.source || {};
    var units = sec.snapshot && Array.isArray(sec.snapshot.units) ? sec.snapshot.units : [];
    var children = [];
    if ((sec.conditions || []).length) { children.push(list(sec.conditions.map(reasonLine))); }
    if (units.length) {
      var table = el("table", "loc");
      var head = el("tr");
      ["ユニット", "状態", "systemd（読込・稼働・詳細）"].forEach(function (h) { head.appendChild(el("th", null, h)); });
      table.appendChild(head);
      units.forEach(function (u) {
        var tr = el("tr");
        var st = el("td");
        add(st, badge(u.status), u.reason_code ? reasonLine(u.reason_code) : null);
        var states = [u.load_state, u.active_state, u.sub_state].filter(function (x) { return x !== null && x !== undefined; });
        var sd = el("td", null, states.join(" / "));
        // `not-loaded` is GetUnit's word: a oneshot whose unit object was
        // released after it stopped says it too, so it is not "not installed".
        if (u.load_state && state.labels.summary && state.labels.summary.load_state[u.load_state]) {
          sd.appendChild(el("span", "note", state.labels.summary.load_state[u.load_state]));
        }
        add(tr, el("td", "unit", text(u.unit)), st, sd);
        table.appendChild(tr);
      });
      children.push(scrollable(table));
    }
    return card(title, s.status, { reason: s.reason, wide: true,
      time: when("観測時刻", source.written_at, source.reason_code), children: children });
  }

  function positive(status) {
    var tone = word(status).tone;
    return tone === "ok" || tone === "info";
  }

  /* The same thing read two ways: directly by this page's account, and from
     the snapshot its daemon writes. Each card says which path it is; a direct
     read this account may not make says so; and when the two disagree, both
     cards say they disagree instead of leaving one to look wrong. */
  function pairNotes(direct, snapSec, snapAccess, daemon) {
    var snap = snapSec ? statusWithAccess(snapSec.status, snapSec.reason_code, snapAccess) : null;
    var forDirect = [el("p", "small path", "経路：この画面のアカウント（azui）が直接読んだ結果")];
    var copy = state.model && state.model.snapshot_reader === "ui" ? "の UI 用コピー（run/ui-read、azui が読める）" : "";
    var forSnap = [el("p", "small path", "経路：デーモン（" + daemon + "）が書いたスナップショット" + copy + "。直接の読取とは別の経路")];
    if (direct.status === "permission_denied") {
      forDirect.push(el("p", "note", "このアカウントでは直接読めません。デーモンのスナップショット（「運用者向けスナップショット」のカード）を参照してください。"));
    } else if (snap && snap.status !== "permission_denied" && positive(direct.status) !== positive(snap.status)) {
      var said = "▲ 直接の読取（" + word(direct.status).ja + "）とデーモンのスナップショット（" + word(snap.status).ja +
        "）が一致しません。直接の読取は情報源が無い・読めない・壊れている場合に、スナップショットはデーモンが別の状態を見ているか古い場合に食い違います。各カードの理由と時刻を確認してください。";
      forDirect.push(el("p", "note warn", said));
      forSnap.push(el("p", "note warn", said));
    }
    return { direct: forDirect, snap: forSnap };
  }

  // -- screens ---------------------------------------------------------------

  /* The four answers of the normal screen (`ui_model.summarize`): is
     communication kept, what is happening, what is handled automatically,
     what the person on duty does next. Observed facts, AI inference, Edge's
     decision and the execution result are separate blocks, never merged. */
  var BASIS_TITLES = { observed: "観測事実", ai_inference: "AI の推測", edge_decision: "Edge の判断（未実行）",
    execution_result: "実際の執行結果" };

  function basisLine(b) {
    var text_ = label("basis", b.code);
    var node = el("li");
    node.appendChild(el("span", null, text_));
    if (b.code === "default_route" && b.families) {
      node.appendChild(el("span", "note", "IPv4：" + label("path", b.families.ipv4) + "、IPv6：" + label("path", b.families.ipv6)));
      if (b.observed_at !== undefined) { node.appendChild(when("観測時刻", b.observed_at)); }
    } else if (b.code === "edge_unit_state") {
      node.appendChild(el("span", "note", "azazel-edge-core.service：" + text(b.active_state)));
    } else if (b.code === "open_incidents_total") {
      node.appendChild(el("span", "note", typeof b.count === "number" ? "未解決 " + b.count + " 件（受信側の台帳の件数）"
        : "受信側の件数を確認できない"));
    } else if (b.code === "open_incidents_listed") {
      node.appendChild(el("span", "note", "一覧の未解決 " + b.count + " 件（一覧は最新 " + b.shown + " 件まで）" +
        (typeof b.most_severe === "number" ? "、最も重大な重大度 " + b.most_severe + "（数値が小さいほど重大）" : "")));
      if (b.latest !== null && b.latest !== undefined) { node.appendChild(when("最後の観測", b.latest)); }
      if (b.reason_code) { node.appendChild(reasonLine(b.reason_code)); }
    } else if (b.code === "list_differs_from_intake") {
      node.appendChild(el("span", "note warn", "受信側は " + b.count + " 件、一覧は " + b.listed + " 件。" +
        (b.listed < b.count ? "一覧に載っていない未解決があり得る（一覧は最新 20 件まで、説明器の遅れ・失敗で欠ける）"
          : "一覧に未解決が残っているが受信側の件数は少ない（終了の反映遅れの可能性）")));
    } else if (b.code === "explainer_behind") {
      node.appendChild(el("span", "note warn", text(b.counter) + "：" + b.count));
    } else if (b.code === "ai_explanations") {
      node.appendChild(el("span", "note", b.count + " 件に AI の説明あり（推測。事実ではない）"));
    } else if (b.code === "would_not_executed") {
      var acts = Object.keys(b.actions || {});
      node.appendChild(el("span", "note", acts.length ? acts.map(function (a) {
        return word(a).ja + "（" + a + "）" + b.actions[a] + " 件"; }).join("、") : "未解決のインシデントに Edge の判断はありません"));
    } else if (b.reason_code) {
      node.appendChild(reasonLine(b.reason_code));
    }
    node.appendChild(el("span", "en", b.code));
    return node;
  }

  function label(kind, value) {
    var table = state.labels && state.labels.summary && state.labels.summary[kind] ? state.labels.summary[kind] : {};
    if (value === null || value === undefined) { return "未観測"; }
    return Object.prototype.hasOwnProperty.call(table, value) ? table[value] : "（未登録：" + value + "）";
  }

  function answerCard(title, a) {
    a = a || { status: null, basis: [] };
    var children = [];
    BASIS_KINDS.forEach(function (kind) {
      var items = (a.basis || []).filter(function (b) { return b.kind === kind; });
      if (!items.length) { return; }
      var b = block(BASIS_TITLES[kind]);
      b.appendChild(list(items.map(basisLine)));
      children.push(b);
    });
    if (a.intake) { children.push(el("p", "small", "受信（受信）の状態：" + reasonText(a.intake))); }
    return card(title, a.status, { reason: a.reason_code, wide: true, time: evaluatedAt(), children: children });
  }

  var BASIS_KINDS = ["observed", "ai_inference", "edge_decision", "execution_result"];

  /* The read model names the screens of the earlier six-screen page
     (ui-model/1 `next`). They map onto the five screens; the read model is unchanged.
     A stale source is opened where its card now lives. */
  var SCREEN_OF = { overview: "integrated", incidents: "soc", knowledge: "soc", noc: "noc", setup: "recovery", detail: "recovery" };
  var SOURCE_SCREEN = { noc: "noc", services: "sustainment", knowledge_status: "soc",
    mio_status: "soc", intake: "soc", explainer: "soc", recent: "soc" };

  function screenFor(item) {
    if (item.screen === "detail" && item.sources && SOURCE_SCREEN[item.sources[0]]) { return SOURCE_SCREEN[item.sources[0]]; }
    return item.screen ? SCREEN_OF[item.screen] || null : null;
  }

  function nextCard(a) {
    a = a || { status: null, items: [] };
    var ol = el("ol", "steps");
    (a.items || []).forEach(function (item) {
      var li = el("li");
      add(li, el("p", null, label("next", item.code)), el("span", "en", item.code));
      if (item.sources) { li.appendChild(el("p", "small", "対象：" + item.sources.map(function (s) {
        return label("source", s); }).join("、"))); }
      if (item.step) { li.appendChild(el("p", "small", "手順：" + text(item.step))); }
      var to = screenFor(item);
      if (to) {
        var go = goButton("go", to);
        go.dataset.focusKey = "next-" + item.code;
        go.textContent = state.labels.sections[to] + " を開く";
        li.appendChild(go);
      }
      if (item.command) { add(li, el("span", "small", "端末のコマンド（表示のみ。この画面は実行しない）"), el("code", "cmd", item.command)); }
      ol.appendChild(li);
    });
    return card("担当者が次にすること", a.status, { reason: a.reason_code, wide: true, time: evaluatedAt(), children: [ol] });
  }

  // Local presentation state only: no new read leaves or requests.
  function dashboardRows(recent, filter, sort) {
    var rows = recent && recent.snapshot && Array.isArray(recent.snapshot.incidents) ? recent.snapshot.incidents : [];
    return rows.slice(0, 100).filter(function (r) {
      return r && typeof r.incident_id === "string" && (filter !== "open" || r.state === "open");
    }).sort(function (a, b) {
      function numeric(v, fallback) { return typeof v === "number" && isFinite(v) ? v : fallback; }
      if (sort === "severity") {
        var d = numeric(a.most_severe, 99) - numeric(b.most_severe, 99);
        if (d) return d;
      }
      return numeric(b.last_seen, 0) - numeric(a.last_seen, 0) || a.incident_id.localeCompare(b.incident_id);
    });
  }

  function layoutToggle(panel) {
    // DOMINION opens SOC on the table (#415's layout); the card list stays one press away.
    var toggle = el("button", null, state.socLayout ? "全件をカードで表示" : "一覧表に戻す");
    toggle.type = "button";
    toggle.dataset.focusKey = "layout";
    toggle.setAttribute("aria-pressed", String(!state.socLayout));
    listen(toggle, "click", function (toggle) { state.socLayout = !state.socLayout; render(); });
    panel.appendChild(toggle);
  }

  function dashboardStatus(panel) {
    var loop = section("edge_loop") || {}, recent = loop.recent || {}, intake = loop.intake || {};
    var rs = statusWithAccess(recent.status, recent.reason_code, "incident_recent");
    var is = statusWithAccess(intake.status, intake.reason_code, "edge_intake_status");
    var rows = dashboardRows(recent, "all", "time");
    var grid = el("div", "grid soc-cards");
    add(grid, card("保持一覧の範囲", rs.status, {reason: rs.reason, children: [
      el("p", "metric", recent.snapshot ? String(rows.length) : "—"),
      el("p", "small", "最大 100 件の保持行。未解決総数・実行済み対処数ではありません。")]}),
      card("Edge 受信・鮮度", is.status, {reason: is.reason, time: when("観測時刻", (intake.source || {}).written_at)}));
    var health = section("health") || [], audit = health.filter(function (h) { return h.subject === "audit"; })[0];
    add(grid, audit ? card("監査", audit.status, {reason: audit.reason_code}) : pendingCard("監査", "audit"));
    [ ["Knowledge Lite", "knowledge_lite"], ["M.I.O.（助言）", "mio_status"] ].forEach(function (pair) {
      var value = section(pair[1]);
      add(grid, value ? genericCard(pair[0], value, {compact: true, access: pair[1]}) : pendingCard(pair[0], pair[1]));
    });
    add(panel, grid, el("p", "small", "時間推移：利用不可。この読取モデルには保持履歴がありません。欠落を 0 に置き換えません。"));
  }

  function incidentTable(panel, recent) {
    var controls = el("div", "soc-filters");
    [["絞り込み", "filter", [["all", "すべて"], ["open", "未解決のみ"]]],
      ["並び順", "sort", [["severity", "重大度（小さい値が優先）"], ["time", "最終観測が新しい順"]]]].forEach(function (spec) {
      var lab = el("label", null, spec[0] + " "), select = el("select");
      select.dataset.focusKey = spec[1];
      spec[2].forEach(function (pair) { var option = el("option", null, pair[1]); option.value = pair[0]; select.appendChild(option); });
      select.value = spec[1] === "filter" ? state.incidentFilter : state.incidentSort;
      listen(select, "change", function (select) {
        if (spec[1] === "filter") state.incidentFilter = select.value; else state.incidentSort = select.value;
        render();
      });
      add(lab, select); add(controls, lab);
    });
    var rows = dashboardRows(recent, state.incidentFilter, state.incidentSort);
    var wrap = el("div", "soc-table-wrap"), table = el("table", "soc-table");
    var caption = el("caption", null, "保持一覧 " + rows.length + " 行（最大 100）。送信元はこの読取モデルでは提供されません。");
    var head = el("thead"), hr = el("tr");
    ["最終観測", "重大度", "状態", "Edge の判断（未実行）", "説明状態", "根拠"].forEach(function (name) { var th=el("th", null, name); th.scope="col"; hr.appendChild(th); });
    head.appendChild(hr); var tbody=el("tbody");
    rows.forEach(function (row) {
      var tr=el("tr"), d=row.edge_decision || {}, ex=row.explanation || {};
      [when("時刻", row.last_seen), text(row.most_severe), incidentState(row.state), "未実行の判断：" + text(d.action), badge(ex.state)].forEach(function (value) {
        var td=el("td"); if (typeof value === "object") td.appendChild(value); else td.textContent=value; tr.appendChild(td);
      });
      var td=el("td"), button=el("button", null, "根拠を見る"); button.type="button";
      button.dataset.focusKey="incident:" + row.incident_id;
      button.setAttribute("aria-pressed", String(state.selectedIncident === row.incident_id));
      listen(button, "click", function (button) { if (state.selectedIncident !== row.incident_id) { state.hseq++; state.handoff = null; } state.selectedIncident=row.incident_id; render(); var box=$("soc-incident-detail"); if(box)box.focus(); });
      add(td,button); add(tr,td); tbody.appendChild(tr);
    });
    add(table,caption,head,tbody); add(wrap,table); add(panel,controls,wrap);
    var detail=el("section", "soc-detail"); detail.id="soc-incident-detail"; detail.tabIndex=-1; detail.dataset.focusKey="incident-detail";
    var selected=dashboardRows(recent,"all","time").filter(function (r) {return r.incident_id===state.selectedIncident;})[0];
    if (selected) detail.appendChild(incidentCard(selected));
    else detail.appendChild(el("p", null, state.selectedIncident ? "選択した行は現在の保持一覧にありません。別の行へ自動で関連付けません。" : "一覧からインシデントを選んで根拠を確認してください。"));
    panel.appendChild(detail);
  }

  // -- graphical summaries (統合 and the screens they lead to) -----------------
  // Each picture is drawn from the same fields the cards below show, with the
  // same word and symbol; a missing or unread input is drawn as unknown, never
  // as normal. Nothing here adds a fact or a judgement of its own.

  function goButton(cls, screen) {
    var b = el("button", cls);
    b.type = "button";
    listen(b, "click", function (b) { selectTab(screen, true); });
    return b;
  }

  /* The four questions an operator acts on (the CCIR of this screen): the
     answer word, how much of it rests on observation, and the screen to open. */
  function questionBoard(panel) {
    var s = state.model.summary || {};
    var qs = [
      ["通信は維持されているか", s.communication, "noc"],
      ["何が起きているか", s.events, "soc"],
      ["何を自動対処しているか", s.response, "soc"],
      ["次に何をするか", s.next, "recovery"]
    ];
    var board = el("div", "qboard");
    qs.forEach(function (q, i) {
      var a = q[1] || { status: null, basis: [] };
      var b = goButton("q tone-" + word(a.status).tone, q[2]);
      b.dataset.focusKey = "q-" + i;
      add(b, el("span", "q-num", "Q" + (i + 1)), el("span", "q-title", q[0]), badge(a.status));
      var counts = el("span", "q-basis");
      var total = 0;
      (a.basis || []).forEach(function (x) { total++; });
      BASIS_KINDS.forEach(function (kind) {
        var n = (a.basis || []).filter(function (x) { return x.kind === kind; }).length;
        if (n) { counts.appendChild(el("span", "chip", BASIS_TITLES[kind] + " " + n)); }
      });
      if (!total && i !== 3) { counts.appendChild(el("span", "chip dim", "根拠なし")); }
      if (i === 3 && a.items && a.items.length) {
        counts.appendChild(el("span", "q-next", label("next", a.items[0].code)));
      }
      add(b, counts, el("span", "q-go", state.labels.sections[q[2]] + " を開く →"));
      board.appendChild(b);
    });
    panel.appendChild(board);
  }

  function copNode(kicker, name, status, lines, screen) {
    var n = goButton("cop-node tone-" + word(status).tone, screen);
    add(n, el("span", "cop-kicker", kicker), el("span", "cop-name", name), badge(status));
    (lines || []).forEach(function (line) { if (line) { n.appendChild(el("span", "cop-line", line)); } });
    return n;
  }

  function link(cls, caption) {
    var l = el("div", "cop-link " + cls);
    l.appendChild(el("span", "cop-cap", caption));
    return l;
  }

  /* The picture of where this node sits: the uplink it observes, the Edge
     that decides and enforces, and the two parts it reads. A line is solid
     only where a path was observed; otherwise dashed. */
  function copMap() {
    var s = state.model.summary || {};
    var comm = s.communication || {};
    var route = (comm.basis || []).filter(function (b) { return b.code === "default_route"; })[0];
    var noc = section("noc");
    var reach = noc && noc.snapshot && noc.snapshot.uplink ? noc.snapshot.uplink.reachability : null;
    var edge = section("edge_core") || {};
    var services = section("services");
    var units = countedUnits(services && services.snapshot && Array.isArray(services.snapshot.units) ? services.snapshot.units : []);
    var running = units.filter(function (u) { return u.active_state === "active"; }).length;
    var kl = section("knowledge_lite") || {};
    var mio = section("mio") || {};
    var observed = comm.status === "path_observed";
    var map = el("div", "cop");
    add(map,
      copNode("上流", "既定経路", comm.status, [
        route && route.families ? "IPv4：" + label("path", route.families.ipv4) + "　IPv6：" + label("path", route.families.ipv6) : null,
        reach && reach.reason ? "到達性：" + reasonText(reach.reason) : null], "noc"),
      link(observed ? "is-observed" : "is-unknown", observed ? "経路を観測" : "経路は未確認"),
      copNode("このノード", "Nexus", services ? services.status : "not_collected", [
        "観測・説明・助言のみ",
        units.length ? "稼働中のユニット " + running + " / " + units.length : null], "sustainment"),
      link(edge.status === "absent" || !edge.status ? "is-unknown" : "is-observed", "判断と執行は Edge"),
      copNode("判断・執行", "Edge", edge.status || null, [
        edge.reason_code ? reasonText(edge.reason_code) : null,
        s.response ? "自動対処：" + word(s.response.status).ja : null], "soc"),
      el("div", "cop-drop"),
      el("div", "cop-subs"));
    var subs = map.lastChild;
    add(subs,
      copNode("参照", "Knowledge Lite", kl.status || null, [kl.reason_code ? reasonText(kl.reason_code) : null], "soc"),
      copNode("助言", "M.I.O.", mio.status || null, [mio.reason_code ? reasonText(mio.reason_code) : null], "soc"));
    var box = el("article", "card cop-card tone-info");
    add(box, el("h3", null, "状況図"), map,
      el("p", "small", "線は受動観測で経路を確かめた所だけ実線で描きます。到達性（疎通）は能動確認をしないため、この図からは分かりません。"));
    return box;
  }

  /* Throughput of the uplink's egress interface, one sample per NOC
     observation (deduplicated by its time), kept only while this page is open. */
  function egressQuality() {
    var noc = section("noc");
    var snap = noc && noc.snapshot;
    if (!snap || !snap.uplink || !snap.interfaces || !Array.isArray(snap.interfaces.value)) { return null; }
    var v4 = snap.uplink.ipv4 && snap.uplink.ipv4.value && snap.uplink.ipv4.value.table_main;
    var egress = v4 && Array.isArray(v4.egress_ifindex) ? v4.egress_ifindex[0] : undefined;
    if (typeof egress !== "number") { return null; }
    var iface = snap.interfaces.value.filter(function (i) { return i.ifindex === egress; })[0];
    var q = iface && iface.quality;
    if (!q || q.state !== "observed" || !q.value || typeof q.value.rx_bps !== "number" || typeof q.value.tx_bps !== "number") { return null; }
    return { ifindex: egress, at: snap.observed_at, rx: q.value.rx_bps, tx: q.value.tx_bps };
  }

  function recordThroughput() {
    var q = state.model ? egressQuality() : null;
    if (!q || toEpoch(q.at) === null) { return; }
    var last = state.tput[state.tput.length - 1];
    if (last && last.at === q.at && last.ifindex === q.ifindex) { return; }
    if (last && last.ifindex !== q.ifindex) { state.tput = []; }
    state.tput.push(q);
    if (state.tput.length > 40) { state.tput.shift(); }
  }

  function bps(n) {
    if (n >= 1e6) { return (n / 1e6).toFixed(2) + " Mbps"; }
    if (n >= 1e3) { return (n / 1e3).toFixed(1) + " kbps"; }
    return Math.round(n) + " bps";
  }

  function spark(title, key, max) {
    var row = el("div", "spark-row");
    var bars = el("div", "spark");
    bars.setAttribute("aria-hidden", "true");
    state.tput.forEach(function (p) {
      var level = max > 0 ? Math.round(p[key] / max * 20) : 0;
      bars.appendChild(el("span", "bar lv-" + Math.max(0, Math.min(20, level))));
    });
    var latest = state.tput[state.tput.length - 1];
    add(row, el("span", "spark-label", title), bars, el("span", "spark-value", latest ? bps(latest[key]) : "なし"));
    return row;
  }

  function throughputCard() {
    var box = el("article", "card tput-card tone-info");
    box.appendChild(el("h3", null, "上流の通信量（受動観測）"));
    if (!state.tput.length) {
      box.appendChild(el("p", "small", "描ける観測がまだありません。NOC の受動観測に、既定経路の出口インターフェースの通信量が無いか、まだ届いていません。"));
      return box;
    }
    var max = 0;
    state.tput.forEach(function (p) { max = Math.max(max, p.rx, p.tx); });
    add(box, spark("受信", "rx", max), spark("送信", "tx", max),
      el("p", "small", "インターフェース " + state.tput[0].ifindex + "。この画面を開いてからの観測 " + state.tput.length +
        " 回分（NOC の観測は 60 秒ごとで、各回は約 1 秒間の計測）。" + (max > 0
          ? "棒の高さは期間内の最大 " + bps(max) + " を上端とする比で、5% 刻みに丸めています。"
          : "期間内の観測はすべて 0 bps でした（その 1 秒間に通信がなかったという観測で、不通の意味ではありません）。")),
      when("最新の観測時刻", state.tput[state.tput.length - 1].at));
    return box;
  }

  /* Storage: the share available on the state filesystem as a ring, drawn in
     5% steps; the number beside it is exact. */
  function storageRing() {
    var sec = section("storage");
    var box = el("article", "card ring-card tone-" + word(sec ? sec.status : "not_collected").tone);
    box.appendChild(el("h3", null, "保存容量"));
    var loc = sec && Array.isArray(sec.locations) ? sec.locations.filter(function (l) { return l.label === "state_root"; })[0] : null;
    if (!loc || typeof loc.available_bytes !== "number" || typeof loc.total_bytes !== "number" || !(loc.total_bytes > 0)) {
      add(box, badge(sec ? sec.status : "not_collected"), el("p", "small", "空き容量を描ける観測がありません。"));
      return box;
    }
    var share = loc.available_bytes / loc.total_bytes;
    var ring = el("div", "ring p-" + Math.round(share * 20) * 5);
    ring.setAttribute("aria-hidden", "true");
    add(ring, el("span", "ring-value", (share * 100).toFixed(1) + "%"), el("span", "ring-sub", "空き"));
    var facts = el("div", "ring-facts");
    add(facts, el("span", "ring-big", humanBytes(loc.available_bytes) + " 空き"),
      el("span", null, "全体 " + humanBytes(loc.total_bytes) + "（root 以外が使える量）"),
      el("span", "small", "状態の保存先（監査・Edge インシデントも同じファイルシステム）"),
      when("観測時刻", sec.source ? sec.source.observed_at : null));
    var row = el("div", "ring-row");
    add(row, ring, facts);
    add(box, row);
    return box;
  }

  /* Resources as rings, one per measure, all drawn the same way as the storage
     ring (owner, 2026-12-10): the share of room left, its colour from the same
     thresholds as everywhere else. Temperature has no share and stays a word. */
  function gaugeRing(l) {
    var box = el("div", "gauge tone-" + l.tone);
    var hasPct = typeof l.pct === "number";
    var ring = el("div", "ring r-" + l.tone + " p-" + (hasPct ? Math.max(0, Math.min(100, Math.round(l.pct / 5) * 5)) : l.tone === "unknown" ? 0 : 100));
    ring.setAttribute("aria-hidden", "true");
    add(ring, el("span", "ring-value", hasPct ? Math.round(l.pct) + "%" : l.text.split("（")[0]), el("span", "ring-sub", hasPct ? "余裕" : ""));
    add(box, ring, el("span", "gauge-name", l.name), el("span", "sr-only", "：" + l.text));
    return box;
  }

  function gaugesCard() {
    var levels = resourceLevels().filter(function (l) { return l.key !== "psi-memory"; });
    var tone = worstTone(levels.map(function (l) { return l.tone; }).filter(function (t) { return t !== "unknown"; }));
    var box = el("article", "card wide gauges-card tone-" + (tone || "unknown"));
    box.appendChild(el("h3", null, "資源の余裕"));
    var row = el("div", "gauges");
    levels.forEach(function (l) { row.appendChild(gaugeRing(l)); });
    var r = section("resources");
    add(box, row, el("p", "small", "残りの余裕を 5% 刻みで描いています。3 割未満で赤、6 割未満で黄です。メモリの色は空きの量ではなく、メモリ待ち（PSI）の余裕で決めます。" +
      (r && r.power && resourceGroup(r.power) ? "電源：" + powerText(r.power) + "。" : "")),
      when("読取時刻", r && r.source && typeof r.source.observed_at === "number" ? new Date(r.source.observed_at * 1000).toISOString() : null, null));
    return box;
  }

  /* Units as a map: one tile per unit with its state in words. Inactive is
     not a fault here: governed units stay masked until activation grants them. */
  var UNIT_LOOK = {
    active: ["u-active", "●", "稼働"], activating: ["u-busy", "◐", "起動中"], deactivating: ["u-busy", "◑", "停止中"],
    reloading: ["u-busy", "◐", "再読込中"], inactive: ["u-idle", "○", "停止"], failed: ["u-failed", "■", "失敗"]
  };

  /* Units that are idle by design on this product (packaging/systemd):
     the activation pass and the bootstrap audit helper (the loop's writer is
     auditd-loop), the commissioning daemon, one-shot probes, the timer-driven observers and the
     socket-activated UI. Idle, they are shown as waiting and are not counted
     as functions that should run. A failure is still a failure, and an unread
     state is still unknown. */
  var HELPER_UNITS = {
    "azazel-activated.service": "起動時の有効化処理",
    "azazel-auditd.service": "起動時の補助",
    "azazel-commissiond.service": "コミッショニングのときだけ動く",
    "azazel-edge-probe-preflight.service": "一回きりの確認",
    "azazel-edge-probed.service": "一回きりの確認",
    "azazel-noc-observe.service": "タイマーで短く動く",
    "azazel-units-observe.service": "タイマーで短く動く",
    "azazel-ui.service": "要求があるときだけ動く"
  };

  /* How a unit is drawn: [class, mark, word]. `not-found` means the unit is not
     part of this node's install; `not-loaded` is systemd holding no object
     (nothing on this node pulled it in). Both are neutral, never green. */
  function unitLook(u) {
    if (!u || u.status !== "read") { return ["u-none", "？", "不明"]; }
    if (u.load_state === "not-found") { return ["u-none", "–", "この構成に無い"]; }
    if (HELPER_UNITS[u.unit] && u.active_state !== "failed" && u.active_state !== "active" &&
        u.active_state !== "activating" && u.active_state !== "reloading") {
      return ["u-none", "–", "待機（" + HELPER_UNITS[u.unit] + "）"];
    }
    if (u.load_state === "not-loaded") { return ["u-none", "–", "読込なし（この構成では動いていない）"]; }
    return UNIT_LOOK[u.active_state] || ["u-none", "？", "不明"];
  }

  /* The units counted as functions that should be running: not a helper, not
     absent from this install, and not a unit systemd holds no object for
     (nothing pulled it in on this node). Unknown units are counted (as not
     running), and a failed one always is. */
  function countedUnits(units) {
    return units.filter(function (u) {
      if (u && u.status === "read" && (u.load_state === "not-found" || u.load_state === "not-loaded")) { return false; }
      return !(u && HELPER_UNITS[u.unit] && u.active_state !== "failed");
    });
  }

  function unitMap(compact) {
    var sec = section("services");
    var units = sec && sec.snapshot && Array.isArray(sec.snapshot.units) ? sec.snapshot.units : [];
    var box = el("article", "card units-card tone-" + word(sec ? sec.status : "not_collected").tone + (compact ? "" : " wide"));
    box.appendChild(el("h3", null, "サービスの稼働状況"));
    if (!units.length) {
      add(box, badge(sec ? sec.status : "not_collected"), el("p", "small", "ユニットの観測がありません。"));
      return box;
    }
    var map = el("ul", "umap");
    var tally = {};
    units.forEach(function (u) {
      var look = unitLook(u);
      tally[look[2]] = (tally[look[2]] || 0) + 1;
      var op = compact ? null : restartControl(u);
      // An open confirmation or a result takes the whole row, so its sentence reads in one line.
      var wide = op && (state.ops.confirm === u.unit || state.ops.busy[u.unit] || state.ops.results[u.unit]);
      var li = el("li", "u " + look[0] + (wide ? " u-wide" : ""));
      var m = el("span", "u-mark", look[1]);
      m.setAttribute("aria-hidden", "true");
      add(li, m, el("span", "u-name", text(u.unit).replace(/^azazel-/, "").replace(/\.service$/, "")),
        el("span", "u-state", look[2]), op);
      map.appendChild(li);
    });
    add(box, map, el("p", "small", Object.keys(tally).map(function (k) { return k + " " + tally[k]; }).join("　") +
      "。停止は異常の意味ではありません（統制下のユニットはアクティベーションが許可するまでマスクのままです）。補助のユニットはふだん止まっています。"),
      passLine(sec.snapshot.activation_pass),
      when("観測時刻", sec.source ? sec.source.written_at : null));
    return box;
  }

  /* This boot's activation pass as the observer copied it (ADR-0027). The
     activation ledger is the record; this is a copy for reading. */
  var PASS_NOT_SHOWN = {
    absent: "この起動のパスの要約はありません（パスが完了していないか、縮退で消されました）。",
    refused: "パスの要約を拒否しました（コントローラーが書く形と違います）。",
    stale: "パスの要約は別の起動のものなので表示しません。",
    boot_unknown: "この起動の ID を読めないため、パスの要約を表示しません。"
  };

  function passLine(observation) {
    if (!observation || typeof observation !== "object") return null;
    var s = observation.summary;
    if (!s) return el("p", "small", "活性化パス：" + (PASS_NOT_SHOWN[observation.status] || "表示できません。"));
    var withheld = Array.isArray(s.withheld_units) ? s.withheld_units : [];
    var reasons = {};
    withheld.forEach(function (w) { (reasons[w.reason] = reasons[w.reason] || []).push(text(w.unit)); });
    var parts = ["この起動の活性化パス（" + text(s.occurred_at) + "、活性化台帳 #" + text(s.ledger_sequence) +
      "）：許可 " + (Array.isArray(s.granted) ? s.granted.length : 0) + "、保留 " + withheld.length];
    Object.keys(reasons).sort().forEach(function (r) {
      parts.push("保留の理由 " + r + "：" + reasons[r].join("、"));
    });
    if (Array.isArray(s.failed_health_checks) && s.failed_health_checks.length) {
      parts.push("ok でなかった健康検査：" + s.failed_health_checks.join("、"));
    }
    return el("p", "small", parts.join("。") + "。");
  }

  /* Setup steps in plain Japanese (owner, 2026-12-10: the recovery screen was
     hard to read). [name, what it means for the field]. The step id, its English
     detail and its command stay in the detail view. */
  var STEP_JA = {
    "installed-files": ["導入したファイルの確認", "入っているプログラムが、確認済みのものと同じかを照らし合わせます。"],
    "host-preflight": ["機器の事前確認", "機器とネットワークの口が、使える状態かを確かめます。"],
    "commissioning": ["構成の記録", "この装置の機器と経路を記録します。"],
    "commission-review": ["構成の記録の確認", "記録した構成を、承認した人の署名と照らし合わせます。"],
    "bootstrap-deployment": ["初期配置", "最初に置く設定の一式です。"],
    "bootstrap-selection": ["初期配置の選択", "最初に使う設定の組み合わせを選びます。"],
    "knowledge-store": ["知識（Knowledge Lite）の保管", "攻撃手法の知識を装置の中に置きます。"],
    "knowledge-trust": ["知識の信頼登録", "置いた知識が正しい出どころのものかを確かめる鍵を登録します。"],
    "mission-pack": ["任務パック", "任務ごとの設定のまとまりです。"],
    "operator-observers": ["運用状況の定期観測", "通信とサービスの状態を定期的に記録する仕組みです。"],
    "provider-admission": ["AI 提供元の承認", "AI の提供元を受け入れる手続きです。"],
    "activation-units": ["守りの起動許可", "承認に従って、守りのサービスを起動します。"],
    "integration-broker": ["外部連携", "外部の仕組みとの連携です。この構成では対象外です。"],
    "mio-configuration": ["M.I.O. の設定", "助言の仕組み（M.I.O.）の段階と設定です。"]
  };
  function stepName(name) { return STEP_JA[name] ? STEP_JA[name][0] : text(name); }

  function stepList(steps) {
    var box = el("article", "card wide steps-card");
    box.appendChild(el("h3", null, "セットアップの手順"));
    var ol = el("ol", "step-list");
    steps.forEach(function (st, i) {
      var w = word(st.status);
      var li = el("li", "step-row tone-" + w.tone);
      var mark = el("span", "step-mark", state.labels.tones[w.tone] ? state.labels.tones[w.tone].mark : "？");
      mark.setAttribute("aria-hidden", "true");
      add(li, mark, el("span", "step-num", String(i + 1)), el("span", "step-name", stepName(st.name)),
        el("span", "step-word", w.ja),
        st.status === "done" ? null : el("span", "step-what", STEP_JA[st.name] ? STEP_JA[st.name][1] : ""));
      ol.appendChild(li);
    });
    add(box, ol, el("p", "small", "守りが動いているかは、ダッシュボードの判定と持続の画面で確かめてください。各手順の詳細とコマンドは「詳細」表示にあります。"));
    return box;
  }

  /* Setup as a track: one segment per step in the guide's order, the next
     step marked. */
  function stageTrack(wide) {
    var guide = state.model.setup || {};
    var steps = Array.isArray(guide.steps) ? guide.steps : [];
    var next = state.model.summary && state.model.summary.next && state.model.summary.next.items &&
      state.model.summary.next.items[0] ? state.model.summary.next.items[0].step : null;
    var box = el("article", "card track-card tone-" + word(guide.status === "read" ? "read" : guide.status).tone + (wide ? " wide" : ""));
    box.appendChild(el("h3", null, "セットアップの進行"));
    if (!steps.length) {
      add(box, badge(guide.status || null), reasonLine(guide.reason_code));
      return box;
    }
    var track = el("ol", "track");
    var tally = {};
    steps.forEach(function (st, i) {
      var w = word(st.status);
      tally[w.ja] = (tally[w.ja] || 0) + 1;
      var li = el("li", "seg tone-" + w.tone + (st.name === next ? " is-next" : ""));
      var m = el("span", "seg-mark", state.labels.tones[w.tone] ? state.labels.tones[w.tone].mark : "？");
      m.setAttribute("aria-hidden", "true");
      add(li, m, el("span", "seg-num", String(i + 1)), el("span", "seg-name", stepName(st.name)),
        el("span", "sr-only", "：" + w.ja + (st.name === next ? "（次の手順）" : "")));
      track.appendChild(li);
    });
    add(box, track, el("p", "small", Object.keys(tally).map(function (k) { return k + " " + tally[k]; }).join("　") +
      (next ? "。次の手順：" + next : "")));
    return box;
  }

  function basisOf(answer, code) {
    return ((answer || {}).basis || []).filter(function (b) { return b.code === code; })[0] || null;
  }

  /* One fact in a digest: a large value, what it is, and where it came from.
     A value that was not observed is written as such, never as 0. */
  function fact(value, what, source, tone) {
    var known = value !== null && value !== undefined;
    var f = el("div", "fact" + (known ? "" : " is-unknown") + (tone ? " tone-" + tone : ""));
    add(f, el("span", "fact-value", known ? String(value) : "未測定"),
      el("span", "fact-what", what), source ? el("span", "fact-src", source) : null);
    return f;
  }

  function digestHead(box, kicker, title, status, screen, here) {
    var h = el("div", "digest-head");
    add(h, el("span", "kicker", kicker), el("h3", null, title), badge(status));
    if (!here) {
      var go = goButton("go", screen);
      go.dataset.focusKey = "digest-" + screen;
      go.textContent = "開く";
      h.appendChild(go);
    }
    box.appendChild(h);
  }

  /* SOC and NOC side by side at equal width: neither is a sub-view of the other. */
  function socDigest(here) {
    var s = state.model.summary || {};
    var ev = s.events || {};
    var total = basisOf(ev, "open_incidents_total");
    var listed = basisOf(ev, "open_incidents_listed");
    var resp = basisOf(s.response, "would_not_executed");
    var listUsable = !!listed && !listed.reason_code;
    var box = el("article", "card digest tone-" + word(ev.status).tone);
    digestHead(box, "SOC", "セキュリティ運用", ev.status, "soc", here);
    var facts = el("div", "facts");
    add(facts,
      fact(total ? total.count : null, "未解決インシデント（総数）", "受信の台帳"),
      // A list that could not be used counts nothing: its 0 is not "none" (R389-02).
      fact(listUsable ? listed.count : null, "保持一覧の未解決行", listUsable ? "表示 " + listed.shown + " 行中" : "一覧を使えない"),
      fact(!listUsable ? null : listed.most_severe === null || listed.most_severe === undefined ? "なし" : listed.most_severe,
        "最も重い重大度（小さいほど重い）", "保持一覧"),
      fact(resp ? Object.keys(resp.actions || {}).reduce(function (n, k) { return n + resp.actions[k]; }, 0) : null,
        "Edge の判断（未実行）", "実行結果：なし（観測のみ）"));
    add(box, facts, ev.reason_code ? reasonLine(ev.reason_code) : null);
    return box;
  }

  function nocDigest(here) {
    var s = state.model.summary || {};
    var comm = s.communication || {};
    var noc = section("noc");
    var snap = noc && noc.snapshot;
    var up = snap && snap.uplink ? snap.uplink : {};
    function routes(fam) {
      var f = up[fam];
      if (!f || f.state !== "observed" || !f.value || !f.value.table_main) { return null; }
      return f.value.table_main.default_routes;
    }
    var q = egressQuality();
    var box = el("article", "card digest tone-" + word(comm.status).tone);
    digestHead(box, "NOC", "ネットワーク運用", comm.status, "noc", here);
    var facts = el("div", "facts");
    add(facts,
      fact(routes("ipv4"), "IPv4 の既定経路", "受動観測（netlink）"),
      fact(routes("ipv6"), "IPv6 の既定経路", "受動観測（netlink）"),
      fact(q ? bps(q.rx) + " / " + bps(q.tx) : null, "出口リンクの受信 / 送信", q ? "インターフェース " + q.ifindex + "・約 1 秒の計測" : "通信量の観測なし"),
      fact(null, "到達性・任務サービスの健全性", "能動確認をしないため未測定"));
    add(box, facts, noc && noc.source ? when("観測時刻", noc.source.written_at, noc.source.reason_code) : null);
    return box;
  }

  /* What limits what this screen can tell. Each item is a fact about the
     build or the read model, not a judgement of the node. */
  function constraintStrip() {
    var cap = section("capability") || {};
    var audit = (section("health") || []).filter(function (h) { return h.subject === "audit"; })[0];
    var auditStatus = audit ? statusWithAccess(audit.status, audit.reason_code, "audit_status") : { status: null };
    var strip = el("ul", "constraints");
    [["実行モード", "観測のみ", "Edge の判断は未実行（観測のみ）。Nexus は執行しない", "info"],
      ["機能の段階（権限ではない）", cap.state || null, cap.state ? "fixed component set" : "未取得", cap.state ? "info" : "unknown"],
      ["監査", audit ? word(auditStatus.status).ja : null, "health：audit", audit ? word(auditStatus.status).tone : "unknown"],
      ["到達性", null, "能動確認なし（受動観測のみ）", "unknown"],
      ["任務サービスの健全性", null, "独立したサービス観測なし", "unknown"],
      resourceConstraint()].forEach(function (c) {
      var li = el("li", "constraint tone-" + c[3]);
      add(li, el("span", "c-name", c[0]), el("span", "c-value", c[1] === null ? "未測定" : c[1]),
        el("span", "c-note", c[2]));
      strip.appendChild(li);
    });
    return strip;
  }

  /* -- UI-03: guidance, audit, recovery ------------------------------------------
     Guidance here is deterministic: it restates what the read model observed,
     what limits the reading, what is missing and which next checks the read
     model itself lists. It is not AI output and it commands nothing. AI advice
     appears only where the read model carries it (per incident), labelled as
     inference; without an admitted provider the chip says the product's
     guidance is deterministic, not AI. */

  function modelProvided() {
    var ov = section("operator_view");
    var p = ov && ov.provider;
    return { provided: !!p && p.state === "available", state: p ? p.state : null,
      reasons: p && Array.isArray(p.reason_codes) ? p.reason_codes : [] };
  }

  function guidanceList(title, items, empty) {
    var b = el("div", "g-block");
    b.appendChild(el("h4", null, title));
    var ul = el("ul", "plain");
    items.filter(function (x) { return x; }).forEach(function (x) {
      var li = el("li");
      if (x instanceof Node) { li.appendChild(x); } else { li.textContent = text(x); }
      ul.appendChild(li);
    });
    if (!ul.firstChild) { ul.appendChild(el("li", "dim", empty || "なし")); }
    b.appendChild(ul);
    return b;
  }

  /* The sources a screen depends on that are unknown, stale, unreadable or not
     collected, by the same rules as the summary (`ui-model` next / pending). */
  var SCREEN_SOURCES = {
    integrated: ["noc", "services", "intake", "recent", "explainer", "knowledge_status", "mio_status"],
    soc: ["intake", "recent", "explainer", "knowledge_status", "mio_status"],
    noc: ["noc"], sustainment: ["services"], recovery: ["services"]
  };

  function missingFor(screen) {
    var out = [];
    var items = (state.model.summary && state.model.summary.next && state.model.summary.next.items) || [];
    var wanted = SCREEN_SOURCES[screen] || [];
    items.forEach(function (it) {
      if (!it.sources) { return; }
      it.sources.filter(function (s) { return wanted.indexOf(s) !== -1; }).forEach(function (s) {
        out.push(label("source", s) + "：" + label("next", it.code));
      });
    });
    Object.keys(state.model.pending || {}).forEach(function (name) {
      out.push(name + "：" + reasonText(state.model.pending[name]));
    });
    return out;
  }

  function nextFor(screen) {
    var items = (state.model.summary && state.model.summary.next && state.model.summary.next.items) || [];
    return items.filter(function (it) { return screen === "integrated" || screenFor(it) === screen; }).map(function (it) {
      var li = el("span");
      add(li, el("span", null, label("next", it.code)), it.command ? el("code", "cmd", it.command) : null);
      return li;
    });
  }

  var GUIDANCE = {
    integrated: function () {
      var s = state.model.summary || {};
      return {
        facts: ["通信：" + word((s.communication || {}).status).ja, "出来事：" + word((s.events || {}).status).ja,
          "自動対処：" + word((s.response || {}).status).ja],
        limits: ["Edge の判断は未実行（観測のみ）。Nexus は執行しない", "到達性と任務サービスの健全性は測っていない",
          resourceCounts() ? "資源（電力・温度・負荷）は読取時点の値。色は残りが 3 割未満で赤、6 割未満で黄" : "資源（電力・温度・負荷）はこの読取 API に無い"]
      };
    },
    soc: function () {
      var ev = (state.model.summary || {}).events || {};
      var total = basisOf(ev, "open_incidents_total"), listed = basisOf(ev, "open_incidents_listed");
      var ai = basisOf(ev, "ai_explanations");
      var kl = section("knowledge_lite") || {};
      return {
        facts: [total && total.count !== null ? "未解決（受信の総数）" + total.count + " 件" : "未解決の総数は確認できない",
          listed && !listed.reason_code ? "保持一覧の未解決 " + listed.count + " 行" : "保持一覧は使えない",
          ai ? "AI の説明付き " + ai.count + " 件（推測。事実と分けて表示）" : null],
        limits: ["Edge の判断は未実行（観測のみ）。実行結果は常に「なし」", "Knowledge は参照であり判断の根拠ではない（Knowledge Lite：" + word(kl.status).ja + "）"]
      };
    },
    noc: function () {
      var noc = section("noc");
      return {
        facts: [noc ? "受動観測：" + word(noc.status).ja : "NOC の観測は未取得",
          noc && noc.source ? "観測の鮮度：" + word(noc.source.freshness).ja : null],
        limits: ["受動観測のみ（送信しない）。到達性・名前解決は測っていない", "インターフェースの役割はコミッショニングの証拠が無い限り不明",
          "経路があることと、サービスに届くことは別"]
      };
    },
    sustainment: function () {
      var cap = section("capability") || {};
      var setup = state.model.setup || {};
      return {
        facts: ["機能の段階：" + text(cap.state) + "（権限ではない）", "HG-05：" + (setup.hg05 ? word(setup.hg05).ja : "未取得")],
        limits: ["資源の値は読み取った時点のもの。色は残りが 3 割未満で赤、6 割未満で黄、温度は CPU の上限で決める（ADR-0020 の追記）", "残り時間は推定しない",
          "装置の稼働は任務の継続の証拠ではない"]
      };
    },
    recovery: function () {
      var guide = state.model.setup || {};
      var pending = (guide.steps || []).filter(function (st) { return st.status !== "done" && st.status !== "not-applicable"; });
      return {
        facts: [guide.status === "read" ? "セットアップの未完了 " + pending.length + " 手順" : "セットアップ手順は未取得（" + reasonText(guide.reason_code) + "）",
          explainerBroken() ? "説明器のインシデントチェーンが壊れている（復旧の手掛かりを下に表示）" : null,
          failedUnits() ? "失敗しているユニット " + failedUnits() + " 件" : null],
        limits: ["コマンドは表示するだけ。端末で内容を確かめてから実行する",
          "この画面からできるのは、決まった一覧のサービスの再起動だけ。隔離・設定変更は UI から行わない", "詳しい手順は docs/operations.md（端末側の文書）"]
      };
    }
  };

  function explainerBroken() {
    var loop = section("edge_loop") || {};
    return !!(loop.explainer && loop.explainer.snapshot && loop.explainer.snapshot.chain_broken);
  }

  function failedUnits() {
    var sec = section("services");
    var units = sec && sec.snapshot && Array.isArray(sec.snapshot.units) ? sec.snapshot.units : [];
    return units.filter(function (u) { return u.active_state === "failed"; }).length;
  }

  function guidance(screen) {
    var g = GUIDANCE[screen]();
    var m = modelProvided();
    var box = el("aside", "card guidance tone-info");
    var head = el("div", "digest-head");
    add(head, el("span", "kicker", "M.I.O."), el("h3", null, "運用ガイダンス（決定論・助言のみ）"),
      el("span", "chip" + (m.provided ? "" : " dim"), m.provided ? "AI 提供元あり" : "決定論の案内（AI ではない）"));
    box.appendChild(head);
    if (!m.provided) {
      box.appendChild(el("p", "small", "読み取りモデルには AI の提供元がありません（" + (m.reasons.map(reasonText).join("、") || "提供元の状態：" + text(m.state)) +
        "）。以下は読み取りモデルから決まる案内で、AI の推論ではありません。"));
    }
    var cols = el("div", "g-cols");
    add(cols, guidanceList("観測された事実", g.facts), guidanceList("現在の制約", g.limits),
      guidanceList("不足している情報", missingFor(screen), "この画面の情報源に欠けはありません"),
      guidanceList("確認すべき事項（読み取りモデルの次の操作）", nextFor(screen), "この画面で確認する項目はありません"));
    box.appendChild(cols);
    box.appendChild(el("p", "small", "これは実行の命令ではありません。判断と執行は Edge が行います。"));
    return box;
  }

  /* The audit chain as auditd's snapshot reports it: verification, size,
     segments, free space and its own warning thresholds. Withheld fields say so. */
  function auditCard() {
    var audit = (section("health") || []).filter(function (h) { return h.subject === "audit"; })[0];
    if (!audit) { return pendingCard("監査チェーン", "audit"); }
    var s = statusWithAccess(audit.status, audit.reason_code, "audit_status");
    var c = audit.capacity || null;
    var rows = c ? [
      ["チェーンの検証", c.chain_verified === true ? "検証済み" : c.chain_verified === false ? "検証できない" : "不明"],
      ["チェーンの大きさ", typeof c.chain_bytes === "number" ? humanBytes(c.chain_bytes) + (typeof c.warn_chain_bytes === "number" ? "（警告水準 " + humanBytes(c.warn_chain_bytes) + "）" : "") : null],
      ["セグメント数", c.segments],
      ["ファイルシステムの空き", typeof c.filesystem_free_bytes === "number" ? humanBytes(c.filesystem_free_bytes) + (typeof c.warn_free_bytes === "number" ? "（警告水準 " + humanBytes(c.warn_free_bytes) + "）" : "") : null],
      ["流量制限で要約した件数", c.rate_limited_total],
      ["流量制限の要約で落とした件数", c.rate_limit_summaries_dropped]
    ] : [];
    var children = [];
    // auditd's own thresholds: the warning comes first; the snapshot's word stays as written.
    if (c && c.warning) {
      children.push(el("p", "note warn", "▲ 警告：" + (c.warning_reasons || []).map(function (r) {
        return r === "chain_size" ? "チェーンが警告水準を超えた" : r === "filesystem_free" ? "空きが警告水準を下回った" : r; }).join("、")));
    }
    if (c) { children.push(kv(rows)); } else { children.push(el("p", null, "容量の記録はありません。")); }
    if ((audit.withheld || []).length) { children.push(el("p", "small", "伏せた項目：" + audit.withheld.join("、"))); }
    return card("監査チェーン", s.status, { reason: s.reason || audit.advisory_code,
      time: audit.source ? when("観測時刻", audit.source.written_at, audit.source.reason_code) : evaluatedAt(), children: children });
  }

  /* -- Field COP (ADR-0021) ---------------------------------------------------
     One read model at two levels of detail. The field view answers four
     questions in plain words for an operator who is not a specialist: what is
     happening, what it touches, what is not known, what to check next. The
     detail view is the analyst's. Neither view changes what anyone may do;
     the page performs nothing in either. Every sentence is fixed text chosen
     by a state word or a count; nothing is inferred, scored or estimated. */
  var TONE_RANK = { bad: 4, warn: 3, unknown: 2, info: 1, ok: 0 };

  function toneOf(status) { return word(status).tone; }

  function routesOf(fam) {
    var noc = section("noc");
    var up = noc && noc.snapshot && noc.snapshot.uplink ? noc.snapshot.uplink : {};
    var f = up[fam];
    if (!f || f.state !== "observed" || !f.value || !f.value.table_main) { return null; }
    return f.value.table_main.default_routes;
  }

  /* The four awareness areas. The value is a count the read model carries,
     or null (shown as 未測定); the status is the area's own word; the
     note is the context that keeps the number from being misread. */
  function unitsOf() {
    var services = section("services");
    return services && services.snapshot && Array.isArray(services.snapshot.units) ? services.snapshot.units : [];
  }

  function plainUnit(name) { return text(name).replace(/^azazel-/, "").replace(/\.service$/, ""); }

  /* Colour by meaning (owner, 2026-12-09; ADR-0020 amendment): green = checked
     and fine, yellow = attention, red = warning, grey = not checked. Green is
     given only on the conditions below; anything not read stays grey. */
  var LEVEL_RED = 30, LEVEL_YELLOW = 60;

  function levelTone(leftPct) {
    if (typeof leftPct !== "number" || !isFinite(leftPct)) { return "unknown"; }
    return leftPct < LEVEL_RED ? "bad" : leftPct < LEVEL_YELLOW ? "warn" : "ok";
  }

  /* Each resource as "what is left", in percent, with its colour. */
  function resourceLevels() {
    var r = section("resources");
    var storage = section("storage");
    var root = storage && Array.isArray(storage.locations) ? storage.locations.filter(function (l) { return l.label === "state_root"; })[0] : null;
    var out = [];
    function push(key, name, pct, text) { out.push({ key: key, name: name, pct: pct, tone: levelTone(pct), text: text }); }
    var bat = r && r.power && resourceGroup(r.power) ? (r.power.batteries || [])[0] : null;
    push("battery", "電池", bat && typeof bat.capacity_percent === "number" ? bat.capacity_percent : null,
      bat && typeof bat.capacity_percent === "number" ? bat.capacity_percent + "%" : "未取得");
    var free = root && root.total_bytes > 0 && typeof root.available_bytes === "number" ? root.available_bytes / root.total_bytes * 100 : null;
    push("storage", "保存先の空き", free, free === null ? "未取得" : free.toFixed(0) + "%");
    var mem = r && resourceGroup(r.memory) && r.memory.total_bytes > 0 ? r.memory.available_bytes / r.memory.total_bytes * 100 : null;
    push("memory", "メモリの空き", mem, mem === null ? "未取得" : mem.toFixed(0) + "%");
    [["cpu", "CPU の余裕"], ["memory", "メモリ待ちの余裕"], ["io", "I/O の余裕"]].forEach(function (p) {
      var g = r && r.pressure ? r.pressure[p[0]] : null;
      var room = resourceGroup(g) ? 100 - g.some.avg60 : null;
      push("psi-" + p[0], p[1], room, room === null ? "未取得" : room.toFixed(0) + "%");
    });
    /* Memory is coloured by its pressure, not by the free share (owner,
       2026-12-13; ADR-0020 amendment): Linux keeps memory busy as cache, so a
       low free share alone is not a shortage. The bar still shows the share. */
    var memLevel = out.filter(function (l) { return l.key === "memory"; })[0];
    var memPsi = out.filter(function (l) { return l.key === "psi-memory"; })[0];
    memLevel.tone = memLevel.pct === null ? "unknown" : memPsi.tone;
    memLevel.byPressure = true;
    // Temperature: the CPU's own limits, and its own throttle count.
    var th = r && r.thermal, tr = r && r.throttle;
    var t = th && resourceGroup(th) && th.package_celsius.length ? Math.max.apply(null, th.package_celsius) : null;
    var tone = "unknown";
    if (t !== null) {
      if (typeof th.crit_celsius === "number" && t >= th.crit_celsius) { tone = "bad"; }
      else if ((typeof th.high_celsius === "number" && t >= th.high_celsius) || (resourceGroup(tr) && (tr.core_events > 0 || tr.package_events > 0))) { tone = "warn"; }
      else if (typeof th.high_celsius === "number" || resourceGroup(tr)) { tone = "ok"; }
    }
    out.push({ key: "temp", name: "CPU の温度", pct: null, tone: tone,
      text: t === null ? "未取得" : t.toFixed(0) + " ℃" + (typeof th.crit_celsius === "number" ? "（上限 " + th.crit_celsius.toFixed(0) + " ℃）" : "") });
    return out;
  }

  var TONE_ORDER = ["bad", "warn", "unknown", "ok"];

  function worstTone(tones) {
    for (var i = 0; i < TONE_ORDER.length; i++) { if (tones.indexOf(TONE_ORDER[i]) !== -1) { return TONE_ORDER[i]; } }
    return "unknown";
  }

  function areaTone(key, status) {
    var t = toneOf(status);
    if (key === "service") {
      var services = section("services");
      if (t === "bad" || t === "warn") { return t; }
      return services && services.status === "read" && services.freshness === "fresh" ? "ok" : "unknown";
    }
    if (key === "security") { return status === "no_open_incidents" ? "ok" : t === "info" ? "unknown" : t; }
    if (key === "network") { return status === "path_observed" ? "ok" : t === "info" ? "unknown" : t; }
    if (key === "resource") {
      var read = resourceLevels().filter(function (l) { return l.tone !== "unknown"; });
      return read.length ? worstTone(read.map(function (l) { return l.tone; })) : "unknown";
    }
    return t;
  }

  function awareness() {
    var s = state.model.summary || {};
    var services = section("services");
    var units = countedUnits(unitsOf());
    var running = units.filter(function (u) { return u.active_state === "active"; }).length;
    var failed = unitsOf().filter(function (u) { return u.active_state === "failed"; });
    var total = basisOf(s.events, "open_incidents_total");
    var v4 = routesOf("ipv4"), v6 = routesOf("ipv6");
    function fam(n) { return n === null ? "不明" : n > 0 ? n + " 本" : "なし"; }
    var res = section("resources"), counts = resourceCounts(), storage = section("storage");
    var root = storage && Array.isArray(storage.locations) ? storage.locations.filter(function (l) { return l.label === "state_root"; })[0] : null;
    var free = root && root.total_bytes > 0 && typeof root.available_bytes === "number" ? (root.available_bytes / root.total_bytes * 100).toFixed(0) + "%" : null;
    return [
      { key: "service", en: "SERVICE", ja: "サービス", status: services ? services.status : "not_collected", screen: "sustainment",
        value: units.length ? running + " / " + units.length : null, unit: "動いている機能",
        note: failed.length ? "失敗：" + failed.map(function (u) { return plainUnit(u.unit); }).join("・")
          : running < units.length ? "停止は異常ではありません（使う前の状態）" : "任務のサービスは見ていません" },
      { key: "security", en: "SECURITY", ja: "脅威", status: (s.events || {}).status, screen: "soc",
        value: total ? total.count : null, unit: "未解決のインシデント",
        note: "Edge は判断のみで、実行していません" },
      { key: "network", en: "NETWORK", ja: "通信", status: (s.communication || {}).status, screen: "noc",
        value: v4 === null && v6 === null ? null : "IPv4 " + fam(v4).replace(" 本", "") + "・IPv6 " + fam(v6).replace(" 本", ""), unit: "外への経路（本）",
        note: "相手に届くかは確かめていません" },
      { key: "resource", en: "RESOURCE", ja: "資源", status: counts ? res.status : "not_collected", screen: "sustainment",
        value: null, unit: "", note: counts ? "" : "電源・負荷・温度は未取得", levels: resourceLevels() }
    ].map(function (a) { a.tone = areaTone(a.key, a.status); return a; });
  }

  var TONE_ICON = { ok: "circle-check", warn: "triangle-alert", bad: "octagon-x", unknown: "circle-help", info: "info" };
  var AREA_ICON = { service: "server", security: "shield", network: "network", resource: "gauge" };

  /* The tone in one word with its icon; the full state word stays for a screen
     reader and in the detail view. */
  function toneChip(status, toneOverride) {
    var w = word(status);
    var tone = toneOverride || w.tone;
    var chip = el("span", "tchip tone-" + tone);
    add(chip, icon(TONE_ICON[tone] || "circle-help"),
      el("span", null, state.labels && state.labels.tones[tone] ? state.labels.tones[tone].ja : "不明"),
      el("span", "sr-only", "：" + w.ja));
    return chip;
  }

  /* A heat bar: the share left, drawn in 5% steps and coloured by its level. */
  function heatRow(l) {
    var row = el("span", "heat tone-" + l.tone);
    var bar = el("span", "hmeter");
    if (typeof l.pct === "number") { bar.appendChild(el("span", "fill lv-" + Math.max(0, Math.min(20, Math.round(l.pct / 5))))); }
    add(row, el("span", "heat-name", l.name), bar, el("span", "heat-val", l.text));
    return row;
  }

  function awarenessTile(a) {
    if (a.levels) {
      var rb = goButton("aw aw-res tone-" + a.tone, a.screen);
      rb.dataset.focusKey = "aw-" + a.key;
      var rhead = el("span", "aw-head");
      var rg = el("span", "aw-glyph");
      add(rg, icon(AREA_ICON[a.key]));
      add(rhead, rg, el("span", "aw-ja", a.ja), toneChip(a.status, a.tone));
      var list = el("span", "heats");
      a.levels.filter(function (l) { return ["battery", "storage", "memory", "psi-cpu"].indexOf(l.key) !== -1; })
        .forEach(function (l) { list.appendChild(heatRow(l)); });
      var temp = a.levels.filter(function (l) { return l.key === "temp"; })[0];
      add(rb, rhead, list, temp ? el("span", "aw-note heat-temp tone-" + temp.tone, "温度 " + temp.text) : null,
        a.note ? el("span", "aw-note", a.note) : null);
      return rb;
    }
    var b = goButton("aw tone-" + a.tone, a.screen);
    b.dataset.focusKey = "aw-" + a.key;
    var known = a.value !== null && a.value !== undefined;
    var head = el("span", "aw-head");
    var glyph = el("span", "aw-glyph");
    add(glyph, icon(AREA_ICON[a.key]));
    add(head, glyph, el("span", "aw-ja", a.ja), toneChip(a.status, a.tone));
    var num = el("span", "aw-num");
    add(num, el("span", "aw-value" + (known ? (String(a.value).length > 7 ? " is-long" : "") : " is-unknown"), known ? String(a.value) : "未測定"),
      el("span", "aw-unit", a.unit));
    add(b, head, num, el("span", "aw-note", a.note));
    return b;
  }

  var HEADLINES = {
    bad: "異常があります",
    warn: "注意が必要です",
    unknown: "確かめられていないことがあります",
    info: "見えている範囲では、いつもどおりです",
    ok: "確かめた範囲では、すべて正常です"
  };

  function fieldHeadline(areas, extra) {
    var unk = el("span", "unk-chip");
    add(unk, icon("circle-help"), el("span", null, "分からないこと " + unknownItems(areas).length));
    areas = areas.concat(extra || []);
    var top = areas.reduce(function (m, a) { return Math.max(m, TONE_RANK[a.tone] || 0); }, 0);
    var tone = Object.keys(TONE_RANK).filter(function (t) { return TONE_RANK[t] === top; })[0];
    var hit = areas.filter(function (a) { return TONE_RANK[a.tone] === top; }).map(function (a) { return a.ja; });
    var box = el("div", "headline tone-" + tone);
    var mark = el("span", "headline-mark");
    add(mark, icon(TONE_ICON[tone] || "circle-help", "ic-lg"));
    var body = el("div", "headline-body");
    add(body, el("p", "headline-text", HEADLINES[tone]),
      top >= TONE_RANK.unknown ? el("p", "headline-where", hit.join("・")) : null);
    add(box, mark, body, unk);
    return box;
  }

  /* What is not known: fixed gaps of this build and the read model's own
     unknowns. Each is a fact, not an alarm. */
  function unknownItems(areas) {
    var items = ["相手に届くか（確かめる機能がない）", "任務に必須のサービスの状態（見る機能がない）"];
    areas.forEach(function (a) { if (a.tone === "unknown") { items.push(a.ja + "：" + word(a.status).ja); } });
    var counts = resourceCounts();
    if (counts && counts.read < counts.all) { items.push("資源 " + (counts.all - counts.read) + " 項目（読めなかった）"); }
    var fr = sourceFreshness();
    if (fr.other) { items.push("古い・不明・未取得の情報 " + fr.other + " 件"); }
    return items;
  }

  function unknowns(areas) {
    var items = unknownItems(areas);
    var box = el("article", "card field-unknowns tone-unknown");
    box.appendChild(el("h3", null, "まだ分かっていないこと"));
    var ul = el("ul", "plain");
    items.forEach(function (t) { ul.appendChild(el("li", null, t)); });
    add(box, ul, el("p", "small", "分からないことは、正常とも異常とも扱いません。"));
    return box;
  }

  /* What it touches: the failed units and the open incidents by name or count,
     not only the area. */
  function affected(areas) {
    var hit = areas.filter(function (a) { return a.tone === "bad" || a.tone === "warn"; });
    var box = el("article", "card field-affected tone-" + (hit.length ? hit[0].tone : "info"));
    box.appendChild(el("h3", null, "何に影響しているか"));
    var lines = [];
    unitsOf().filter(function (u) { return u.active_state === "failed"; }).forEach(function (u) {
      var group = SERVICE_GROUPS.filter(function (g) { return g[1].indexOf(u.unit) !== -1; })[0];
      lines.push("止まったユニット：" + plainUnit(u.unit) + (group ? "（" + group[0] + "）" : ""));
    });
    var total = basisOf((state.model.summary || {}).events, "open_incidents_total");
    if (total && total.count) { lines.push("まだ閉じていないインシデント：" + total.count + " 件"); }
    hit.forEach(function (a) {
      if (a.key === "resource") {
        a.levels.forEach(function (l) { if (l.tone === "bad" || l.tone === "warn") { lines.push(l.name + "：" + l.text); } });
      } else if (a.key !== "service" && a.key !== "security") { lines.push(a.ja + "：" + word(a.status).ja); }
    });
    if (!lines.length) {
      box.appendChild(el("p", null, "注意や異常が出ている所はありません。分からないことは「まだ分かっていないこと」に示します。"));
      return box;
    }
    var ul = el("ul", "plain");
    lines.forEach(function (t) { ul.appendChild(el("li", null, t)); });
    box.appendChild(ul);
    return box;
  }

  /* A command is shown as a guided step for someone who has to run it without
     being a specialist: who acts, what it does, whether it changes the node,
     what to expect and what to do otherwise. The page runs nothing. */
  var STEP_GUIDE = {
    read_model_unavailable: { who: "この端末で、またはこの画面を管理する人が", changes: false,
      expect: "状態の一覧が出れば、この画面の側の問題です。", otherwise: "エラーが出たら、その文をそのまま管理者か専門家に伝えてください。" },
    check_uplink: { who: "現場の担当者が", changes: false, expect: "ケーブル・無線・上流の機器の電源を、目で見て確かめます。", otherwise: "直らなければ、ネットワークの担当者に連絡してください。" },
    review_incidents_and_hand_off: { who: "現場の担当者が", changes: false, expect: "SOC 画面でインシデントを選び、引継ぎの資料を取り出して専門家に送ります。", otherwise: "専門家と連絡が取れなければ、資料を保存して待ちます。Nexus は何も止めません。" },
    check_failed_units: { who: "管理者が", changes: false, expect: "止まったユニットの名前を管理者に伝えます。", otherwise: "管理者がいなければ、名前と時刻を記録しておきます。" },
    check_granted_not_started: { who: "管理者が", changes: false, expect: "許可されたのに起動していないユニットの名前が出ます。Nexus はユニットを起動しません。", otherwise: "名前と時刻を記録し、運用文書の手順に沿って管理者が対処します。" },
    enable_observers: { who: "管理者が（いなければ現場の担当者が）", changes: true, expect: "1〜2 分で、NOC とユニットの表示が出ます。", otherwise: "出なければ、表示されたエラーを専門家に伝えてください。" },
    check_unreadable_sources: { who: "管理者が", changes: false, expect: "読めない情報源の名前が出ます。", otherwise: "直すには導入のやり直しが要ることがあります。専門家に相談してください。" },
    check_stale_sources: { who: "管理者が", changes: false, expect: "古くなった情報源を書くデーモンが動いているか確かめます。", otherwise: "止まっていれば、専門家に伝えてください。" },
    continue_setup: { who: "管理者が", changes: true, expect: "セットアップの次の手順が 1 つ進みます。", otherwise: "失敗したら、表示された文をそのまま専門家に伝えてください。" },
    keep_monitoring: { who: "", changes: false, expect: "", otherwise: "" }
  };

  var NEXT_ICON = {
    read_model_unavailable: "eye", check_uplink: "wifi-off", review_incidents_and_hand_off: "send",
    check_failed_units: "server", check_granted_not_started: "server", enable_observers: "eye", check_unreadable_sources: "lock",
    check_stale_sources: "clock", continue_setup: "settings", keep_monitoring: "circle-check"
  };
  var NEXT_SHORT = {
    read_model_unavailable: "この画面が状態を読めない", check_uplink: "外への経路を確かめる",
    review_incidents_and_hand_off: "インシデントを専門家へ引き継ぐ", check_failed_units: "止まった機能を管理者に伝える",
    check_granted_not_started: "起動していない機能を管理者に伝える",
    enable_observers: "観測を有効にする", check_unreadable_sources: "読めない情報を管理者に伝える",
    check_stale_sources: "古い情報を管理者に伝える", continue_setup: "セットアップを進める",
    keep_monitoring: "このまま見守る"
  };

  function fieldNext(routine) {
    var s = state.model.summary || {};
    var a = s.next || { status: null, items: [] };
    var item = (a.items || [])[0];
    var box = el("article", "field-next tone-" + (routine ? "info" : toneOf(a.status)) + (routine ? " is-routine" : ""));
    box.appendChild(el("h3", "sr-only", "次に何をするか"));
    if (!item) {
      box.appendChild(el("p", "field-step", "この画面が求めている手順はありません。"));
      return box;
    }
    var g = STEP_GUIDE[item.code] || { who: "", changes: false, expect: "", otherwise: "" };
    var more = (a.items || []).length - 1;
    var to = screenFor(item);
    var okey = "field-cmd-" + item.code;
    // One large action: it opens the step's screen, or, when the step is a
    // terminal command, the guided step below it.
    var act = to ? goButton("primary field-go", to) : el("button", "primary field-go");
    act.type = "button";
    act.dataset.focusKey = "field-next";
    var words = el("span", "go-words");
    add(words, el("span", "go-kicker", "次にすること"), el("span", "field-step", NEXT_SHORT[item.code] || label("next", item.code)),
      el("span", "go-sub", (g.who ? "誰が：" + g.who.replace(/が$/, "") : "") + (more > 0 ? (g.who ? "・" : "") + "ほかに " + more + " 件" : "")));
    add(act, icon(NEXT_ICON[item.code] || "chevron-right", "ic-lg"), words, icon("chevron-right"));
    if (!to) { listen(act, "click", function (act) { state.open[okey] = true; render(); }); }
    box.appendChild(act);
    var guide = el("details", "field-cmd");
    // A help or read-only command changes nothing, whatever the step's kind.
    var changes = !!item.command && (/^sudo\b/.test(item.command) || (g.changes && !/\s--help$/.test(item.command)));
    if (changes) { guide.className = "field-cmd changes"; }
    add(guide, el("summary", "field-cmd-kind", !item.command ? "手順と注意を見る"
        : changes ? "▲ 端末での手順を見る（ノードを変える操作です）" : "◆ 端末での手順を見る（読むだけの操作です）"),
      el("p", null, label("next", item.code)),
      item.command ? el("p", "small", changes ? "管理者の権限（sudo）が要ります。" : "何も変えません。") : null,
      item.command ? el("code", "cmd", item.command) : null,
      g.expect ? el("p", "small", (item.command ? "うまくいけば：" : "") + g.expect) : null,
      g.otherwise ? el("p", "small", (item.command ? "違ったら：" : "") + g.otherwise) : null);
    // Kept open across the 5-second repaint, like the detail views.
    guide.open = state.open[okey] === true;
    listen(guide, "toggle", function (guide) { state.open[okey] = guide.open; });
    box.appendChild(guide);
    return box;
  }

  /* The service-centric map: the product's fixed structure with each unit's
     observed state on it. The lines are the structure, not an observed
     dependency; mission services are not observed and say so. */
  var SERVICE_GROUPS = [
    ["受付・説明", ["azazel-edge-intaked.service", "azazel-incident-explaind.service"], "soc"],
    ["参照 Knowledge Lite", ["azazel-knowledge-lited.service"], "soc"],
    ["助言 M.I.O.", ["azazel-mio-entryd.service", "azazel-mio-referenced.service"], "soc"],
    // The audit chain's writer on the integrated loop is auditd-loop; the
    // bootstrap helper azazel-auditd.service is idle by design (docs/operations.md).
    ["監査", ["azazel-auditd-loop.service"], "recovery"],
    ["観測", ["azazel-noc-observe.service", "azazel-units-observe.service"], "noc"]
  ];

  function unitChip(u, name) {
    var look = unitLook(u);
    var chip = el("span", "uchip " + look[0]);
    var m = el("span", "u-mark", look[1]);
    m.setAttribute("aria-hidden", "true");
    add(chip, m, el("span", null, name.replace(/^azazel-/, "").replace(/\.service$/, "")), el("span", "sr-only", look[2]));
    return chip;
  }

  function serviceMap() {
    var s = state.model.summary || {};
    var comm = s.communication || {};
    var edge = section("edge_core") || {};
    var services = section("services");
    var units = services && services.snapshot && Array.isArray(services.snapshot.units) ? services.snapshot.units : [];
    var byName = {};
    units.forEach(function (u) { byName[u.unit] = u; });
    var map = el("div", "smap");
    var up = copNode("上流", "既定経路", comm.status, ["到達性は未確認"], "noc");
    var core = el("div", "smap-core");
    core.appendChild(el("span", "smap-title", "Nexus（観測・説明・助言）"));
    SERVICE_GROUPS.forEach(function (g) {
      var b = goButton("smap-group", g[2]);
      b.dataset.focusKey = "smap-" + g[0];
      b.appendChild(el("span", "smap-gname", g[0]));
      var chips = el("span", "smap-chips");
      g[1].forEach(function (n) { chips.appendChild(unitChip(byName[n], n)); });
      b.appendChild(chips);
      core.appendChild(b);
    });
    var edgeNode = copNode("判断・執行", "Edge Core（端末内）", edge.status || null, [edge.reason_code ? reasonText(edge.reason_code) : null], "soc");
    var mission = el("div", "smap-mission tone-unknown");
    add(mission, el("span", "smap-gname", "任務に必須のサービス"), badge("unknown"),
      el("span", "small", "依存関係も健全性も観測していません"));
    var observed = comm.status === "path_observed";
    add(map, up, link(observed ? "is-observed" : "is-unknown", observed ? "経路を観測" : "経路は未確認"), core,
      link(edge.status === "absent" || !edge.status ? "is-unknown" : "is-observed", "判断は Edge"), edgeNode);
    var box = el("article", "card smap-card tone-info");
    add(box, el("h3", null, "サービス状況図"), map, mission,
      el("p", "small", "線は製品の固定の構成で、観測した依存関係ではありません。各ユニットの印は観測した状態です（● 稼働 ○ 停止 ■ 失敗 ？ 不明 – 待機中の補助・この構成に無い）。押すと関係する画面を開きます。"),
      services && services.source ? when("ユニットの観測時刻", services.source.written_at) : null);
    return box;
  }

  /* The linked loop on the dashboard (from the field console, 2026-12-10):
     Edge observes, Nexus takes in and explains with Knowledge Lite, M.I.O.
     advises, a person checks, and Edge alone decides. Every node is drawn from
     the read model this page already has (the units snapshot and the
     sections); an input that was not read is drawn as unknown. Normal is
     quiet; anything else is marked. The arrows are the product's fixed order,
     not an observed flow. */
  var LOOP_MARK = { ok: "●", warn: "▲", bad: "■", unknown: "？", info: "◆" };
  var LOOP_WORD = { ok: "稼働", warn: "注意", bad: "停止", unknown: "不明", info: "情報" };

  function unitNamed(name) {
    return unitsOf().filter(function (u) { return u && u.unit === name + ".service"; })[0] || null;
  }

  /* The worst tone of the named units. An unread snapshot, an absent unit or
     an unread unit is unknown; inactive is a warning here because these are
     the loop's own functions, never idle helpers. A "degraded" section still
     colours each unit: one failed unit makes it degraded, and the units that
     were read must show their own state, most of all then (pilot, 2026-12-13).
     Any other status (stale, unreadable) leaves every part unknown, so an old
     snapshot never paints the loop green. */
  function loopUnitsTone(names) {
    var services = section("services");
    if (!services || (services.status !== "read" && services.status !== "degraded")) { return "unknown"; }
    if (!services.snapshot || !Array.isArray(services.snapshot.units)) { return "unknown"; }
    return worstTone(names.map(function (n) {
      var u = unitNamed(n);
      if (!u || u.status !== "read") { return "unknown"; }
      if (u.active_state === "active") { return "ok"; }
      if (u.active_state === "failed") { return "bad"; }
      if (u.active_state === "inactive" || u.active_state === "deactivating" || u.active_state === "activating") { return "warn"; }
      return "unknown";
    }));
  }

  function loopNode(area, step, role, name, tone, facts, screen) {
    var n = goButton("lp-node lp-" + area + " tone-" + tone, screen);
    n.dataset.focusKey = "lp-" + area;
    var head = el("span", "lp-head");
    add(head, el("span", "lp-step", step), el("span", "lp-role", role));
    var mark = el("span", "lp-state tone-" + tone, LOOP_MARK[tone] + " " + LOOP_WORD[tone]);
    add(n, head, el("span", "lp-name", name), mark);
    facts.forEach(function (f) { if (f) { n.appendChild(el("span", "lp-fact", f)); } });
    return n;
  }

  function loopArrow(area, glyph, on) {
    var a = el("span", "lp-arrow lp-" + area + (on ? " is-on" : ""), glyph);
    a.setAttribute("aria-hidden", "true");
    return a;
  }

  /* Whether the M.I.O. advice unit runs, in one line (pilot, 2026-12-13):
     its own snapshot when fresh, otherwise this boot's activation pass,
     which lists the unit as withheld outside the lease. The build-level
     provider alone said 「モデルなし」 even when advice was simply not granted. */
  function mioAdviceFact() {
    var adv = section("mio_advice") || {};
    if (adv.status === "running") { return "助言の機能：動いています"; }
    if (adv.status === "degraded") { return "助言の機能：制限つき（" + text(adv.reason_code) + "）"; }
    var services = section("services") || {};
    var pass = services.snapshot && services.snapshot.activation_pass;
    var summary = pass && pass.status === "read" ? pass.summary || {} : null;
    if (!summary) { return "助言の機能：不明"; }
    var withheld = (summary.withheld_units || []).filter(function (w) { return w && w.unit === "azazel-mio-advised.service"; })[0];
    if (withheld) {
      return withheld.reason === "outside_lease_scope" ? "助言の機能：停止中（承認の範囲外）" : "助言の機能：停止中（保留）";
    }
    return "助言の機能：停止中";
  }

  /* The M.I.O. part's tone: entryd, the advice unit (as mio_advice reports it)
     and referenced. A unit this boot withheld as outside the lease is stopped
     on purpose, not failing, so it does not lower the tone (owner decision
     2026-12-13); any other stop still does. */
  function withheldOutsideLease(unit) {
    var services = section("services") || {};
    var pass = services.snapshot && services.snapshot.activation_pass;
    var summary = pass && pass.status === "read" ? pass.summary || {} : null;
    if (!summary) { return false; }
    return (summary.withheld_units || []).some(function (w) {
      return w && w.unit === unit && w.reason === "outside_lease_scope";
    });
  }

  function mioLoopTone() {
    var tones = [loopUnitsTone(["azazel-mio-entryd"])];
    var adv = section("mio_advice") || {};
    if (adv.status === "running") { tones.push("ok"); }
    else if (adv.status === "degraded") { tones.push("warn"); }
    else if (!withheldOutsideLease("azazel-mio-advised.service")) { tones.push(adv.status ? "warn" : "unknown"); }
    if (!withheldOutsideLease("azazel-mio-referenced.service")) { tones.push(loopUnitsTone(["azazel-mio-referenced"])); }
    return worstTone(tones);
  }

  /* The passive route's line. On a gateway-only node edge-core (and with it
     the passive watch) is withheld outside the lease on purpose, so the line
     says the route is not used instead of 利用不可 (owner decision
     2026-12-13). Any other state reads as before. */
  // A snapshot is not an event stream. Never infer a withdrawal, a WAN
  // cause or successful AP authentication from the observation gate.
  function gatewaySnapshot(raw, current) {
    var stale = {status: "unavailable", reason_code: "observation_status_stale"};
    if (!raw) { return null; }
    var reason = raw.reason_code;
    if (raw.status === "ready" && raw.available === true &&
        reason === "unique_signed_observation_match") {
      return current === true ? raw : stale;
    }
    if (raw.available === false && (
      (raw.status === "commissioning_required" &&
       (reason === "observation_identity_changed" || reason === "observation_not_commissioned")) ||
      (raw.status === "unavailable" &&
       (reason === "observation_watch_unavailable" || reason === "observation_status_stale" ||
        reason === "observation_grant_changed")))) { return raw; }
    return null;
  }

  function gatewayContext(reading) {
    var ambiguous = reading.reason_code === "observation_identity_changed";
    var rows = ambiguous || reading.status === "ready"
      ? [["保護側APの利用可否", "未確認（観測許可とは別に確認）"]] : [];
    if (ambiguous) {
      rows.push(["確認事項", "回線断と機器・構成の変更は区別できません。回線が復旧しても、この起動中は観測を再開しません。接続と機器を確認し、この表示だけで役割を変更せず、承認済みの復旧手順に従ってください。"]);
    }
    return rows;
  }

  function passiveObservationFact(obs) {
    if (obs.status !== "ready" && withheldOutsideLease("azazel-edge-core.service")) {
      return "受動観測：使っていない（ゲートウェイのみの構成）";
    }
    return "観測：" + word(obs.status).ja;
  }

  /* The facts each part of the loop shows, shared by the dashboard's ring and
     the 連携ループ screen's chain, so the two never disagree. */
  function loopParts() {
    var s = state.model.summary || {};
    var gw = gatewaySnapshot(section("gateway_observation"), observationCurrent("gateway_observation")) || {status: "unknown"};
    var obs = section("observation") || {};
    var kl = section("knowledge_lite") || {};
    var loop = section("edge_loop") || {};
    var ex = loop.explainer && loop.explainer.snapshot ? loop.explainer.snapshot : null;
    var edge = section("edge_core") || {};
    var auth = state.model.authority || {};
    var audit = (section("health") || []).filter(function (h) { return h.subject === "audit"; })[0];
    var chain = audit && audit.capacity ? audit.capacity.chain_verified : null;
    var v4 = routesOf("ipv4"), v6 = routesOf("ipv6");
    var total = basisOf(s.events, "open_incidents_total");
    var ready = ((kl.readiness || {}).word) || null;
    // The UI's account cannot read the bundle; knowledge-lited's snapshot
    // (v2) carries the same count for it. An older snapshot has none.
    var ks = section("knowledge_status") || {};
    var count = (kl.bundle || {}).static_count;
    if (typeof count !== "number") { count = ((ks.snapshot || {}).static_count); }
    var p = {};
    p.upstream = { tone: v4 === null && v6 === null ? "unknown" : (v4 || 0) + (v6 || 0) > 0 ? "ok" : "warn",
      facts: ["既定経路 IPv4：" + (v4 === null ? "不明" : v4 + " 本") + "・IPv6：" + (v6 === null ? "不明" : v6 + " 本"),
        "相手に届くかは確かめていません"] };
    p.edge = { tone: worstTone([loopUnitsTone(["azazel-edge-gateway"]), gw.status === "ready" ? "ok" : toneOf(gw.status)]),
      facts: ["ゲートウェイ観測：" + (gw.reason_code === "observation_identity_changed" ? "許可なし（原因未確定）" : word(gw.status).ja), passiveObservationFact(obs)] };
    p.intake = { tone: loopUnitsTone(["azazel-edge-intaked"]),
      facts: [total && typeof total.count === "number" ? "未解決のインシデント " + total.count + " 件" : "インシデント数：不明"] };
    p.explain = { tone: loopUnitsTone(["azazel-incident-explaind"]),
      facts: ex ? ["説明済み " + text(ex.explained) + "・待ち " + text(ex.pending), ex.chain_broken ? "説明のチェーンが壊れています" : null]
        : ["説明器の状態：" + word((loop.explainer || {}).status).ja] };
    if (ex && ex.chain_broken) { p.explain.tone = "bad"; }
    p.knowledge = { tone: worstTone([loopUnitsTone(["azazel-knowledge-lited"]), ready === "functional" ? "ok" : ready ? "warn" : "unknown"]),
      facts: [ready === "functional" ? "使える状態" : "状態：" + (ready || "不明"),
        typeof count === "number" ? "ATT&CK 技法 " + count + " 件" : null] };
    p.mio = { tone: mioLoopTone(),
      facts: [mioAdviceFact(), "助言だけを出し、何も決めない"] };
    p.edgeDecides = { tone: "info",
      facts: [auth.edge_decisions === "would_not_executed" ? "観測のみ（遮断しない）" : "判断の記録：" + text(auth.edge_decisions),
        "Edge Core：" + word(edge.status).ja, "判断と遮断は Edge だけ"] };
    p.audit = { tone: worstTone([loopUnitsTone(["azazel-auditd-loop"]), chain === false ? "bad" : chain === true ? "ok" : "unknown"]),
      facts: [chain === true ? "チェーン：検証済み（auditd の記録）" : chain === false ? "チェーン：検証できない" : "チェーン：不明"] };
    return p;
  }

  /* The decoy's records, counted (ADR-0029 D6). Information, not health:
     Edge decides every redirect and Nexus opens no incident from them.
     Usernames and password lengths are never in the section. */
  function decoyFacts() {
    var d = section("decoy_records");
    if (!d) { return { tone: "unknown", facts: ["記録を読めていません"] }; }
    if (d.status === "observed") {
      var n = typeof d.contacts === "number" ? d.contacts : null;
      return { tone: "info", facts: [
        n === null ? "接触：不明" : n === 0 ? "24 時間：接触なし"
          : "24 時間：おとりへの接触 " + n + "（うち Edge が誘導した " + text(d.redirected_contacts) + "）・ログイン試行 " + text(d.login_attempts),
        d.last_contact_at ? "最新の接触：" + recordTime(d.last_contact_at) : null,
        decoyIntakeFact(),
        "誘導は Edge が決めた。Nexus は何もしていない",
        "Edge の誘導の判断の件数は未表示（形は First Defense #513 で決まる）"] };
    }
    if (d.status === "absent") { return { tone: "info", facts: ["記録なし（おとりが導入されていないか、まだ動いていません）"] }; }
    if (d.reason_code === "ui_copy_absent_or_refused") {
      return { tone: "unknown", facts: ["件数の写しがありません（おとりが動いていない時もこう出ます）"] };
    }
    if (d.reason_code === "ui_copy_stale") { return { tone: "unknown", facts: ["件数の写しが古いままです"] }; }
    return { tone: "unknown", facts: ["記録を読めていません（" + text(d.reason_code) + "）"] };
  }

  /* How many contacts the intake recorded in its own ledger class
     (ADR-0029 D6, Q12) since it started. No username is ever there. */
  function decoyIntakeFact() {
    var loop = section("edge_loop") || {}, snap = (loop.intake || {}).snapshot || {};
    var d = snap.decoy_contacts;
    if (!d || typeof d.recorded !== "number") { return "取り込みの台帳：未記録"; }
    return "取り込みの台帳に記録：" + d.recorded + " 件（取り込みの起動以降）";
  }

  function decoyBandItem() {
    var f = decoyFacts();
    var b = goButton("lp-audit lp-decoy tone-" + f.tone, "soc");
    b.dataset.focusKey = "lp-decoy";
    add(b, el("span", "lp-role", "おとり"), el("span", "lp-name", "Deception"),
      el("span", "lp-state tone-" + f.tone, LOOP_MARK[f.tone] + " " + LOOP_WORD[f.tone]));
    f.facts.forEach(function (t) { if (t) { b.appendChild(el("span", "lp-fact", t)); } });
    return b;
  }

  function loopPicture() {
    var p = loopParts();
    var n1 = loopNode("n1", "1", "観測", "Edge ゲートウェイ", p.edge.tone, p.edge.facts.concat([p.upstream.facts[0]]), "noc");
    var n2 = loopNode("n2", "2", "受付・説明", "Nexus", worstTone([p.intake.tone, p.explain.tone]),
      p.intake.facts.concat(p.explain.facts), "soc");
    var n3 = loopNode("n3", "3", "参照", "Knowledge Lite", p.knowledge.tone, p.knowledge.facts, "soc");
    var n4 = loopNode("n4", "4", "助言", "M.I.O.", p.mio.tone, p.mio.facts, "soc");
    var n5 = loopNode("n5", "5", "確認", "運用者", "info", ["助言は未検証。採るかは人が決める"], "soc");
    var n6 = loopNode("n6", "6", "判断・遮断", "Edge", p.edgeDecides.tone, p.edgeDecides.facts, "loop");

    function on(a, b) { return a.className.indexOf("tone-ok") !== -1 && b.className.indexOf("tone-ok") !== -1; }
    var ring = el("div", "lp-ring");
    add(ring, n1, loopArrow("a12", "→", on(n1, n2)), n2, loopArrow("a23", "→", on(n2, n3)), n3,
      loopArrow("a34", "↓", on(n3, n4)), n4, loopArrow("a45", "←", true), n5, loopArrow("a56", "←", true), n6,
      loopArrow("a61", "↑", true));

    var band = el("div", "lp-band");
    var aud = goButton("lp-audit tone-" + p.audit.tone, "recovery");
    aud.dataset.focusKey = "lp-audit";
    add(aud, el("span", "lp-role", "記録"), el("span", "lp-name", "監査"),
      el("span", "lp-state tone-" + p.audit.tone, LOOP_MARK[p.audit.tone] + " " + LOOP_WORD[p.audit.tone]),
      el("span", "lp-fact", "1〜6 のすべてを記録"));
    band.appendChild(aud);
    band.appendChild(decoyBandItem());

    var box = el("article", "card lp-card");
    // The headline reads these too, so the loop and the sentence above it never disagree.
    box.loopAreas = [[n1, "Edge ゲートウェイ"], [n2, "Nexus 受付・説明"], [n3, "Knowledge Lite"], [n4, "M.I.O."], [aud, "監査"]]
      .map(function (q) { return { ja: q[1], tone: (q[0].className.match(/tone-(\w+)/) || [])[1] || "unknown" }; });
    add(box, el("h3", null, "連携ループ"), ring, band,
      el("p", "small", "矢印は製品の決まった順番で、通信を観測した線ではありません。押すと関係する画面を開きます。"));
    return box;
  }

  /* -- 連携ループ screen -------------------------------------------------------
     The loop as a chain of the parts (from the field console's 連携ループ
     view), the recent incidents with Edge's decision as not executed, the
     units and the node's own state. All from the same read model. */
  function chainNode(kicker, name, part) {
    var n = el("div", "node tone-" + part.tone);
    add(n, el("span", "kicker", kicker), el("span", "node-name", name),
      el("span", "badge tone-" + part.tone, LOOP_MARK[part.tone] + " " + LOOP_WORD[part.tone]));
    part.facts.forEach(function (f) { if (f) { n.appendChild(el("span", "node-line", f)); } });
    return n;
  }

  function chainLink(a, b) {
    var on = a.tone === "ok" && b.tone === "ok";
    var l = el("div", "link" + (on ? " is-on" : ""));
    l.appendChild(el("span", "sr-only", on ? "（両端が稼働）" : "（片方以上が稼働でない・不明）"));
    return l;
  }

  function loopChain() {
    var p = loopParts();
    var parts = [["上流", "上流（既定経路）", p.upstream], ["観測", "Edge ゲートウェイ", p.edge], ["受付", "Nexus 受付", p.intake],
      ["説明", "Nexus 説明", p.explain], ["参照", "Knowledge Lite", p.knowledge], ["助言", "M.I.O.", p.mio],
      ["判断・遮断", "Edge", p.edgeDecides], ["記録", "監査", p.audit]];
    var box = el("div", "loop");
    parts.forEach(function (q, i) {
      if (i > 0) { box.appendChild(chainLink(parts[i - 1][2], q[2])); }
      box.appendChild(chainNode(q[0], q[1], q[2]));
    });
    var legend = el("div", "legend");
    add(legend, el("span", "on", "両端とも稼働"), el("span", null, "どちらかが稼働でない・不明"));
    var wrap = el("div");
    add(wrap, box, legend);
    return wrap;
  }

  function loopIncidents() {
    var recent = (section("edge_loop") || {}).recent || {};
    var rows = recent.snapshot && Array.isArray(recent.snapshot.incidents) ? recent.snapshot.incidents : null;
    var rs = statusWithAccess(recent.status, recent.reason_code, "incident_recent");
    var box = el("article", "card tone-" + word(rs.status).tone);
    add(box, el("h3", null, "最近のインシデント"));
    if (!rows) {
      add(box, badge(rs.status), reasonLine(rs.reason), el("p", null, "最近のインシデントの一覧を読めません（不明）。"));
      return box;
    }
    if (!rows.length) { box.appendChild(el("p", null, "最近のインシデントはありません。")); return box; }
    var table = el("table", "kv");
    var hr = el("tr");
    ["ID", "状態", "件数", "重大度", "Edge の判断（未実行）", "最終観測"].forEach(function (h) { var th = el("th", null, h); th.scope = "col"; hr.appendChild(th); });
    var thead = el("thead"); thead.appendChild(hr);
    var tbody = el("tbody");
    rows.slice(0, 10).forEach(function (r) {
      var tr = el("tr"), d = r.edge_decision || {};
      [text(r.incident_id), incidentState(r.state), text(r.count), text(r.most_severe),
        d.action ? "未実行の判断：" + word(d.action).ja : "不明", when("時刻", r.last_seen)].forEach(function (v) {
        var td = el("td"); if (typeof v === "object") { td.appendChild(v); } else { td.textContent = v; } tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    add(table, thead, tbody);
    add(box, scrollable(table), el("p", "small", "新しい順に最大 10 件。根拠と M.I.O. の説明は SOC 画面で各インシデントを選ぶと出ます。"),
      recent.source ? when("観測時刻", recent.source.written_at, recent.source.reason_code) : null);
    var go = goButton("go", "soc");
    go.dataset.focusKey = "loop-soc";
    go.textContent = state.labels.sections.soc + " を開く";
    box.appendChild(go);
    return box;
  }

  function loopNexus() {
    var auth = state.model.authority || {};
    var audit = (section("health") || []).filter(function (h) { return h.subject === "audit"; })[0];
    var mio = section("mio") || {};
    var cap = section("capability") || {};
    var rm = state.model.read_model || {};
    var box = el("article", "card tone-info");
    add(box, el("h3", null, "Nexus の状態"), kv([
      ["状態の読み取り", rm.status === "read" ? "読めた" : "読めなかった（" + reasonText(rm.reason_code) + "）"],
      ["評価時刻", when("時刻", state.model.as_of, "clock_unknown")],
      ["Edge の判断・遮断", auth.edge_decisions === "would_not_executed" ? "観測のみ（Nexus は執行しない）" : text(auth.edge_decisions)],
      ["監査", audit ? badge(audit.status) : "不明"],
      ["M.I.O.", badge(mio.status)],
      ["機能の段階（権限ではない）", text(cap.state)]
    ]), el("p", "small", "判断と遮断は Edge だけが行います。Nexus は観測・説明・助言だけを行います。"));
    return box;
  }

  function loopScreen(panel) {
    add(panel, el("p", "small", "各部の状態は、この画面が読む状態の読み取りモデル（azazel-nexus status と同じもの）から描いています。読めなかった値は「不明」と出します。"),
      loopChain());
    var grid = el("div", "grid2");
    add(grid, loopIncidents(), loopNexus());
    panel.appendChild(grid);
    panel.appendChild(unitMap(false));
  }

  var ROUTINE_NEXT = { continue_setup: true, keep_monitoring: true };

  function fieldCop(panel) {
    var areas = awareness();
    var field = el("div", "field field-only");
    var row = el("div", "aw-row");
    areas.forEach(function (a) { row.appendChild(awarenessTile(a)); });
    var grid = el("div", "field-grid");
    add(grid, affected(areas), unknowns(areas));
    var more = el("button", "field-more");
    more.type = "button";
    more.textContent = "詳細表示（分析者向け）に切り替える";
    listen(more, "click", function (more) { setView("analyst"); });
    // Read order for a glance on a 563 px high screen (owner, 2026-12-10): the
    // verdict, then the four areas (is my network working right now), then the
    // loop that explains how the parts hand over. An urgent step goes right
    // under the verdict, a routine one (setup, keep watching) after the details.
    var first = ((state.model.summary || {}).next || {}).items;
    var routine = !first || !first.length || ROUTINE_NEXT[first[0].code] === true;
    var loop = loopPicture();
    add(field, el("h3", "sr-only", "現場向けの状況"), fieldHeadline(areas, loop.loopAreas), routine ? null : fieldNext(false),
      row, loop, grid, routine ? fieldNext(true) : null, more);
    panel.appendChild(field);
  }

  // ADR-0029 exposes counts only. Never turn historical contacts into live leases.
  function contactSummary(d) {
    if (!d || d.status !== "observed" || !Number.isSafeInteger(d.contacts) || d.contacts < 0 ||
        !Number.isSafeInteger(d.redirected_contacts) || d.redirected_contacts < 0 ||
        d.redirected_contacts > d.contacts || !Number.isSafeInteger(d.login_attempts) ||
        d.login_attempts < 0 || (d.contacts === 0 && d.login_attempts !== 0)) {
      return "未確認";
    }
    return "接触 " + d.contacts + " 件 ／ 誘導経由 " + d.redirected_contacts +
      " 件 ／ ログイン試行 " + d.login_attempts + " 件";
  }

  function continuityCard() {
    var d = section("decoy_records");
    var box = el("article", "card wide tone-unknown");
    box.dataset.continuity = "management";
    add(box, el("h3", null, "管理経路とおとりの稼働確認"),
        el("p", "note", "管理経路の喪失を否定できません。ホスト鍵が異なる場合は再試行を止め、独立した端末で確認してください。"),
        kv([["直近24時間の記録（取得時点）", contactSummary(d)],
            ["保護側APから管理用SSHへの接続", "未確認"],
            ["管理経路の独立性", "未確認"],
            ["おとりの設定・稼働・実際の待受", "未確認"],
            ["適用中の誘導・根拠・開始時刻", "未確認"],
            ["残り時間・解除条件・解除実績", "未確認"],
            ["転送先異常・孤立ルール", "未確認"]]),
        el("p", "note", "接触記録は過去の観測です。現在の転送や解除の成否は判定できません。"));
    return box;
  }

  function integrated(panel) {
    var s = state.model.summary || {};
    fieldCop(panel);
    var deep = el("div", "analyst-only");
    questionBoard(deep);
    deep.appendChild(serviceMap());
    add(deep, el("h3", "sr-only", "重要な制約"), constraintStrip(), guidance("integrated"));
    var twin = el("div", "twin");
    add(twin, socDigest(), nocDigest());
    var overlap = correlationCard();
    var ops = el("div", "ops");
    add(ops, copMap(), throughputCard());
    var sus = el("div", "ops ops-3");
    add(sus, storageRing(), unitMap(true), stageTrack(false));
    add(deep, twin, overlap, ops, sus, continuityCard(), nextCard(s.next));
    panel.appendChild(deep);
  }

  /* Host resources as read when the view was built (ADR-0020). Each group
     keeps its own state: a group that was not read says 未測定 with
     its reason, never 0. No threshold, score or remaining time is derived;
     a bar is a drawing of the number beside it, in 5% steps. */
  function resourceGroup(g) { return g && g.status === "measured"; }

  function resourceRow(name, value, what, level, g, tone) {
    var li = el("li", "gap" + (resourceGroup(g) ? " is-measured" : "") + (tone ? " tone-" + tone : ""));
    var v = resourceGroup(g) ? value : "未測定";
    add(li, el("span", "gap-name", name), el("span", "gap-value", v), el("span", "gap-what", what));
    if (resourceGroup(g) && typeof level === "number") {
      var meter = el("div", "hmeter");
      meter.setAttribute("aria-hidden", "true");
      meter.appendChild(el("span", "fill lv-" + Math.max(0, Math.min(20, Math.round(level * 20)))));
      li.appendChild(meter);
    }
    if (!resourceGroup(g)) { li.appendChild(el("span", "fact-src", reasonText(g && g.reason_code) || "この読取 API に無い")); }
    return li;
  }

  function psi(g) { return "処理待ち " + g.some.avg60.toFixed(2) + "%・余裕 " + (100 - g.some.avg60).toFixed(0) + "%"; }

  function levelOf(key) { return resourceLevels().filter(function (l) { return l.key === key; })[0] || {}; }

  function powerText(p) {
    var mains = (p.mains || []).map(function (m) { return m.online; });
    var ac = mains.indexOf(true) !== -1 ? "AC 接続" : mains.length && mains.indexOf(null) === -1 ? "AC 未接続" : "AC 不明";
    var bats = (p.batteries || []).map(function (b) {
      return "電池 " + (b.capacity_percent === null ? "残量不明" : b.capacity_percent + "%") + (b.charge_state ? "（" + BATTERY_WORDS[b.charge_state] + "）" : "");
    });
    return [ac].concat(bats).join("・");
  }

  var BATTERY_WORDS = { "Unknown": "状態不明", "Charging": "充電中", "Discharging": "放電中", "Not charging": "充電していない", "Full": "満充電" };

  /* One line for the matrix and the constraint strip: what was read, and
     how many groups were not. */
  function resourceCounts() {
    var r = section("resources");
    if (!r || !r.pressure) { return null; }
    var groups = [r.pressure.cpu, r.pressure.memory, r.pressure.io, r.memory, r.power, r.thermal, r.throttle];
    var read = groups.filter(resourceGroup).length;
    return { read: read, all: groups.length };
  }

  function resourceSummary() {
    var n = resourceCounts();
    return n ? "電源・負荷・温度は " + n.all + " 項目中 " + n.read + " 項目を読取" : "電源・負荷・温度は未計測（読取 API に無い）";
  }

  function resourceConstraint() {
    var n = resourceCounts();
    if (!n) { return ["電力・温度・負荷", null, "この読取 API に無い", "unknown"]; }
    return ["電力・温度・負荷", n.read + " / " + n.all + " 項目", n.read === n.all ? "読取時点の値。色はオーナーの決めた閾値" : "読めない項目は未測定",
      n.read === n.all ? "info" : "unknown"];
  }

  function resourcesCard() {
    var r = section("resources");
    var box = el("article", "card wide tone-" + word(r ? r.status : "not_collected").tone);
    box.appendChild(el("h3", null, "資源テレメトリー"));
    if (!r || !r.pressure) {
      add(box, badge(r ? r.status : "not_collected"),
        el("p", "small", "この読取 API は資源の値を持っていません（ADR-0020 より前の版か、読取に失敗）。電源・負荷・温度は未測定です。"));
      return box;
    }
    var pr = r.pressure, mem = r.memory, pw = r.power, th = r.thermal, tr = r.throttle;
    var grid = el("ul", "gaps");
    var bat = (pw.batteries || [])[0];
    add(grid,
      resourceRow("電源", resourceGroup(pw) ? powerText(pw) : null, "AC と電池の状態・残量",
        bat && typeof bat.capacity_percent === "number" ? bat.capacity_percent / 100 : undefined, pw, levelOf("battery").tone),
      resourceRow("CPU の処理待ち", resourceGroup(pr.cpu) ? psi(pr.cpu) : null, "PSI cpu some（直近 60 秒の平均）",
        resourceGroup(pr.cpu) ? 1 - pr.cpu.some.avg60 / 100 : undefined, pr.cpu, levelOf("psi-cpu").tone),
      resourceRow("メモリ", resourceGroup(mem) ? humanBytes(mem.available_bytes) + " 利用可能 / " + humanBytes(mem.total_bytes) : null,
        "MemAvailable / MemTotal", resourceGroup(mem) && mem.total_bytes > 0 ? mem.available_bytes / mem.total_bytes : undefined, mem, levelOf("memory").tone),
      resourceRow("メモリの処理待ち", resourceGroup(pr.memory) ? psi(pr.memory) : null, "PSI memory some（直近 60 秒の平均）",
        resourceGroup(pr.memory) ? 1 - pr.memory.some.avg60 / 100 : undefined, pr.memory, levelOf("psi-memory").tone),
      resourceRow("I/O の処理待ち", resourceGroup(pr.io) ? psi(pr.io) : null, "PSI io some（直近 60 秒の平均）",
        resourceGroup(pr.io) ? 1 - pr.io.some.avg60 / 100 : undefined, pr.io, levelOf("psi-io").tone),
      resourceRow("CPU パッケージの温度", resourceGroup(th) ? th.package_celsius.map(function (c) { return c.toFixed(1) + " ℃"; }).join(" / ") : null,
        "x86_pkg_temp。色は CPU が報告する上限（high・crit）と熱による速度低下の記録で決める", undefined, th, levelOf("temp").tone),
      resourceRow("熱による性能低下", resourceGroup(tr) ? "コア " + tr.core_events + " 回・パッケージ " + tr.package_events + " 回" : null,
        "起動からのスロットリングの回数（CPU " + (tr.cpus_read || 0) + " 個分）", undefined, tr));
    var notes = [];
    if (bat && bat.power_now_uw === 0 && (pw.mains || []).some(function (m) { return m.online === true; })) {
      notes.push("消費電力は 0 と報告されています。AC 接続中で放電していない電池は 0 を報告するため、消費が無いという意味ではありません。");
    }
    add(box, grid,
      el("p", "small", "棒は残り（余裕）を 5% 刻みで描いたもので、3 割未満で赤、6 割未満で黄、6 割以上で緑です（オーナーの決定、ADR-0020 の追記）。合計点と残り時間は出しません。負荷の平均（ロードアベレージ）は "
        + (resourceGroup(r.load) ? r.load.avg1.toFixed(2) + " / " + r.load.avg5.toFixed(2) + " / " + r.load.avg15.toFixed(2) : "未測定")
        + "（1・5・15 分）で、使用率ではありません。"),
      notes.length ? el("p", "small", notes.join("")) : null,
      el("p", "small", "読まないもの：ACPI の温度、RAPL の電力量（root 専用）、電源の識別情報、他のユニットの cgroup（ADR-0020）。"),
      when("読取時刻", r.source && typeof r.source.observed_at === "number" ? new Date(r.source.observed_at * 1000).toISOString() : null, null));
    return box;
  }

  function chips(items, cls) {
    var box = el("div", "chips");
    (items || []).forEach(function (x) { box.appendChild(el("span", "chip " + cls, text(x))); });
    if (!(items || []).length) { box.appendChild(el("span", "dim", "なし")); }
    return box;
  }

  function capabilityCard() {
    var cap = section("capability");
    if (!cap) { return pendingCard("使える機能", "capability"); }
    var setup = state.model.setup || {};
    return card("使える機能（いまの段階：" + text(cap.state) + "）", cap.status, { reason: cap.reason_code, time: evaluatedAt(),
      children: [block("使えている機能"), chips(cap.retained, ""), block("使えない機能"), chips(cap.lost, "dim"),
        el("p", "small", "CORE・LITE・FULL は使える機能の多さを表す段階で、権限の強さではありません。"),
        el("div", "analyst-only", kv([["根拠", cap.source ? cap.source.kind : null],
          ["HG-05（Core 予約の測定）", setup.hg05 ? badge(setup.hg05) : "未取得"]]))], wide: true });
  }

  /* -- UI-05: sustainment and correlation -----------------------------------------
     Seven separate axes, never added up. Each row says what was observed and
     what it does not show. A running node is not evidence of a continuing
     mission; a detection is not enforcement; a time coincidence is not a cause. */

  function sourceFreshness() {
    var tally = { fresh: 0, other: 0 };
    var loop = section("edge_loop") || {};
    [section("noc"), section("services"), section("knowledge_status"), section("mio_status"), loop.intake, loop.recent, loop.explainer]
      .forEach(function (s) {
        if (!s) { tally.other++; return; }
        var f = s.source && s.source.freshness || s.freshness;
        if (f === "fresh") { tally.fresh++; } else { tally.other++; }
      });
    return tally;
  }

  function continuityRow(axis, value, evidence, caveat) {
    var tr = el("tr");
    var th = el("th", null, axis); th.scope = "row";
    var v = el("td");
    v.appendChild(value instanceof Node ? value : badge(value));
    add(tr, th, v, el("td", null, evidence), el("td", "small", caveat));
    return tr;
  }

  function continuityMatrix() {
    var s = state.model.summary || {};
    var cap = section("capability") || {};
    var edge = section("edge_core") || {};
    var services = section("services");
    var units = countedUnits(services && services.snapshot && Array.isArray(services.snapshot.units) ? services.snapshot.units : []);
    var running = units.filter(function (u) { return u.active_state === "active"; }).length;
    var storage = section("storage");
    var root = storage && Array.isArray(storage.locations) ? storage.locations.filter(function (l) { return l.label === "state_root"; })[0] : null;
    var fr = sourceFreshness();
    var guide = state.model.setup || {};
    var pending = (guide.steps || []).filter(function (st) { return st.status !== "done" && st.status !== "not-applicable"; }).length;
    var table = el("table", "loc continuity");
    var head = el("tr");
    ["観点", "状態", "観測したこと", "これだけでは言えないこと"].forEach(function (h) { var th = el("th", null, h); th.scope = "col"; head.appendChild(th); });
    var thead = el("thead"); thead.appendChild(head);
    var tbody = el("tbody");
    add(tbody,
      continuityRow("Nexus 自身", services ? services.status : "not_collected",
        units.length ? "稼働中のユニット " + running + " / " + units.length : "ユニットの観測なし", "装置が動いていても任務が続いているとは限らない"),
      continuityRow("防御能力", edge.status || null,
        "機能の段階 " + text(cap.state) + "（使えている " + (cap.retained || []).length + "・使えない " + (cap.lost || []).length + "）。執行は Edge、Nexus は観測のみ",
        "CORE／LITE／FULL は権限ではない。防御が効いたことは示さない"),
      continuityRow("通信経路", (s.communication || {}).status, "受動観測の既定経路", "到達性・サービスに届くことは測っていない"),
      continuityRow("任務必須サービス", "unknown", "独立したサービス観測は無い", "未知を正常として扱わない"),
      continuityRow("資源の制約", storage ? storage.status : "not_collected",
        root && root.total_bytes > 0 ? "状態の保存先の空き " + (root.available_bytes / root.total_bytes * 100).toFixed(1) + "%。" + resourceSummary() : "保存容量の観測なし",
        "残り時間は推定しない"),
      continuityRow("観測の確度", fr.other ? "unknown" : "fresh", "新しい情報源 " + fr.fresh + "・それ以外（古い・不明・未取得）" + fr.other,
        "新しいことは正しいことではない"),
      continuityRow("復旧の可能性", guide.status === "read" ? (pending ? "needed" : "done") : guide.status || null,
        guide.status === "read" ? "セットアップの未完了 " + pending + " 手順" + (explainerBroken() ? "・説明器のチェーン破損" : "") : "セットアップ手順は未取得",
        "手順があることは、復旧できることの証明ではない"));
    add(table, el("caption", null, "7 つの観点は別々に読みます。合計した点数はありません。"), thead, tbody);
    var box = el("article", "card wide tone-info");
    add(box, el("h3", null, "続けられるかを 7 つの観点で見る"), scrollable(table), evaluatedAt());
    return box;
  }

  /* Effects the read model cannot show yet, said with what would be needed. */
  function effectCards() {
    var out = [];
    out.push(card("防御効果（Temporal Advantage）", "unknown", { time: evaluatedAt(), children: [
      el("p", null, "表示できません。このノードは観測のみで、実行された防御はありません（実行結果は常に「なし」）。"),
      el("p", "small", "攻撃進行の抑制・対応時間・正常サービスへの影響・獲得した時間・復旧時間・防御に要した資源は、First Defense（#513）以後に、#4／Azazel #67 の比較実験で独立に観測されてから表示します。")] }));
    out.push(card("継続可能時間の条件付き推定", "unknown", { time: evaluatedAt(), children: [
      el("p", null, "出しません。推定に要る実測（放電の推移、宣言した負荷、任務必須サービスの観測）がありません。"),
      el("p", "small", "電池の残量は読めていても、それだけでは残り時間になりません。")] }));
    return out;
  }

  /* SOC and NOC observations that happened close in time, side by side.
     The window is a display choice, not a detection rule; nothing is inferred. */
  var CORRELATION_WINDOW_S = 300;

  function nocEvents() {
    var noc = section("noc");
    var snap = noc && noc.snapshot;
    if (!snap || typeof snap.observed_at !== "number") { return []; }
    var out = [];
    var ifs = snap.interfaces && Array.isArray(snap.interfaces.value) ? snap.interfaces.value : [];
    ifs.forEach(function (i) {
      var q = i.quality && i.quality.state === "observed" ? i.quality.value : null;
      if (q && (q.rx_errors_delta + q.tx_errors_delta + q.rx_dropped_delta + q.tx_dropped_delta) > 0) {
        out.push({ at: snap.observed_at, what: "インターフェース " + i.ifindex + " で誤り・破棄 " +
          (q.rx_errors_delta + q.tx_errors_delta) + " / " + (q.rx_dropped_delta + q.tx_dropped_delta) + "（約 1 秒の計測）" });
      }
      if (i.carrier && i.carrier.state === "observed" && i.carrier.value === false && i.operstate && i.operstate.value === "down") {
        out.push({ at: snap.observed_at, what: "インターフェース " + i.ifindex + " のリンクが落ちている" });
      }
    });
    var comm = (state.model.summary || {}).communication || {};
    if (comm.status === "path_down_observed" || comm.status === "no_default_route_observed") {
      out.push({ at: snap.observed_at, what: word(comm.status).ja });
    }
    return out;
  }

  function correlationCard() {
    var loop = section("edge_loop") || {};
    var rows = loop.recent && loop.recent.snapshot && Array.isArray(loop.recent.snapshot.incidents) ? loop.recent.snapshot.incidents : [];
    var noc = nocEvents();
    var pairs = [];
    rows.forEach(function (r) {
      if (typeof r.last_seen !== "number") { return; }
      noc.forEach(function (n) {
        var gap = Math.abs(n.at - r.last_seen);
        if (gap <= CORRELATION_WINDOW_S) { pairs.push({ inc: r, noc: n, gap: gap }); }
      });
    });
    var box = el("article", "card wide tone-info");
    box.appendChild(el("h3", null, "SOC と NOC の観測の重なり（時刻のみ）"));
    if (!pairs.length) {
      add(box, el("p", null, rows.length && noc.length ? "前後 " + (CORRELATION_WINDOW_S / 60) + " 分以内に重なる観測はありません。" :
        "並べられる観測がありません（" + (!rows.length ? "SOC の保持一覧が空か読めない" : "NOC 側に誤り・破棄・リンク断の観測が無い") + "）。"),
        el("p", "small", "NOC の観測は最新の 1 回分だけで、履歴はありません。重ならないことは、無関係であることの証明ではありません。"));
      return box;
    }
    var table = el("table", "loc");
    var head = el("tr");
    ["SOC：インシデント（最終観測）", "NOC：観測", "時刻差"].forEach(function (h) { var th = el("th", null, h); th.scope = "col"; head.appendChild(th); });
    var thead = el("thead"); thead.appendChild(head);
    var tbody = el("tbody");
    pairs.forEach(function (p) {
      var tr = el("tr");
      add(tr, cell(null, text(p.inc.incident_id) + "・重大度 " + text(p.inc.most_severe)), cell(null, p.noc.what), cell("num", Math.round(p.gap) + " 秒"));
      tbody.appendChild(tr);
    });
    add(table, thead, tbody);
    add(box, scrollable(table), el("p", "note warn", "▲ 時間的に近いだけです。攻撃が通信を乱したのか、混雑や故障なのかは、この表からは分かりません。"));
    return box;
  }

  /* One word for "can the operation go on": the worst of the machine's own
     signs (resources, temperature, failed units). Only what was read counts;
     nothing read at all says 判断できない. It is a reading, not a forecast. */
  var SUSTAIN_WORDS = { ok: "継続できます", warn: "兆候があります", bad: "問題があります", unknown: "判断できません" };
  var SUSTAIN_SUB = { ok: "読めた範囲に、継続を妨げる兆候はありません", warn: "今すぐ止まる状態ではありませんが、先に手当てが要ります",
    bad: "このままでは継続できない恐れがあります", unknown: "装置の状態を読めていません" };

  function sustainVerdict() {
    var levels = resourceLevels();
    var failed = unitsOf().filter(function (u) { return u.active_state === "failed"; });
    var signs = levels.filter(function (l) { return !l.byPressure && (l.tone === "warn" || l.tone === "bad"); })
      .map(function (l) { return { tone: l.tone, ja: l.name + " " + l.text }; });
    failed.forEach(function (u) { signs.push({ tone: "bad", ja: "停止：" + plainUnit(u.unit) }); });
    var read = levels.filter(function (l) { return l.tone !== "unknown"; });
    var tone = signs.length ? worstTone(signs.map(function (x) { return x.tone; })) : read.length ? "ok" : "unknown";
    var box = el("div", "headline sustain-verdict tone-" + tone);
    var mark = el("span", "headline-mark");
    add(mark, icon(TONE_ICON[tone] || "circle-help", "ic-lg"));
    var body = el("div", "headline-body");
    add(body, el("p", "headline-text", SUSTAIN_WORDS[tone]),
      el("p", "headline-where", signs.length ? signs.map(function (x) { return x.ja; }).join("・") : SUSTAIN_SUB[tone]));
    var unread = levels.filter(function (l) { return l.tone === "unknown"; }).map(function (l) { return l.name; });
    add(box, mark, body, unread.length ? el("span", "unk-chip", "未取得 " + unread.length) : null);
    return box;
  }

  function sustainment(panel) {
    // Owner, 2026-12-10: the word first (can it go on, is there a sign), then
    // the machine as it is now, then what bears on running the operation.
    panel.appendChild(sustainVerdict());
    panel.appendChild(gaugesCard());
    panel.appendChild(unitMap(false));
    panel.appendChild(capabilityCard());
    panel.appendChild(continuityMatrix());
    var deep = el("div", "analyst-only");
    var row = el("div", "ops ops-2");
    add(row, storageRing(), resourcesCard());
    deep.appendChild(row);
    panel.appendChild(deep);
    var grid = el("div", "grid");
    add(grid, card("任務サービスの継続", "unknown", { wide: true, time: evaluatedAt(), children: [
      el("p", null, "任務に必須のサービスを独立に観測する仕組みはまだありません。Nexus やリンクが動いていることは、任務が続いている証拠になりません。"),
      el("p", "small", "装置の稼働・通信経路・資源は上と NOC 画面に分けて示します。")] }));
    effectCards().forEach(function (c) { grid.appendChild(c); });
    panel.appendChild(grid);
    var c = detailCards();
    detailView(panel, "sustainment", "詳細ビュー：保存容量・サービス・M.I.O. の上限", [c.storage, c.services,
      section("services") ? unitsCard("稼働サービス（ユニットごと）", section("services")) : null, c.operator_view]);
    var g = el("div", "analyst-only");
    g.appendChild(guidance("sustainment"));
    panel.appendChild(g);
  }

  /* The operator_view section (S-04): the profile, the provider (none in this
     build, ADR-0016) and the confirmation an operator may be asked for. Each
     row's value and reason as the read adapter gave them; an unread input
     says so. */
  function operatorViewCard(ov) {
    if (!ov) { return pendingCard("M.I.O. の上限と提供元（運用者向けの表示）", "operator_view"); }
    var children = [];
    var provider = ov.provider || {};
    children.push(block("提供元（provider）の状態"), kv([["状態", provider.state]]));
    if ((provider.reason_codes || []).length) { children.push(list(provider.reason_codes.map(reasonLine))); }
    var inputs = ov.inputs || {};
    children.push(block("読んだ情報源"), kv(Object.keys(inputs).sort().map(function (k) {
      return [keyLabel(k), badge(inputs[k])]; })));
    (ov.sections || []).forEach(function (sec) {
      var b = block(label("ov_section", sec.key));
      b.appendChild(list((sec.rows || []).map(function (r) {
        var li = el("div", "row");
        if (r.axis === undefined && r.nominal_gib !== undefined) {
          add(li, keyLabel("possibility"), el("span", null, " " + r.nominal_gib + " GiB → " + text(r.profile) +
            (r.is_this_node ? "（このノード）" : "")));
          return li;
        }
        add(li, keyLabel(r.axis), el("span", null, " " + text(r.value)),
          r.reason_code ? reasonLine(r.reason_code) : null, prose(r.reason));
        return li;
      })));
      children.push(b);
    });
    var ops = block("運用者が行う確認（この画面からは実行できない）");
    ops.appendChild(list((ov.operations || []).map(function (o) {
      var li = el("div", "row");
      add(li, el("span", null, label("confirmation", o.confirmation) + "：" + (o.available ? "可能" : "不可")),
        el("span", "en", o.confirmation), prose(o.reason));
      return li;
    })));
    children.push(ops, prose(ov.status_sentence));
    return card("M.I.O. の上限と提供元（運用者向けの表示）", ov.status, { reason: ov.reason_code, wide: true,
      time: evaluatedAt(), children: children });
  }

  /* The cards of the former "専門情報" screen, unchanged in content. Each is
     placed in the detail view of the screen it belongs to (docs/dominion/
     migration.md); none is dropped. */
  function detailCards() {
    var c = {};
    c.operator_view = operatorViewCard(section("operator_view"));
    var edge = section("edge_core") || {};
    var enf = section("enforcement") || {};
    var observation = section("observation");
    var commissioning = enf.commissioning_record;
    if (commissioning === "verified_observation" &&
        (!observation || observation.status !== "ready" || !observationCurrent())) { commissioning = "not_read"; }
    var edgeStatus = statusWithAccess(edge.status, edge.reason_code, null);
    c.edge = card("防御状態（Edge）", edgeStatus.status, {
      reason: edgeStatus.reason, time: edge.probe && edge.probe.observed_at
        ? when("プローブ観測時刻", edge.probe.observed_at) : evaluatedAt(),
      children: [kv([
        ["Edge パッケージ・プローブ検証", edge.ready],
        ["執行の準備（enforcement ready）", enf.enforcement_ready],
        ["Edge 基準の準備（edge-baseline-ready）", enf.edge_baseline_ready],
        ["コミッショニングの確認状態", badge(commissioning)],
        ["プローブ結果", edge.probe ? edge.probe.result : null],
        ["セキュリティ上の指摘", (edge.findings || []).filter(function (f) { return f.security; }).length + " 件"]
      ])]
    });
    [["observation", "パッシブ観測（評価時点）"],
      ["gateway_observation", "ゲートウェイ観測の許可（評価時点）"]].forEach(function (entry) {
      var reading = section(entry[0]);
      var gateway = entry[0] === "gateway_observation";
      if (gateway) {
        reading = gatewaySnapshot(reading, observationCurrent(entry[0]));
      } else if (reading && reading.status === "ready" && !observationCurrent(entry[0])) {
        reading = { status: "unavailable", reason_code: "observation_status_stale" };
      }
      // ADR-0026: a gateway signed with no protected Ethernet port says so.
      var signedAbsence = entry[0] === "gateway_observation" && reading
        && reading.protected_ethernet === "none_signed";
      var rows = gateway && reading ? gatewayContext(reading) : [];
      if (signedAbsence) { rows.unshift([keyLabel("protected_ethernet"), badge(reading.protected_ethernet)]); }
      var ambiguous = gateway && reading && reading.reason_code === "observation_identity_changed";
      c[entry[0]] = reading ? card(entry[1], reading.status, {
        gatewayAmbiguous: ambiguous, reason: reading.reason_code, time: evaluatedAt(),
        children: rows.length ? [kv(rows)] : undefined
      }) : pendingCard(entry[1], entry[0]);
    });
    var services = section("services");
    var units = services && services.freshness === "fresh" && services.snapshot
      ? services.snapshot.units : [];
    [["azazel-edge-gateway-source.service", "ゲートウェイのキャプチャサービス", "gateway_source"],
      ["azazel-edge-gateway.service", "ゲートウェイの観測送信サービス", "gateway_send"]].forEach(function (entry) {
      var unit = (units || []).find(function (row) { return row.unit === entry[0]; });
      c[entry[2]] = card(entry[1], unit && unit.active_state || "unknown", {
        time: when("観測時刻", services && services.source && services.source.written_at)
      });
    });
    c.mode = card("実行モード", "observe-only-fixed", { tone: "info",
      reason: state.model.authority ? state.model.authority.reason_code : null, time: evaluatedAt(),
      children: [el("p", null, "観測のみ：Nexus は Edge の実行結果を受理しない構成です。「実行中」の表示枠はありません。Edge の判断は常に未実行の判断として表示します。")] });
    var noc = section("noc");
    c.noc = noc ? genericCard("通信（NOC）の受動観測（全項目）", noc, { access: "noc_status" })
      : pendingCard("通信（NOC）の受動観測（全項目）", "noc");
    var mio = section("mio") || {};
    var mioStatus = statusWithAccess(mio.status, mio.reason_code, "mio_route_ledger");
    var reading = mio.reading || {};
    // How long the reading has been unchanged is information, not a verdict;
    // stale comes only from the writer's liveness evidence (#358 option 1).
    var live = mio.liveness || {};
    var evidence = { operator_snapshot: "運用者向けスナップショット", route_ledger_record: "経路台帳の記録" };
    var mioSnap = section("mio_status");
    var mioNotes = pairNotes(mioStatus, mioSnap, "mio_status", "mio-entryd");
    c.mio = card("AI 経路（M.I.O.）", mioStatus.status, { reason: mioStatus.reason,
      time: when("記録時刻", reading.observed_at, mio.reason_code),
      children: mioNotes.direct.concat([kv([["上限（記録）", reading.ceiling], ["状態", reading.state],
        ["変化していない期間（情報）", duration(mio.age_s)],
        ["書き手（entryd）の生存", badge(live.status)],
        ["生存の証拠", Object.prototype.hasOwnProperty.call(evidence, live.evidence) ? evidence[live.evidence] : "なし"],
        live.reason_code ? ["生存の判定理由", reasonLine(live.reason_code)] : null]),
        prose(reading.notice)]) });
    c.mio_snap = mioSnap ? genericCard("AI 経路（運用者向けスナップショット）", mioSnap, { compact: true, access: "mio_status",
      notes: mioNotes.snap }) : pendingCard("AI 経路（運用者向けスナップショット）", "mio_status");
    var healthUnits = (section("health") || []).filter(function (h) { return h.subject === "systemd units"; })[0];
    c.services = services ? genericCard("サービス", services, { compact: true, access: "units_status" }) : card("サービス", "not_collected", {
      reason: state.model.pending.services, time: evaluatedAt(),
      children: healthUnits ? [reasonLine(healthUnits.reason_code)] : [] });
    var storage = section("storage");
    var audit = (section("health") || []).filter(function (h) { return h.subject === "audit"; })[0];
    if (storage) { c.storage = storageCard("保存容量", storage); } else {
      var auditStatus = audit ? statusWithAccess(audit.status, audit.reason_code, "audit_status") : { status: null, reason: null };
      c.storage = card("保存容量", "not_collected", { reason: state.model.pending.storage, time: evaluatedAt(),
        children: [block("監査の容量（auditd のスナップショット）"), audit ? badge(auditStatus.status) : null,
          audit ? reasonLine(auditStatus.reason) : null, audit && audit.detail ? el("p", "small", audit.detail) : null,
          audit && audit.source ? when("観測時刻", audit.source.written_at, audit.source.reason_code) : null] });
    }
    var loop = section("edge_loop") || {};
    // The intake card is the SOC screen's own (with its counts); the explainer's is here.
    var part = loop.explainer || {};
    var src = part.source || {};
    var ex = statusWithAccess(part.status, part.reason_code, "incident_explain_status");
    c.explainer = card("説明器（説明器）", ex.status, {
      reason: ex.reason, time: when("観測時刻", src.written_at, src.reason_code) });
    var fabric = section("fabric") || {};
    c.fabric = card("Fabric 状態表示", fabric.status, { reason: fabric.reason_code, time: evaluatedAt(),
      children: [kv([["版", fabric.version]])] });
    var integ = section("integration") || {};
    c.continues = card("継続するもの", "continuing", { tone: "info", time: evaluatedAt(),
      children: [el("p", null, "どの状態でも継続：" + text((integ.continues || []).map(function (x) {
        var ja = knownText(x); return ja === null ? x : ja + "（" + x + "）"; })))] });
    return c;
  }

  /* A screen's detail view: the full cards for this domain, folded so
     the screen opens on its summary. The open state survives the 5-second
     re-render and is discarded with the view. */
  function detailView(panel, key, title, nodes) {
    var d = el("details", "detail-view");
    d.open = !!state.open["dv-" + key];
    listen(d, "toggle", function (d) { state.open["dv-" + key] = d.open; });
    var s = el("summary", null, title);
    s.dataset.focusKey = "dv-" + key;
    var grid = el("div", "grid");
    nodes.forEach(function (n) { if (n) { grid.appendChild(n); } });
    add(d, s, grid);
    panel.appendChild(d);
  }

  /* One citation (#362): what it cites, and -- when the row carries them --
     the bundle it came from, its generation, freshness, lookup time and
     source. A row written before #362 says those were not recorded. */
  function bt(kind) {
    var t = state.labels && state.labels.basis_titles; return t && t[kind] ? t[kind] : kind;
  }
  function hl(key) {
    var t = state.labels && state.labels.handoff; return t && t[key] ? t[key] : key;
  }

  /* Why Knowledge full node / dependency has no answer; "not queried" is never shown as normal. */
  /* Why Knowledge was or was not used, from the server's closed word only. Full Node
     Context is not shown (ADR-0013). */
  function knowledgeDependency(fast) {
    var node = el("div", "small");
    if (!fast) { add(node, el("p", null, hl("fast_missing"))); return node; }
    var table = state.labels && state.labels.kdep ? state.labels.kdep : {};
    var dep = fast.knowledge_dependency;
    var ja = dep === undefined || dep === null ? "不明（記録なし。正常という意味ではありません）" :
      Object.prototype.hasOwnProperty.call(table, dep) ? table[dep] : "（未登録：" + text(dep) + "）";
    var p = el("p", null);
    add(p, el("span", null, "Knowledge 依存：" + ja + " "), el("span", "en", text(dep)));
    add(node, p);
    return node;
  }

  function saveBlob(name, body, type) {
    var blob = new Blob([body], { type: type });
    var url = URL.createObjectURL(blob);
    var a = el("a"); a.setAttribute("href", url); a.setAttribute("download", name); a.rel = "noopener";
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  var HANDOFF_TIMEOUT_MS = 20000;
  var HANDOFF_FILES = ["handoff.json", "handoff.ja.md", "manifest.json"];

  function sha256Hex(body) {
    var bytes = new TextEncoder().encode(body);
    return crypto.subtle.digest("SHA-256", bytes).then(function (buf) {
      return { hex: Array.prototype.map.call(new Uint8Array(buf), function (x) { return (x < 16 ? "0" : "") + x.toString(16); }).join(""), size: bytes.length };
    });
  }

  /* Every file the server sent must match the manifest (sha256 and size) and the manifest itself must match
     manifest_sha256, before any save button is enabled. Resolves to {ok, reasons[]}. */
  function verifyHandoff(d) {
    var reasons = [], f = d.files, entries = [];
    if (!f || typeof f !== "object" || HANDOFF_FILES.some(function (n) { return typeof f[n] !== "string"; })) {
      return Promise.resolve({ ok: false, contract: true, reasons: ["files に 3 ファイル（handoff.json／handoff.ja.md／manifest.json）が揃っていない"] });
    }
    if (!window.crypto || !crypto.subtle || typeof TextEncoder === "undefined") {
      return Promise.resolve({ ok: false, reasons: ["この環境では sha256 を計算できない"] });
    }
    return Promise.all(HANDOFF_FILES.map(function (n) { return sha256Hex(f[n]); })).then(function (r) {
      try { var parsed = JSON.parse(f["manifest.json"]); entries = parsed && Array.isArray(parsed.files) ? parsed.files : []; }
      catch (e) { reasons.push("manifest.json を読めない"); }
      HANDOFF_FILES.forEach(function (n, i) {
        if (n === "manifest.json") {
          if (r[i].hex !== d.manifest_sha256) { reasons.push("manifest.json の sha256 が manifest_sha256 と一致しない"); }
          return;
        }
        var e = entries.filter(function (x) { return x && x.name === n; })[0];
        if (!e) { reasons.push(n + " の manifest エントリが無い"); }
        else if (e.sha256 !== r[i].hex) { reasons.push(n + " の sha256 が一致しない"); }
        else if (e.bytes !== r[i].size) { reasons.push(n + " の大きさが一致しない"); }
      });
      return { ok: reasons.length === 0, reasons: reasons };
    }, function () { return { ok: false, reasons: ["sha256 の計算に失敗した"] }; });
  }

  /* The target incident is fixed when the request is made (the card's own row). The response is applied only
     while epoch, seq and that target are all still current; a refusal obeys the same rule before it changes anything. */
  function fetchHandoff(id) {
    if (!/^inc-[0-9a-f]{16}$/.test(id)) { return; }
    var prev = state.handoff && state.handoff.id === id ? (state.handoff.status === "ok" ? state.handoff : state.handoff.prev) : null;
    var seq = ++state.hseq, epoch = state.epoch;
    state.handoff = { id: id, status: "busy", prev: prev || null };
    render();
    function mine() { return epoch === state.epoch && seq === state.hseq && state.handoff !== null && state.handoff.id === id; }
    function settle(status, data) {
      if (!mine()) { return; }
      state.handoff = { id: id, status: status, data: data, prev: status === "ok" ? null : prev || null, at: Date.now(), verify: status === "ok" ? null : undefined };
      render();
      if (status !== "ok") { return; }
      var held = state.handoff;
      verifyHandoff(data).then(function (v) { if (mine() && state.handoff === held) { held.verify = v; render(); } });
    }
    var options = { method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      referrerPolicy: "no-referrer", headers: { "Accept": "application/json" } };
    var timer = null;
    if (typeof AbortController === "function") {
      var controller = new AbortController();
      options.signal = controller.signal;
      timer = setTimeout(function () { controller.abort(); }, HANDOFF_TIMEOUT_MS);
    }
    fetch("/api/handoff/" + id, options).then(function (response) {
      return response.json().then(function (data) { return { status: response.status, data: data }; },
        function () { return { status: response.status, data: null, invalid: true }; });
    }).then(function (r) {
      if (timer) { clearTimeout(timer); }
      if (!mine()) { return; }
      if (r.status === 401) { showLogin("セッションが終了しました。もう一度ログインしてください。"); return; }
      if (r.status === 403 || r.status === 421) { showRefused(r.status); return; }
      if (r.status === 200 && !r.invalid && r.data && r.data.incident_id === id && r.data.package && typeof r.data.markdown === "string" &&
          r.data.manifest && typeof r.data.manifest_sha256 === "string" &&
          r.data.package.incident && r.data.package.incident.incident_id === id && r.data.manifest.incident_id === id) { settle("ok", r.data); }
      else if (r.status === 404) { settle("not_found"); }
      else if (r.status === 429) { settle("busy429"); }
      else { settle("failed"); }
    }, function () { if (timer) { clearTimeout(timer); } settle("network"); });
  }

  function rowBindingId(row) {
    var ex = row.explanation || {};
    var b = ex.slow_analysis && ex.slow_analysis.binding;
    return b && typeof b.request_id === "string" ? b.request_id : null;
  }

  function isoSeconds(v) {
    if (typeof v !== "string") { return null; }
    var m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-](\d\d):(\d\d))$/.exec(v);
    if (!m) { return null; }
    var y = parseInt(m[1], 10), mo = parseInt(m[2], 10), d = parseInt(m[3], 10);
    var hh = parseInt(m[4], 10), mi = parseInt(m[5], 10), ss = parseInt(m[6], 10);
    var leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
    var dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (mo < 1 || mo > 12 || d < 1 || d > dim[mo - 1] || hh > 23 || mi > 59 || ss > 59) { return null; }
    if (m[9] !== undefined && (parseInt(m[9], 10) > 23 || parseInt(m[10], 10) > 59)) { return null; }  // offset hh:mm (m[8] is the whole zone)
    var t = Date.parse(v);
    return typeof t === "number" && isFinite(t) ? Math.floor(t / 1000) : null;
  }

  /* Returns the label key: match_full / match_nobinding / match_diff / match_unverifiable. No coercion of values. */
  function handoffMatch(row, pkg) {
    var inc = pkg.incident, obs = pkg.observed_facts && pkg.observed_facts.summary, tm = pkg.time;
    if (!inc || !obs || !tm) { return "match_unverifiable"; }
    var rs = typeof row.state === "string" ? row.state : null, rl = typeof row.last_seen === "number" && isFinite(row.last_seen) ? Math.floor(row.last_seen) : null;
    var rc = typeof row.count === "number" && isFinite(row.count) ? row.count : null, rm = typeof row.most_severe === "number" && isFinite(row.most_severe) ? row.most_severe : null;
    var pl = isoSeconds(tm.last_seen);
    var ps = typeof inc.state === "string" ? inc.state : null;
    var pc = typeof obs.count === "number" ? obs.count : null, pm = typeof obs.most_severe === "number" ? obs.most_severe : null;
    if (rs === null || rl === null || rc === null || rm === null || ps === null || pl === null || pc === null || pm === null) { return "match_unverifiable"; }
    if (rs !== ps || rl !== pl || rc !== pc || rm !== pm) { return "match_diff"; }
    var slow = pkg.ai_assessment && pkg.ai_assessment.slow_advisory;
    var pkgReq = slow && slow.binding && typeof slow.binding.request_id === "string" ? slow.binding.request_id : null;
    var rowReq = rowBindingId(row);
    if (pkgReq === null || rowReq === null) { return "match_nobinding"; }
    return pkgReq === rowReq ? "match_full" : "match_diff";
  }

  function handoffCard(row) {
    var id = text(row.incident_id);
    var h = state.handoff && state.handoff.id === id ? state.handoff : null;
    var node = block("引継ぎ（取得と保存のみ・何も実行しません）");
    node.id = "soc-handoff";
    node.setAttribute("aria-busy", h && h.status === "busy" ? "true" : "false");
    var caps = state.model && state.model.capabilities;
    var can = caps && typeof caps === "object" ? caps.handoff : null;
    if (can !== true) {
      add(node, el("p", "small", hl(can === false ? "cap_off" : "cap_unknown")));
      return node;
    }
    var button = el("button", "primary", hl("fetch"));
    button.type = "button"; button.dataset.focusKey = "handoff-fetch:" + id;
    if (h && h.status === "busy") { button.disabled = true; }
    listen(button, "click", function (button) { fetchHandoff(id); });
    add(node, button);
    var status = el("p", "small", "状態：" + (!h ? hl("idle") : h.status === "busy" ? "◆ " + hl("busy") :
      h.status === "ok" ? "● " + hl("ok") : h.status === "not_found" ? "？ " + hl("not_found") : h.status === "busy429" ? "◆ " + hl("busy_retry") : "■ " + hl("failed")));
    status.setAttribute("role", "status");
    node.appendChild(status);
    var view = !h ? null : h.status === "ok" ? h : h.prev;
    if (!view) { return node; }
    if (view !== h) {
      node.appendChild(el("p", "small warn", "以下は別時点の結果（取得時刻 " + new Date(view.at).toLocaleString("ja-JP") + "）です。今回の取得は成功していません。"));
    }
    var d = view.data, pkg = d.package || {}, m = d.manifest || {};
    var ai = pkg.ai_assessment || {}, slow = ai.slow_advisory || {}, kn = pkg.knowledge || {};
    var unknowns = Array.isArray(slow.unknowns) ? slow.unknowns.length : null;
    var checks = Array.isArray(slow.next_checks) ? slow.next_checks.length : null;
    var unconf = Array.isArray(pkg.unconfirmed) ? pkg.unconfirmed.length : null;
    var dg = ai.deterministic_guidance || {}, dgv = dg.view && dg.view.summary && Array.isArray(dg.view.summary.required_checks) ? dg.view.summary.required_checks :
      (dg.guidance && Array.isArray(dg.guidance.next_checks) ? dg.guidance.next_checks.filter(function (c) { return c && c.tier === "required"; }) : null);
    var reqChecks = dgv ? dgv.length : null;
    var aiText = slow.status !== "available" ? hl("ai_none") + (slow.status ? "（status " + text(slow.status) + "）" : "") :
      (unknowns === null ? "不明" : unknowns + " 件") + "／" + (checks === null ? "不明" : checks + " 件");
    var matchKey = handoffMatch(row, pkg);
    var bindingText = hl(matchKey);
    add(node, kv([["incident_id", d.incident_id], ["generated_at", d.generated_at], ["principal_class", d.principal_class],
      [hl("lbl_unconfirmed"), unconf === null ? "不明" : unconf + " 件"], [hl("lbl_required"), reqChecks === null ? "不明" : reqChecks + " 件"],
      [hl("lbl_ai"), aiText],
      ["Knowledge 参照", kn.status ? (kn.status === "available" ? "あり（未検証・advisory_only）" : "なし／一部（status " + text(kn.status) + "）") : "不明"],
      ["画面の行との突合せ（ID・観測値。保存物のハッシュ照合とは別）", bindingText],
      ["manifest_sha256", short(d.manifest_sha256)]]), el("p", null, hl("unexecuted")));
    var files = Array.isArray(m.files) ? m.files : [];
    var ul = el("ul", "plain");
    files.forEach(function (f) {
      var li = el("li", null, text(f.name) + "（" + text(f.bytes) + " bytes）sha256 ");
      var sh = el("code", null, short(f.sha256)); sh.title = text(f.sha256);
      add(li, sh); ul.appendChild(li);
    });
    add(node, el("p", "small", "manifest（ファイル名・大きさ・sha256 先頭 12 桁。全文は桁にポインタを載せると表示）："), ul);
    var v = view.verify;
    if (v === null || v === undefined) { add(node, el("p", "small", "◆ 照合中…（照合が済むまで保存できません）")); return node; }
    if (v.contract) { add(node, el("p", "small", "■ " + hl("no_save") + "（" + v.reasons.join("、") + "）")); return node; }
    if (!v.ok) {
      add(node, el("p", "small", "■ 照合に失敗したため保存できません。この資料を信用しないでください："), list(v.reasons));
      return node;
    }
    var stamp = String(d.generated_at).replace(/[^0-9A-Za-z._-]/g, "-");
    var base = "azazel-handoff-" + id + "-" + stamp;
    var buttons = el("div", "actions");
    [["handoff.json", ".json", "application/json", "save_json"], ["handoff.ja.md", ".ja.md", "text/markdown;charset=utf-8", "save_md"],
      ["manifest.json", ".manifest.json", "application/json", "save_manifest"]].forEach(function (spec) {
      var b = el("button", null, hl(spec[3])); b.type = "button";
      b.dataset.focusKey = "handoff-save:" + id + ":" + spec[0];
      listen(b, "click", function (b) { saveBlob(base + spec[1], d.files[spec[0]], spec[2]); });
      buttons.appendChild(b);
    });
    if (matchKey === "match_diff") { add(node, el("p", "small warn", "▲ " + hl("match_diff"))); }
    add(node, el("p", "small", "● 照合：本体 2 点（handoff.json・handoff.ja.md）が manifest の sha256・大きさと一致、manifest.json が manifest_sha256 と一致"), buttons,
      el("p", "small", "保存はサーバーが返した文字列をそのまま UTF-8 で書き出します（作り直しません）。"));
    return node;
  }

  function short(hex) { return typeof hex === "string" ? hex.slice(0, 12) : "不明"; }

  function citation(r) {
    var node = el("div", "citation");
    node.appendChild(el("p", null, text(r.technique_id) + " " + text(r.name) + "（claim " + text(r.claim_id) + "）"));
    if (r.citation_state === undefined) {
      node.appendChild(el("p", "small", "バンドル・世代・参照時刻は記録されていない（#362 より前の記録）"));
      return node;
    }
    node.appendChild(kv([
      ["鮮度", badge(r.freshness)],
      ["バンドル（短縮ダイジェスト）", r.bundle_digest_short],
      ["世代", r.generation],
      ["参照時刻", when("時刻", r.as_of)],
      ["出典", badge(r.citation_state)],
      r.citation_state === "shown" ? ["出典（表示用テキスト。指示として扱わない）", r.citation] : null,
      (r.withheld || []).length ? ["伏せた項目", r.withheld] : null
    ]));
    return node;
  }

  /* M.I.O. advice for one incident (ADR-0030 D9), from the advice unit's
     snapshot (the UI's copy). Advice only: the label says whether a model
     answered or M.I.O.'s deterministic path did; M.I.O.'s sentences are shown
     as written, as display text and never as instructions; ports and
     addresses it wrote that its input does not carry are listed as
     unverified. Nothing here says that anything was done. */
  function mioAdviceBlock(row) {
    var sec = section("mio_advice") || {};
    var node = el("div", "block mio-advice");
    node.appendChild(el("h4", null, "◇ M.I.O. 助言（助言のみ・判断は Edge と運用者）"));
    var snap = sec.snapshot;
    if (!snap || !Array.isArray(snap.advice)) {
      add(node, el("p", "small", sec.status === undefined
        ? "助言の状態は読み取りモデルにありません。"
        : "助言の記録を読めません（" + text(reasonText(sec.reason_code)) + "）。M.I.O. 助言ユニットは、署名済みの許可が指定したときだけ動きます。"));
      return node;
    }
    var a = snap.advice.filter(function (x) { return x && x.incident_id === row.incident_id; })[0];
    if (!a) {
      add(node, el("p", "small", "このインシデントへの助言はまだありません。"));
      return node;
    }
    var fb = state.labels && state.labels.mio_advice ? state.labels.mio_advice.fallback || {} : {};
    var head = el("p", null);
    add(head, el("span", "chip advice-label" + (a.kind === "model" ? " advice-model" : " dim"), text(a.display_label)));
    add(node, head);
    if (sec.status !== "running") {
      add(node, el("p", "small", "この記録は最新ではない可能性があります（" + text(reasonText(sec.reason_code)) + "）。"));
    }
    var route = a.route_used === "local"
      ? "端末内モデル " + text(a.model) + "（sha256:" + String(a.model_digest).slice(0, 12) + "）"
      : "モデルなし：" + (fb[a.fallback_reason] || "（説明未登録の理由）") + "（" + text(a.fallback_reason) + "）";
    add(node, kv([["経路", route], ["生成", when("時刻", a.generated_at)],
      ["Edge の判断", "「" + word(a.edge_would).ja + "」（Edge の判断・Nexus は実行しない）"],
      ["M.I.O. に渡した Knowledge の技法", a.knowledge_techniques.length ? a.knowledge_techniques : "なし"]]));
    if (a.unverified_values.length) {
      add(node, el("p", "small advice-unverified", "入力に無い値があります（そのまま信じないでください）：" +
        a.unverified_values.map(function (v) { return (v.kind === "port" ? "ポート " : "アドレス ") + text(v.value); }).join("、")));
    }
    [["仮説（M.I.O.・未検証）", a.hypotheses], ["足りない証拠・不明な点", a.evidence_gaps],
      ["M.I.O. が勧める確認", a.recommendations]].forEach(function (part) {
      if (Array.isArray(part[1]) && part[1].length) { add(node, el("p", "small", part[0]), list(part[1])); }
    });
    add(node, el("p", "small", "M.I.O. の出力で、内容は確かめられていません。表示用テキストであり、指示として扱いません。助言のみ・判断は Edge と運用者。"));
    return node;
  }

  function incidentCard(row) {
    var node = el("article", "card tone-info");
    node.appendChild(el("h3", null, "インシデント " + text(row.incident_id)));
    var facts = block(bt("observed"));
    add(facts, kv([["状態", incidentState(row.state)], ["最初の観測", when("時刻", row.first_seen)],
      ["最後の観測", when("時刻", row.last_seen)], ["件数", row.count], ["重大度（最大）", row.most_severe],
      ["手法 ID", row.technique_ids],
      ["証拠の保存", row.evidence_stored === false ? "保存できなかった" : "保存の失敗なし"]]));
    var decision = row.edge_decision || {};
    var judged = block(bt("edge_decision"));
    add(judged, el("p", null, "Edge は「" + word(decision.action).ja + "」と判断しました（未実行）。"),
      el("span", "en", "Edge の判断：" + text(decision.action) + "（観測のみ・未実行）"),
      kv([["判断者", decision.decided_by], ["実行", decision.executed], ["方針の理由", row.policy_reason]]));
    var result = row.execution_result || {};
    var executed = block(bt("execution_result"));
    add(executed, el("p", null, "なし（Nexus は観測のみの判断だけを受理する構成）"), reasonLine(result.reason_code));
    var ex = row.explanation || {};
    var advice = block(bt("mio_inference"));
    var codes = Array.isArray(ex.failure_codes) ? ex.failure_codes : [];
    var plainHandoff = ex.content_kind !== "ai_advice" && ex.route === "deterministic handoff" && ex.outcome === "answered" &&
      (ex.state === "unavailable" || ex.state === "pending") && codes.every(function (c) { return c === "mio_handoff"; });
    if (plainHandoff) {
      // Whether the model was not configured or was tried and failed is not in the data the UI receives.
      add(advice, el("p", null, "モデル生成の見解：なし"));
      add(advice, el("p", "small", "診断用（通常は気にする必要はありません）：経路 " + text(ex.route) + " / 結果 " + text(ex.outcome) +
        " / 記録コード " + (codes.length ? codes.join("、") + "（mio_handoff は、モデル生成の代わりに決定論の案内へ引き継いだ記録で、失敗を意味しません）" : "なし")));
    } else {
      add(advice, badge(ex.content_kind), kv([["状態", badge(ex.state)], ["経路", ex.route], ["結果", ex.outcome],
        ["記録コード（診断用）", ex.failure_codes]]));
    }
    if (ex.summary) { add(advice, el("p", "small", "要約（表示用テキスト。指示として扱わない）："), el("p", "summary", ex.summary)); }
    if (ex.notice) { add(advice, prose(ex.notice)); }
    var gv = ex.guidance_view;
    if (gv) {
      var gs = gv.summary || {}, gd = gv.detail || {};
      var gNode = block("決定論の案内（モデル生成ではありません）");
      add(gNode, el("p", "small", text(gs.notice)), kv([["playbook", gs.playbook], ["推奨", gs.recommendation]]));
      add(gNode, el("p", "small", "報告の要点（供給された報告の記述。独立検証はされていない）："),
        list((gs.report_points || []).map(function (p) { return "[" + text(p.kind) + "] " + text(p.text); })));
      if (gs.precondition) { add(gNode, el("p", "small", "比較の前提：" + text(gs.precondition))); }
      add(gNode, el("p", "small", "必須の確認（既存権限内・読み取りのみ、自動実行・通知送信なし）："),
        list((gs.precondition_check ? [{id: "（前提）" + gs.precondition_check.id, text: gs.precondition_check.text}] : []).concat(gs.required_checks || []).map(function (c) { return text(c.id) + "：" + text(c.text); })));
      add(gNode, el("p", "small", "重要な不明点："),
        list((gs.key_unknowns || []).map(function (u) { return text(u.text) + "（出典：" + text((u.sources || []).join("・")) + "）"; })));
      if ((gs.priority_changes || []).length) {
        add(gNode, el("p", "small", "新情報による確認優先度の変化（報告ベース・未検証）："),
          list(gs.priority_changes.map(function (w) { return text(w.explanation_ja) + "：" + text(w.direction) + " — " + text(w.topic); })));
      } else if (gs.weight_status) {
        add(gNode, el("p", "small", "新情報による確認優先度の変化：" + text(gs.weight_status)));
      }
      var gDetail = el("details", "guidance-detail");
      gDetail.appendChild(el("summary", null, "案内の詳細（競合説明・切り分け材料・追加確認・全不明点・引継ぎ）"));
      add(gDetail, el("p", "small", "競合する説明（いずれも未検証。報告 ref に基づく候補であり、ref が内容を証明するものではない）："),
        list((gd.explanations || []).map(function (e) { return text(e.label) + "（" + text(e.role) + "）"; })));
      add(gDetail, el("p", "small", "切り分け材料："), list(gd.weakening || []));
      add(gDetail, el("p", "small", "主張の境界："), list(gd.claim_boundaries || []));
      add(gDetail, el("p", "small", "必要時の追加確認："),
        list((gd.optional_checks || []).map(function (c) { return text(c.id) + "：" + text(c.text); })));
      add(gDetail, el("p", "small", "わかっていないこと（出典つき）："),
        list((gd.all_unknowns || []).map(function (u) { return text(u.text) + "（出典：" + text((u.sources || []).join("・")) + "）"; })));
      var gh = gd.handoff || {};
      var gp = gd.provenance || {};
      add(gDetail, kv([["運用で伝える ID: incident_id", gh.incident_id], ["診断用 ID: request_id", gh.request_id], ["trace_id", gh.trace_id],
        ["frame_id", gh.frame_id], ["privacy", gh.privacy_class]]));
      add(gDetail, el("p", "small", "案内の属性：" + text(gp.content_kind) + " / schema " + text(gp.guidance_schema_version) + " / playbook " + text(gs.playbook) + " " + text(gp.playbook_version) + " / model_calls " + text(gp.model_calls)));
      if (gs.edge_relation) { add(gNode, el("p", "small", text(gs.edge_relation))); }
      var okey = text(row.incident_id) + "|guidance";
      gDetail.open = state.open[okey] === true;
      listen(gDetail, "toggle", function (gDetail) { state.open[okey] = gDetail.open; });
      add(gNode, gDetail);
      add(node, gNode);
    }
    var fast = ex.fast_assistance;
    if (fast) {
      var fastNode = block("M.I.O. 共通コアの静的評価（モデルなし）");
      var knowledgeOutcome = (fast.dependency_outcome || {}).knowledge;
      add(fastNode, kv([["状態", fast.state], ["Knowledge 状態", knowledgeOutcome === "not_queried" ? "この高速判定ではKnowledge未照会" : knowledgeOutcome]]));
      if ((fast.unknowns || []).length) { add(fastNode, el("p", "small", "未確認事項（状況文は未検証の報告です）："), list(fast.unknowns)); }
      if ((fast.next_checks || []).length) { add(fastNode, el("p", "small", "確認候補（助言のみ）："), list(fast.next_checks)); }
      (fast.knowledge || []).forEach(function (item) {
        add(fastNode, el("p", "small", "Knowledge Lite・報告済み未検証の参照: " + text(item.technique_id) + " — " + text(item.name)));
        if (item.summary) { add(fastNode, el("p", "small", text(item.summary))); }
        add(fastNode, el("p", "small", "鮮度: " + text(item.freshness) + "・参照時刻: " + text(item.as_of) + "・失効状態: " + text(item.revocation_status)));
        if (item.citation) { add(fastNode, el("p", "small", "出典: " + text(item.citation))); }
      });
      add(node, fastNode);
    }
    var slow = ex.slow_analysis;
    if (slow) {
      var slowNode = block("M.I.O. 非同期モデル提案（未検証・助言のみ）");
      add(slowNode, kv([["状態", slow.state], ["検証区分", slow.verification], ["使用量", slow.usage]]));
      if (slow.reason_code) {
        add(slowNode, kv([["保留理由", slow.reason_code]]), el("p", "small", slow.reason_ja));
      }
      var binding = slow.binding;
      if (binding) {
        var bindingNode = block("対応情報（助言のみ・内容の事実性を保証しない）");
        add(bindingNode, kv([["provenance_version", binding.provenance_version],
          ["incident_id", binding.incident_id], ["request_id", binding.request_id], ["frame_id", binding.frame_id],
          ["template_version", binding.template_version], ["created_at", binding.created_at],
          ["expires_at", binding.expires_at], ["completeness", binding.completeness],
          ["hypothesis_ids", (binding.hypothesis_ids || []).join(", ")],
          ["advisory_refs", (binding.advisory_refs || []).join(", ")]]));
        (binding.evidence_refs || []).forEach(function (ref) {
          add(bindingNode, kv([["evidence_ref", ref.id], ["source", ref.source], ["trust", ref.trust],
            ["freshness", ref.freshness], ["observed_at", ref.observed_at], ["valid_until", ref.valid_until]]));
        });
        add(slowNode, bindingNode);
      }
      var recovery = slow.recovery;
      if (recovery) { add(slowNode, kv([["復元状態", recovery.status]])); }
      ((binding || recovery || {}).unknowns || []).forEach(function (unknown) {
        add(slowNode, kv([["unknown ID", unknown.id], ["origin", unknown.origin],
          ["category", unknown.category], ["status", unknown.status]]));
      });
      var budget = slow.budget;
      if (budget) {
        add(slowNode, kv([["生成予算", budget.outcome], ["資料の範囲", budget.coverage],
          ["省略件数", budget.omitted_units], ["停止確認", ({pending:"停止確認待ち",confirmed:"停止確認済み",unconfirmed:"停止未確認",not_needed:"停止要求なし"})[budget.cleanup_state]],
          ["後発の失効", budget.superseded ? "失効" : "なし"],
          ["縮退理由", (budget.reasons || []).join(", ")], ["生成周期", budget.coordinator_disposition]]));
        if (budget.dispatch) {
          add(slowNode, kv([["送信数", budget.dispatch.filter(function (t) { return t.dispatched; }).length + " / " + budget.dispatch.length],
            ["fence 状態", budget.fence_state]]));
          budget.dispatch.forEach(function (t) {
            add(slowNode, el("p", "small", text(t.task) + ": " + (t.dispatched ? "送信済み" : "未送信")));
          });
        }
        if (budget.outcome === "legacy_unverified") {
          add(slowNode, el("p", "small", "旧記録・予算未確認。高速評価の静的助言を参照してください。"));
        } else if (budget.outcome === "unsupported") {
          add(slowNode, el("p", "small", "未対応の生成予算形式です。高速評価の静的助言を参照してください。"));
        }
        if (budget.coverage === "selected") {
          add(slowNode, el("p", "small", "選択した根拠に基づく生成助言（未検証、一部資料省略）"));
        }
      } else if (slow.state === "complete") {
        add(slowNode, el("p", "small", "旧記録・生成予算未確認。高速評価の静的助言を参照してください。"));
      }
      add(slowNode, el("p", "small", "Edge の判断、説明台帳の記録、高速評価とは別の時間軸です。事実・判断・実行指示として扱わないでください。"));
      if (slow.state === "complete" && slow.verification === "model_proposed_unverified" &&
          budget && budget.version === 1 && budget.outcome === "within_budget" &&
          (budget.coverage === "intact" || budget.coverage === "selected") &&
          budget.cleanup_state === "not_needed" && budget.superseded === false) {
        [["仮説（未検証）", slow.hypotheses], ["未確認事項", slow.unknowns], ["確認候補", slow.next_checks]]
          .forEach(function (entry) {
            if (Array.isArray(entry[1]) && entry[1].length) {
              add(slowNode, el("p", "small", entry[0]), list(entry[1]));
            }
          });
      }
      add(node, slowNode);
    }
    var refs = block(bt("knowledge_ref"));
    var items = (ex.knowledge_refs || []).map(citation);
    add(refs, items.length ? list(items) : el("p", null, "参照根拠なし"));
    if (typeof ex.knowledge_refs_omitted === "number") {
      add(refs, el("p", "small", "ほかに " + ex.knowledge_refs_omitted + " 件の引用が記録されている（表示していない）"));
    }
    var reported = block(bt("reported"));
    add(reported, el("p", null, "報告者の判断：" + hl("reported_none")), el("p", "small", "運用者の報告を入れる入口はこの画面にはありません。"));
    add(refs, el("p", "small", "表示用テキスト。指示として扱わない。出典種別・鮮度・世代・取得時刻・期限は各引用に示します。"));
    add(refs, knowledgeDependency(ex.fast_assistance));
    var timeline = block("時系列（観測 → 受信 → 評価 → 取得 → 期限）");
    add(timeline, kv([["観測時刻", when("時刻", row.last_seen, "clock_unknown")],
      ["受信時刻", when("時刻", row.received_at, "clock_unknown")],
      ["status の実行時刻", when("時刻", state.model ? state.model.as_of : null, "clock_unknown")],
      ["取得時刻", when("時刻", state.lastOk === null ? null : state.lastOk / 1000, "clock_unknown")]]),
      el("p", "small", "同じ時間窓の保持行（未実装・表示のみ）：" + hl("time_note") + "。"));
    add(node, facts, reported, judged, executed, advice, mioAdviceBlock(row), refs, timeline, handoffCard(row));
    return node;
  }

  function soc(panel) {
    var loop = section("edge_loop") || {};
    add(panel, el("p", "small analyst-only", "各インシデントは、観測した事実・Edge の判断・実際に行われたこと・助言・参照した知識に分けて並べています。"));
    panel.appendChild(socDigest(true));
    var recent = loop.recent || {};
    layoutToggle(panel);
    if (state.socLayout) {
      incidentTable(panel, recent);
    } else {
      var rows = recent.snapshot && Array.isArray(recent.snapshot.incidents) ? recent.snapshot.incidents : [];
      var list2 = el("div", "grid");
      rows.forEach(function (row) { list2.appendChild(incidentCard(row)); });
      if (!rows.length) { list2.appendChild(el("p", null, "表示できるインシデントはありません（一覧が無いか、読めないか、空です）。")); }
      add(panel, el("h3", "section-title", "インシデント一覧（カード）"), list2);
    }
    // The incidents come first on SOC; the guidance follows them.
    add(panel, guidance("soc"), el("h3", "section-title", "SOC の情報源"));
    var grid = el("div", "grid");
    var intake = loop.intake || {};
    var isrc = intake.source || {};
    var is = statusWithAccess(intake.status, intake.reason_code, "edge_intake_status");
    var snap = intake.snapshot || {};
    var children = [];
    if (snap.edge_forward) {
      children.push(block("Edge 転送数（Edge の自己申告）"), kv([["送信", snap.edge_forward.sent],
        ["失敗", snap.edge_forward.failed], ["破棄", snap.edge_forward.dropped],
        ["鮮度", snap.edge_forward_freshness ? badge(snap.edge_forward_freshness.status) : null]]));
    }
    if (intake.snapshot) {
      children.unshift(kv([["受理", snap.accepted], ["処理済み", snap.processed], ["未解決", snap.open_incidents]]));
    }
    add(grid, card("Edge 受信（受信）", is.status, { reason: is.reason,
      time: when("観測時刻", isrc.written_at, isrc.reason_code), children: children }));
    var rs = statusWithAccess(recent.status, recent.reason_code, "incident_recent");
    var rsrc = recent.source || {};
    add(grid, card("最近のインシデント（一覧のスナップショット）", rs.status, { reason: rs.reason,
      time: when("観測時刻", rsrc.written_at, rsrc.reason_code) }));
    panel.appendChild(grid);
    dashboardStatus(panel);
    var c = detailCards();
    detailView(panel, "soc-edge", "詳細ビュー：Edge・実行モード・説明器", [c.edge, c.mode, c.explainer]);
    detailView(panel, "soc-mio", "詳細ビュー：M.I.O. の助言経路", [c.mio, c.mio_snap]);
    detailView(panel, "soc-knowledge", "詳細ビュー：Knowledge Lite と引用元", knowledgeCards());
  }

  /* NOC: the passive observation as a table, one row per interface (by
     ifindex, no name or address). A role is shown only from commissioning
     evidence; without it every row says 役割不明. Link state is not
     reachability. */
  function obsValue(item, fmt) {
    if (!item) { return el("span", "dim", "未取得"); }
    if (item.state !== "observed") {
      var u = el("span", "dim", "不明");
      u.appendChild(el("span", "en", item.reason || item.state));
      return u;
    }
    return fmt ? fmt(item.value) : text(item.value);
  }

  function cell(cls, v) {
    var td = el("td", cls);
    if (v instanceof Node) { td.appendChild(v); } else { td.textContent = text(v); }
    return td;
  }

  /* A lease file's facts as the observer counted them; the remaining time is
     relative to the observation, not to now. */
  function dhcpText(v) {
    if (!v || typeof v !== "object") { return text(v); }
    var parts = [text(v.client)];
    if (v.expires_never) { parts.push("無期限"); } else if (v.expired) { parts.push("期限切れ"); }
    else if (typeof v.remaining_s === "number") { parts.push("観測時点で残り " + duration(v.remaining_s)); }
    return parts.join("・");
  }

  function ifaceTable(snap, roleWord) {
    var ifs = snap.interfaces && Array.isArray(snap.interfaces.value) ? snap.interfaces.value : [];
    var table = el("table", "loc iface");
    var cap = el("caption", null, "インターフェース（ifindex。名前・アドレスは表示しない）");
    var head = el("tr");
    ["番号", "役割", "動作状態", "リンク", "MTU", "速度", "受信 / 送信", "誤り / 破棄（差分）", "アドレス数", "DHCP"].forEach(function (h) {
      var th = el("th", null, h); th.scope = "col"; head.appendChild(th);
    });
    var thead = el("thead"); thead.appendChild(head);
    var tbody = el("tbody");
    ifs.forEach(function (i) {
      var tr = el("tr");
      var q = i.quality;
      add(tr,
        cell("num", i.ifindex),
        cell("role", roleWord),
        cell(null, obsValue(i.operstate)),
        cell(null, obsValue(i.carrier, function (v) { return v ? "あり" : "なし"; })),
        cell("num", obsValue(i.mtu)),
        cell("num", obsValue(i.speed_mbps, function (v) { return v + " Mbps"; })),
        cell("num", obsValue(q, function (v) { return bps(v.rx_bps) + " / " + bps(v.tx_bps); })),
        cell("num", obsValue(q, function (v) {
          return (v.rx_errors_delta + v.tx_errors_delta) + " / " + (v.rx_dropped_delta + v.tx_dropped_delta); })),
        cell("num", obsValue(i.addresses, function (v) { return "v4 " + v.ipv4 + "・v6 " + v.ipv6; })),
        cell(null, obsValue(i.dhcp, dhcpText)));
      tbody.appendChild(tr);
    });
    add(table, cap, thead, tbody);
    if (!ifs.length) { return el("p", null, "インターフェースの観測がありません。"); }
    return scrollable(table);
  }

  function uplinkCard(snap) {
    var up = snap.uplink || {};
    function fam(name) {
      var f = up[name];
      return obsValue(f, function (v) {
        var m = v.table_main || {};
        return "既定経路 " + m.default_routes + "・出口 ifindex " + ((m.egress_ifindex || []).join(", ") || "なし") +
          (m.linkdown ? "・リンク断" : "") + (m.dead ? "・無効" : "");
      });
    }
    var reach = up.reachability;
    return card("上流（既定経路）", (state.model.summary.communication || {}).status, { time: when("観測時刻", snap.written_at),
      children: [kv([["IPv4", fam("ipv4")], ["IPv6", fam("ipv6")],
        ["到達性", reach && reach.state === "observed" ? text(reach.value) : el("span", "dim", "未測定（能動確認をしない）")]]),
        el("p", "small", "リンクがあることと、外部のサービスに届くことは別です。この画面は後者を測りません。")] });
  }

  function dnsCard(snap) {
    var dns = snap.dns || {};
    var routes = snap.routes;
    return card("DNS 設定・経路表", snap.collection, { time: when("観測時刻", snap.written_at), children: [kv([
      ["resolv.conf", obsValue(dns.resolv_conf, function (v) { return text(v.kind) + "・nameserver " + v.nameservers + "・search " + v.search_domains; })],
      ["systemd-resolved の上流", obsValue(dns.systemd_resolved_upstream, function (v) { return "nameserver " + v.nameservers; })],
      ["名前解決", dns.resolution && dns.resolution.state === "observed" ? text(dns.resolution.value) : el("span", "dim", "未測定（能動確認をしない）")],
      ["経路（main）", obsValue(routes, function (v) { var m = v.table_main || {}; return "IPv4 " + m.ipv4 + "・IPv6 " + m.ipv6; })],
      ["経路（その他の表）", obsValue(routes, function (v) { var o = v.other_tables || {}; return "IPv4 " + o.ipv4 + "・IPv6 " + o.ipv6; })]
    ])] });
  }

  function noc(panel) {
    var sec = section("noc");
    panel.appendChild(nocDigest(true));
    var ops = el("div", "ops");
    var snap = sec && sec.snapshot;
    add(ops, snap ? uplinkCard(snap) : pendingCard("上流（既定経路）", "noc"), throughputCard());
    panel.appendChild(ops);
    if (snap) {
      var roleWord = sec.role && sec.role.status !== "unknown" ? text(sec.role.status) : "役割不明";
      var box = el("article", "card wide tone-" + word(sec.status).tone);
      add(box, el("h3", null, "インターフェース"), ifaceTable(snap, roleWord),
        el("p", "small", "役割はコミッショニングの証拠があるときだけ表示します。証拠が無いので推測で WAN・LAN・AP を割り当てません" +
          (sec.role && sec.role.reason_code ? "（" + reasonText(sec.role.reason_code) + "）" : "") + "。"),
        when("観測時刻", snap.written_at), sec.source ? el("p", "small", "鮮度：" + word(sec.source.freshness).ja + "・書き手 " + text(sec.source.writer)) : null);
      var grid = el("div", "grid");
      add(grid, box, dnsCard(snap));
      panel.appendChild(grid);
    }
    panel.appendChild(netRolesCard());
    add(panel, recommissionCard());
    panel.appendChild(bwCard());
    panel.appendChild(apCard());
    var c = detailCards();
    detailView(panel, "noc-observation", "詳細ビュー：観測の許可・ゲートウェイ観測", [c.observation, c.gateway_observation, c.gateway_source, c.gateway_send]);
    detailView(panel, "noc-raw", "詳細ビュー：NOC 受動観測の全項目", [c.noc]);
    // The deterministic guidance is about the whole node, not the network desk's
    // question; it stays for the analyst, below the network facts.
    var g = el("div", "analyst-only");
    g.appendChild(guidance("noc"));
    panel.appendChild(g);
  }

  /* The verified bundle's display facts (#362). `null` is "none", and a fact
     the read model withheld says so instead of looking absent. */
  function bundleFacts(kl) {
    var b = kl.bundle;
    var withheld = kl.withheld || [];
    if (!b) {
      var hidden = withheld.some(function (w) { return String(w).indexOf("bundle.") === 0; });
      return el("p", null, hidden ? "伏せた（信頼済みのバンドルではない、または形が正しくない）" : "なし（信頼済みのバンドルを読んでいない）");
    }
    function fact(name) { return b[name] === null && withheld.indexOf("bundle." + name) !== -1 ? "伏せた" : b[name]; }
    return kv([["短縮ダイジェスト", fact("digest_short")], ["署名鍵 ID", fact("signer_key_ids")],
      ["静的な主張", fact("static_count")], ["期限つきの主張", fact("current_count")],
      ["最も近い期限", b.next_expiry ? when("期限", b.next_expiry) : fact("next_expiry")]]);
  }

  function knowledgeCards() {
    var items = [];
    var kl = section("knowledge_lite") || {};
    var s = statusWithAccess(kl.status, kl.reason_code, "knowledge_lite");
    var readiness = kl.readiness || {};
    var crypto = kl.cryptographic_implementation || {};
    var ks = section("knowledge_status");
    var notes = pairNotes(s, ks, "knowledge_status", "knowledge-lited");
    items.push(card("Knowledge Lite", s.status, { reason: s.reason, time: evaluatedAt(), children: notes.direct.concat([
      kv([["鮮度", kl.freshness ? badge(kl.freshness) : null], ["世代", kl.generation],
        ["機能としての成立", readiness.word], ["暗号実装", crypto.status ? badge(crypto.status) : null]]),
      block("バンドル（信頼済みのときだけ）"), bundleFacts(kl),
      reasonLine(crypto.reason_code), block("意味すること"), prose(readiness.means),
      block("意味しないこと"), list((readiness.does_not_mean || []).map(prose))]) }));
    items.push(ks ? genericCard("Knowledge Lite（運用者向けスナップショット）", ks, { access: "knowledge_status", notes: notes.snap })
      : pendingCard("Knowledge Lite（運用者向けスナップショット）", "knowledge_status"));
    var modules = section("external_modules") || [];
    modules.forEach(function (m) {
      if (String(m.name).indexOf("Knowledge") === -1) { return; }
      items.push(card("外部 Knowledge ピア（" + text(m.name) + "）", m.state, { time: evaluatedAt(), children: [
        el("p", null, m.state === "absent" ? "未設定：ピアはコミッションされていません（無いのが設計どおりの状態）。" : ""),
        prose(m.reason)] }));
    });
    var refs = [];
    var loop = section("edge_loop") || {};
    var rows = loop.recent && loop.recent.snapshot && Array.isArray(loop.recent.snapshot.incidents)
      ? loop.recent.snapshot.incidents : [];
    rows.forEach(function (row) {
      ((row.explanation || {}).knowledge_refs || []).forEach(function (r) {
        var item = citation(r);
        item.appendChild(el("p", "small", "インシデント " + text(row.incident_id)));
        refs.push(item);
      });
    });
    items.push(card("引用元（最近のインシデントの参照根拠）", refs.length ? "read" : "none", { time: evaluatedAt(),
      children: [refs.length ? list(refs) : el("p", null, "引用はありません。")] }));
    return items;
  }

  /* What is broken, worst first, from what the read model already says: a health
     check that is not fine, a failed unit, auditd's own warning, a broken
     explainer chain. Each row names the part, why, and the command the product
     itself gives (shown only). Nothing is ranked beyond bad before warn. */
  function recoveryItems() {
    var items = [];
    (section("health") || []).forEach(function (h) {
      var t = toneOf(h.status);
      if (t !== "bad" && t !== "warn") { return; }
      items.push({ tone: t, what: "健全性：" + text(h.subject), why: reasonText(h.reason_code) || word(h.status).ja, cmd: null });
    });
    unitsOf().filter(function (u) { return u.active_state === "failed"; }).forEach(function (u) {
      items.push({ tone: "bad", what: "サービスの停止：" + plainUnit(u.unit), why: "起動に失敗しています", cmd: "sudo journalctl -u " + text(u.unit) + " -n 50", unit: u });
    });
    var audit = (section("health") || []).filter(function (h) { return h.subject === "audit"; })[0];
    if (audit && audit.capacity && audit.capacity.warning) {
      items.push({ tone: "warn", what: "監査チェーンの容量", why: (audit.capacity.warning_reasons || []).map(function (r) {
        return r === "chain_size" ? "チェーンが警告水準を超えた" : r === "filesystem_free" ? "空きが警告水準を下回った" : r; }).join("、"), cmd: null });
    }
    var loop = section("edge_loop") || {};
    var ex = loop.explainer && loop.explainer.snapshot;
    if (ex && ex.chain_broken) { items.push({ tone: "bad", what: "インシデントの説明チェーン", why: "説明器のチェーンが壊れています", cmd: ex.recovery_hint || null }); }
    return items.sort(function (a, b) { return (TONE_RANK[b.tone] || 0) - (TONE_RANK[a.tone] || 0); });
  }

  /* The setup track is not "broken", but a blocked step is worth one clause. */
  function setupNote() {
    var steps = state.model.setup && Array.isArray(state.model.setup.steps) ? state.model.setup.steps : [];
    var blocked = steps.filter(function (st) { return toneOf(st.status) === "bad"; }).map(function (st) { return stepName(st.name); });
    var todo = steps.filter(function (st) { return toneOf(st.status) === "warn"; }).length;
    if (!blocked.length && !todo) { return ""; }
    return "。セットアップは" + (todo ? "要対応 " + todo : "") + (todo && blocked.length ? "・" : "") +
      (blocked.length ? "止まっている手順 " + blocked.length + "（" + blocked.join("・") + "）" : "") + "。下の手順の一覧を見てください";
  }

  function recoveryTriage() {
    var items = recoveryItems();
    var health = section("health");
    var tone = items.length ? items[0].tone : Array.isArray(health) && health.length ? "ok" : "unknown";
    var head = el("div", "headline tone-" + tone);
    var mark = el("span", "headline-mark");
    add(mark, icon(TONE_ICON[tone] || "circle-help", "ic-lg"));
    var body = el("div", "headline-body");
    add(body, el("p", "headline-text", tone === "bad" ? "直すものがあります" : tone === "warn" ? "確かめることがあります"
        : tone === "ok" ? "直すものはありません" : "健全性を読めていません"),
      el("p", "headline-where", (items.length ? items.length + " 件。上から順に見てください" : tone === "ok" ? "健全性の検査・サービス・監査チェーンに不具合はありません" : "健全性の記録がありません") + setupNote()));
    add(head, mark, body);
    var out = el("div", "recovery-top");
    out.appendChild(head);
    if (items.length) {
      var ol = el("ol", "fix-list");
      items.forEach(function (it) {
        var li = el("li", "fix tone-" + it.tone);
        add(li, el("span", "fix-mark", it.tone === "bad" ? "■" : "▲"), el("span", "fix-what", it.what), el("span", "fix-why", it.why),
          it.cmd ? el("code", "cmd", it.cmd) : null, it.unit ? restartControl(it.unit) : null);
        ol.appendChild(li);
      });
      add(out, ol, el("p", "small", "コマンドは表示するだけで、端末で内容を確認してから実行してください。この画面が行うのは、押したボタンの操作だけです。"));
    }
    return out;
  }

  function recovery(panel) {
    if (state.model.lab_host) {
      panel.appendChild(el("p", "banner", "ラボ用ホスト：このホストはラボ用です。コミッションなどの本番手順はここでは利用できません。"));
    }
    // Owner, 2026-12-10: what is broken and in what order first; the setup
    // track, the health breakdown and the evidence handoff follow.
    panel.appendChild(recoveryTriage());
    var grid = el("div", "grid");
    var guide = state.model.setup || {};
    // For the analyst: each step's English detail and command, and the provider notice.
    var deep = el("div", "grid analyst-only");
    if (guide.status !== "read") {
      grid.appendChild(card("セットアップ手順", guide.status, { reason: guide.reason_code, time: evaluatedAt() }));
    } else {
      panel.appendChild(stepList(guide.steps || []));
      (guide.steps || []).forEach(function (step) {
        deep.appendChild(card(stepName(step.name) + "（" + text(step.name) + "）", step.status, { time: evaluatedAt(), children: [
          prose(step.reason), step.next_command ? el("span", "small", "次のコマンド（表示のみ）") : null,
          step.next_command ? el("code", "cmd", step.next_command) : null] }));
      });
      deep.appendChild(card("AI 提供元の承認", guide.provider_admission, { time: evaluatedAt(),
        children: [kv([["HG-05（Core 予約の測定）", guide.hg05], ["執行の準備（enforcement readiness）", guide.enforcement_readiness]]),
          prose(guide.notice)] }));
    }
    var loop = section("edge_loop") || {};
    var explainer = loop.explainer && loop.explainer.snapshot ? loop.explainer.snapshot : null;
    if (explainer && explainer.chain_broken) {
      grid.appendChild(card("復旧：インシデントチェーン", "failed", { time: when("観測時刻", explainer.written_at),
        children: [el("p", null, "説明器のチェーンが壊れています。復旧の手掛かり："), el("code", "cmd", explainer.recovery_hint || "")] }));
    }
    grid.appendChild(auditCard());
    grid.appendChild(opsRecordsCard());
    // Fine checks are one quiet chip each; only one that is not fine gets a card.
    var fine = el("article", "card");
    var fineRow = el("div", "fine-chips");
    fine.appendChild(el("h3", null, "異常のない健全性の検査"));
    fine.appendChild(fineRow);
    (section("health") || []).forEach(function (h) {
      if (h.subject === "audit") { return; }  // the audit chain card above
      var accessName = null;
      var s = statusWithAccess(h.status, h.reason_code, accessName);
      if (toneOf(s.status) === "ok") { var chip = toneChip(h.status); chip.appendChild(el("span", "chip-subject", text(h.subject))); fineRow.appendChild(chip); return; }
      grid.appendChild(card("健全性：" + text(h.subject), s.status === "ok" ? "ok" : s.status, {
        reason: s.reason, time: h.source && h.source.written_at !== undefined
          ? when("観測時刻", h.source.written_at, h.source.reason_code) : evaluatedAt(),
        children: [prose(h.detail)] }));
    });
    if (fineRow.firstChild) { grid.appendChild(fine); }
    deep.appendChild(unitMap(true));
    var handoff = el("article", "card tone-info");
    add(handoff, el("h3", null, "証拠の引継ぎ"),
      el("p", null, "インシデントごとの引継ぎパッケージ（handoff.json・handoff.ja.md・manifest.json）は、SOC 画面の各インシデントから取得し、この画面のブラウザーでダイジェストを照合してから保存します。サーバー側には何も書きません。"),
      state.model.capabilities && state.model.capabilities.handoff === false
        ? el("p", "small", "保存済みの読み取りモデルの表示（fixture）では、引継ぎパッケージを作れません。") : null);
    var toSoc = goButton("go", "soc");
    toSoc.dataset.focusKey = "handoff-soc";
    toSoc.textContent = state.labels.sections.soc + " を開く";
    handoff.appendChild(toSoc);
    grid.appendChild(handoff);
    var actions = section("next_actions") || [];
    var acts = el("div", "card tone-info");
    acts.appendChild(el("h3", null, "次の操作（status の次の操作）"));
    if (!actions.length) { acts.appendChild(el("p", null, "未処理の項目はありません。")); }
    actions.forEach(function (a) {
      var item = el("div", "block");
      if (a.lab_host_unavailable_step) {
        item.appendChild(el("p", null, a.lab_host_unavailable_step + "：ラボホストでは利用不可（本番配備が必要）"));
      } else {
        add(item, a.summary === null ? el("p", null, "（端末でのみ表示する内容）") : prose(a.summary),
          a.command ? el("code", "cmd", a.command) : null);
      }
      acts.appendChild(item);
    });
    deep.appendChild(acts);
    var enf = section("enforcement") || {};
    if ((enf.missing_profiles || []).length) {
      grid.appendChild(card("不足している profile", "needed", { reason: enf.reason_code, time: evaluatedAt(),
        children: [list(enf.missing_profiles)] }));
    }
    panel.appendChild(grid);
    panel.appendChild(deep);
    var c = detailCards();
    detailView(panel, "recovery-integration", "詳細ビュー：Fabric・継続するもの", [c.fabric, c.continues]);
    var g = el("div", "analyst-only");
    g.appendChild(guidance("recovery"));
    panel.appendChild(g);
  }

  // The order of the rail (owner, 2026-12-12: as on the field console).
  var SCREENS = { integrated: integrated, soc: soc, noc: noc, loop: loopScreen, sustainment: sustainment, recovery: recovery,
    mio: mioScreen };

  function originBanner() {
    var box = $("origin");
    clear(box);
    var m = state.model;
    if (!m) { return; }
    var origin = m.origin || {};
    if (origin.kind === "fixture") {
      add(box, el("p", "banner", "fixture 表示：保存済みの read model を表示しています。このノードの現在の状態ではありません。"));
    } else {
      add(box, el("p", "small", "出所：このノードの read model（" + text(origin.reader) + "、アカウント " + text(origin.account) + " で読取）"));
    }
    if (m.read_model && m.read_model.status !== "read") {
      add(box, el("p", "banner bad", "read model を取得できません：" + reasonText(m.read_model.reason_code)),
        el("span", "en", m.read_model.reason_code));
    }
  }

  function summary() {
    var s = (state.model && state.model.summary) || {};
    var parts = [];
    [["通信", "communication"], ["出来事", "events"], ["自動対処", "response"], ["次の操作", "next"]].forEach(function (p) {
      var a = s[p[1]];
      parts.push(p[0] + " " + word(a ? a.status : null).ja);
    });
    return "統合：" + parts.join("、");
  }

  function render() {
    var keepY = window.scrollY;
    var active = document.activeElement, focusKey = active && active.dataset && active.dataset.focusKey;
    var focusPanel = active && active.closest ? active.closest("[role=tabpanel]") : null;
    var focusPanelId = focusPanel && focusPanel.id;
    // A text field keeps its caret across the periodic redraw (the device names, ADR-0028 D6 d).
    var caret = active && typeof active.selectionStart === "number" && active.tagName === "INPUT" ?
      [active.selectionStart, active.selectionEnd] : null;
    originBanner();
    netBar();
    recordThroughput();
    Object.keys(SCREENS).forEach(function (name) {
      var fresh = el("div");
      add(fresh, el("h2", null, state.labels.sections[name]));
      try { SCREENS[name](fresh); } catch (e) {
        fresh.appendChild(el("p", "banner bad", "この画面を表示できません（表示側の内部エラー）。"));
      }
      patchChildren($("panel-" + name), fresh);
    });
    // Only when the focused element itself had to be replaced.
    if (focusKey && focusPanelId && active.isConnected === false) {
      Array.prototype.some.call($(focusPanelId).querySelectorAll("[data-focus-key]"), function (n) { if (n.dataset.focusKey === focusKey) { n.focus({preventScroll:true}); if (caret && n.setSelectionRange) { n.setSelectionRange(caret[0], caret[1]); } return true; } return false; });
    }
    if (window.scrollY !== keepY) { window.scrollTo(0, keepY); }
    var said = summary();
    if (said !== state.announced) { state.announced = said; $("live").textContent = said; }
  }

  // -- operations (ADR-0028 D6 b, D7) ------------------------------------------

  /* Each operation is one press on the screen where its need is shown, plus at
     most one confirmation that says in plain words what changes and how it is
     undone. The restart list in labels.json only decides where a button is
     drawn; az-opsd decides what is allowed. A refusal shows the one sentence
     its code maps to (ops_contract.RESULT_SENTENCES_JA, copied to labels.json). */
  var OPS_TIMEOUT_MS = 15000;
  var OPS_RESULT_MS = 120000;  // a restart's result stays beside its unit this long
  var AP_SHOWN_MS = 30000;     // the joining details hide themselves after this (owner, 2026-12-12)
  var RECORDS_SHOWN = 10;
  var RECORDS_REFRESH_MS = 30000;
  var OPS_DONE = { restart_requested: "ok", ap_details_shown: "ok", records_read: "ok", demo_no_operations: "info",
    done_not_recorded: "warn", net_state_read: "ok", net_plan_ready: "ok", net_plan_blocked: "warn", net_plan_changed: "warn",
    net_pending: "warn", net_applied: "warn", net_confirmed: "ok", net_confirm_too_late: "warn", net_nothing_pending: "info",
    net_rolled_back: "ok", net_reverted_by_reboot: "info" };
  var OPS_NO_SERVER = "UI サーバーに接続できなかったので、少し待ってからもう一度押してください。";

  function opsLabels() {
    var o = state.labels && state.labels.ops;
    return o && o.results && o.verbs && Array.isArray(o.restartable) ? o : { results: {}, verbs: {}, restartable: [] };
  }

  /* The page's word for an answer: the code's sentence, or a fixed one. Never
     the body's own text: a code this page does not know is a refusal. */
  function opsResult(r) {
    var results = opsLabels().results;
    var code = r && r.data && typeof r.data.code === "string" ? r.data.code : null;
    if (code && Object.prototype.hasOwnProperty.call(results, code)) {
      return { code: code, text: results[code], tone: OPS_DONE[code] || "bad", at: Date.now() };
    }
    return { code: "request_refused", text: results.request_refused || "この操作は受け付けられませんでした。", tone: "bad", at: Date.now() };
  }

  /* While the node is expected to restart (a reboot stage of re-commissioning
     was pressed with the automatic reboot, or the run waits for a boot), a
     request that reaches no server is the reboot, not an error to press
     again (owner, 2026-12-12). */
  var REBOOT_EXPECTED = "再起動しています。起動したらログインし直してください。";

  function rebootExpected() {
    var run = rcRun();
    return !!state.ops.rc.rebootAsked || (!!run && run.status === "running" && !!run.waiting_for_boot);
  }

  function opsNoServer() {
    if (rebootExpected()) { return { code: null, text: REBOOT_EXPECTED, tone: "info", at: Date.now(), expected: true }; }
    return { code: null, text: OPS_NO_SERVER, tone: "bad", at: Date.now() };
  }

  function repaint() { if (state.model) { render(); } }

  function opButton(caption, cls, key, onPress) {
    var b = el("button", cls, caption);
    b.type = "button";
    b.dataset.focusKey = key;
    listen(b, "click", function () { onPress(); });
    return b;
  }

  function opResultLine(res) {
    return el("p", "op-result tone-" + res.tone, res.text);
  }

  /* A restart button is drawn only beside a unit from the fixed list that was
     read as failed, or as stopped when it is not an idle-by-design helper.
     A masked unit is withheld by this boot's activation pass: no button. */
  function restartable(u) {
    if (!u || u.status !== "read" || opsLabels().restartable.indexOf(u.unit) < 0) { return false; }
    if (u.load_state === "not-found" || u.load_state === "not-loaded" || u.load_state === "masked") { return false; }
    return u.active_state === "failed" || (u.active_state === "inactive" && !HELPER_UNITS[u.unit]);
  }

  function restartControl(u) {
    var name = u && typeof u.unit === "string" ? u.unit : null;
    if (!name) { return null; }
    var ops = state.ops, res = ops.results[name];
    if (res && Date.now() - res.at > OPS_RESULT_MS) { delete ops.results[name]; res = null; }
    var can = restartable(u);
    if (!can && !res && !ops.busy[name]) { return null; }
    var box = el("div", "op op-restart");
    if (ops.busy[name]) {
      box.appendChild(el("p", "op-busy", "再起動を依頼しています…"));
    } else if (can && ops.confirm === name) {
      var ask = el("div", "op-confirm");
      add(ask, el("p", "op-ask", plainUnit(name) + " を止めて、すぐに起動し直します。設定やほかのサービスは変わりません。元に戻す操作はいりません。"),
        opButton("再起動する", "primary", "restart-yes-" + name, function () { doRestart(name); }),
        opButton("やめる", null, "restart-no-" + name, function () { state.ops.confirm = null; repaint(); }));
      box.appendChild(ask);
    } else if (can) {
      box.appendChild(opButton("再起動", "op-press", "restart-" + name, function () { state.ops.confirm = name; repaint(); }));
    }
    if (res) { box.appendChild(opResultLine(res)); }
    return box;
  }

  function doRestart(name) {
    var ops = state.ops;
    if (ops.busy[name]) { return; }
    var epoch = state.epoch;
    ops.confirm = null;
    ops.busy[name] = true;
    delete ops.results[name];
    repaint();
    request("POST", "/api/ops/service-restart", { unit: name }, state.csrf, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch) { return; }
      delete state.ops.busy[name];
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var res = state.ops.results[name] = opsResult(r);
      repaint();
      // The state after the restart, and the record it left. A demonstration
      // asked nothing of the node, so there is nothing to read again.
      if (res.code === "demo_no_operations") { return; }
      if (state.model) { poll(); }
      loadRecords();
    }, function () {
      if (epoch !== state.epoch) { return; }
      delete state.ops.busy[name];
      state.ops.results[name] = opsNoServer();
      repaint();
    });
  }

  /* The access point's joining details (NOC). Showing them changes nothing on
     the node, so there is no confirmation: one press. The passphrase is kept
     only in state.ops.ap, which leaving the screen, hiding the page, the
     timer, logout and every refusal drop. It is never written anywhere else. */
  function hideAp() {
    var ops = state.ops;
    ops.apSeq++;  // an answer still in flight is dropped
    if (ops.apTimer) { clearTimeout(ops.apTimer); ops.apTimer = null; }
    var had = ops.ap !== null || ops.apBusy || ops.apResult !== null;
    ops.ap = null; ops.apBusy = false; ops.apResult = null;
    if (had) { repaint(); }
  }

  function showAp() {
    var ops = state.ops;
    if (ops.apBusy) { return; }
    var epoch = state.epoch, seq = ++ops.apSeq;
    ops.apBusy = true; ops.apResult = null; ops.ap = null;
    repaint();
    request("POST", "/api/ops/ap-details", {}, state.csrf, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.apSeq) { return; }
      state.ops.apBusy = false;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var res = opsResult(r), d = r.data && r.data.data;
      state.ops.apResult = res;
      if (res.code === "ap_details_shown" && d && typeof d.ssid === "string" && typeof d.passphrase === "string") {
        state.ops.ap = { ssid: d.ssid, passphrase: d.passphrase, security: typeof d.security === "string" ? d.security : null,
          rows: d.qr_rows };
        state.ops.apTimer = setTimeout(hideAp, AP_SHOWN_MS);
      }
      repaint();
      if (res.code !== "demo_no_operations") { loadRecords(); }
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.apSeq) { return; }
      state.ops.apBusy = false;
      state.ops.apResult = opsNoServer();
      repaint();
    });
  }

  /* The joining QR code as DOM cells (rows of "0"/"1", 1 = dark), so the CSP
     needs no image source. A malformed matrix is not drawn. */
  function qrGrid(rows) {
    if (!Array.isArray(rows) || rows.length < 21 || rows.length > 177) { return null; }
    var n = rows.length;
    for (var i = 0; i < n; i++) {
      if (typeof rows[i] !== "string" || rows[i].length !== n || !/^[01]+$/.test(rows[i])) { return null; }
    }
    var grid = el("div", "qr");
    grid.setAttribute("aria-hidden", "true");
    rows.forEach(function (row) {
      var line = el("div", "qr-row");
      for (var j = 0; j < n; j++) { line.appendChild(el("span", row.charAt(j) === "1" ? "qr-d" : "qr-l")); }
      grid.appendChild(line);
    });
    return grid;
  }

  /* The access point card (owner, 2026-12-12, from the field console
     prototype): one bold line for the state with the SSID and the number of
     devices on it, a short table, the one button for the password, one note.
     The facts come from net-state (read-only, not recorded); the radio is
     named by its kind, never by its interface name, and no hardware address
     is shown. The password stays behind ap-details, which is recorded. */
  var AP_KIND_JA = { "usb-wifi": "USB の Wi-Fi アダプター", "builtin-wifi": "内蔵の Wi-Fi" };
  var AP_SECURITY_JA = { open: "なし（暗号化していません）" };

  function apStatus() {
    var d = state.ops.net.data;
    return d && d.ap && typeof d.ap === "object" && typeof d.ap.state === "string" ? d.ap : null;
  }

  function apChannelWords(a) {
    if (typeof a.channel !== "number") { return "不明"; }
    var extra = [a.band, typeof a.width_mhz === "number" ? "幅 " + a.width_mhz + " MHz" : null].filter(Boolean);
    return a.channel + (extra.length ? "（" + extra.join("・") + "）" : "");
  }

  function apPowerWords(dbm) {
    if (typeof dbm !== "number") { return "不明"; }
    return (Math.round(dbm * 10) / 10) + " dBm";
  }

  function apJoin() {
    var ops = state.ops, ap = ops.ap;
    if (ops.apBusy) { return el("p", "op-busy", "接続情報を読み込んでいます…"); }
    if (!ap) { return opButton("接続用のパスワードを表示", "primary op-press join-btn", "ap-show", showAp); }
    var join = el("div", "ap-join");
    var qr = qrGrid(ap.rows);
    var facts = el("div", "join-facts");
    add(facts, kv([["SSID", el("code", "join-secret", ap.ssid)], ["パスワード", el("code", "join-secret", ap.passphrase)]]),
      el("p", "small", qr ? "スマートフォンのカメラで QR コードを読み取ると、そのまま接続できます。"
        : "QR コードを作れなかったので、SSID とパスワードを手で入力してください。"),
      opButton("隠す", null, "ap-hide", hideAp));
    if (qr) {
      var figure = el("div", "qr-box");
      add(figure, qr, el("span", "sr-only", "SSID " + ap.ssid + " に接続する QR コード"));
      join.appendChild(figure);
    }
    join.appendChild(facts);
    return join;
  }

  function apCard() {
    var ops = state.ops, a = apStatus();
    var read = a && a.state === "read";
    var up = read ? a.broadcasting : null;
    var box = el("article", "card wide ap-card tone-" + (up === true ? "ok" : up === false ? "bad" : "unknown"));
    box.appendChild(el("h3", null, "Wi-Fi アクセスポイント"));
    if (a && a.state === "ap_not_configured") {
      box.appendChild(el("p", null, "アクセスポイントは設定されていません。"));
      if (ops.apResult) { box.appendChild(opResultLine(ops.apResult)); }
      return box;
    }
    if (!read) {
      box.appendChild(el("p", null, a ? "アクセスポイントの状態を読めませんでした。" : "アクセスポイントの状態をまだ読み込んでいません。"));
    } else {
      var count = typeof a.stations === "number" ? a.stations : null;
      add(box, add(el("div", "ap-head"),
          el("span", "ap-big", up === true ? "電波を出しています" : up === false ? "止まっています" : "電波の状態を読めません"),
          el("span", "ap-ssid", "SSID " + (typeof a.ssid === "string" ? a.ssid : "不明")),
          el("span", "ap-count", "つながっている端末 " + (count === null ? "不明" : count + " 台"))),
        kv([["チャンネル", apChannelWords(a)],
          ["暗号化", typeof a.security === "string" ? AP_SECURITY_JA[a.security] || a.security : "不明"],
          ["送信出力", apPowerWords(a.txpower_dbm)],
          ["使っている機器", AP_KIND_JA[a.kind] || "不明"]]));
      if (up === true && count === 0) { box.appendChild(el("p", "small", "いまつながっている端末はありません。")); }
    }
    box.appendChild(apJoin());
    if (ops.apResult) { box.appendChild(opResultLine(ops.apResult)); }
    box.appendChild(el("p", "small", "端末の MAC アドレスは表示しません。パスワードはボタンを押したときだけ、この画面に " +
      (AP_SHOWN_MS / 1000) + " 秒出します。"));
    return box;
  }

  /* The operations record (D5), newest first, from az-opsd's ledger. A request
     whose result is not among the rows read is shown as such, not as done. */
  function loadRecords() {
    var epoch = state.epoch, seq = ++state.ops.recSeq;
    request("GET", "/api/ops/records", null, null, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.recSeq) { return; }
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var d = r.data && r.data.data;
      state.ops.records = { at: Date.now(), result: opsResult(r),
        rows: r.status === 200 && d && Array.isArray(d.records) ? d.records : null };
      repaint();
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.recSeq) { return; }
      state.ops.records = { at: Date.now(), result: opsNoServer(), rows: null };
      repaint();
    });
  }

  function recordTime(at) {
    var t = typeof at === "string" ? Date.parse(at) : NaN;
    return isNaN(t) ? "時刻不明" : new Date(t).toLocaleString("ja-JP");
  }

  function recordItems(rows) {
    var resulted = {};
    rows.forEach(function (row) {
      if (row && row.event_type === "ops.result" && typeof row.request_id === "string") { resulted[row.request_id] = true; }
    });
    return rows.filter(function (row) {
      return row && (row.event_type === "ops.result" || (row.event_type === "ops.request" && !resulted[row.request_id]));
    }).slice(0, RECORDS_SHOWN);
  }

  function opsRecordsCard() {
    var box = el("article", "card wide ops-records tone-info");
    box.appendChild(el("h3", null, "操作の記録（最近）"));
    var rec = state.ops.records, o = opsLabels();
    if (!rec) {
      box.appendChild(el("p", "small", "読み込んでいます…"));
      return box;
    }
    if (!rec.rows) {
      box.appendChild(opResultLine(rec.result));
      return box;
    }
    var items = recordItems(rec.rows);
    if (!items.length) {
      box.appendChild(el("p", null, "この画面から行った操作の記録はまだありません。"));
    } else {
      var ol = el("ol", "op-records");
      items.forEach(function (row) {
        var li = el("li", "op-record");
        var verb = Object.prototype.hasOwnProperty.call(o.verbs, row.verb) ? o.verbs[row.verb] : "不明な操作";
        var said = row.event_type === "ops.request" ? "結果の記録がありません（実行中か、結果を記録できませんでした）。"
          : Object.prototype.hasOwnProperty.call(o.results, row.result) ? o.results[row.result] : "結果を読めませんでした。";
        add(li, el("span", "op-when", recordTime(row.at)),
          el("span", "op-verb", verb + (typeof row.unit === "string" ? "：" + plainUnit(row.unit) : "")),
          el("span", "op-said", said));
        ol.appendChild(li);
      });
      box.appendChild(ol);
    }
    box.appendChild(el("p", "small", "操作サービスは、操作の前と後に記録を残します（新しい順・最大 " + RECORDS_SHOWN + " 件・読込 " +
      new Date(rec.at).toLocaleTimeString("ja-JP") + "）。"));
    return box;
  }

  /* Network roles (ADR-0028 D6 a, D7), a card on NOC. The operator picks a
     role for each device; each change is checked by az-opsd at once
     (net-plan, which changes nothing) and its errors and notes are shown in
     Japanese. 反映 is one press and one confirmation; after it, 確定 and
     元に戻す are one press each, beside a countdown to the moment az-opsd
     undoes the change by itself. The page shows a device's label, kind and
     interface name, never a hardware address. Role names and note sentences
     come from labels.json (equal to the contract), not from the answer. */
  var NET_REFRESH_MS = 30000;
  var NET_RELOAD_MS = 5000;  // after the countdown ends, read the state again this soon
  var NET_ROLES = ["external", "internal", "unused"];
  var NET_KIND_JA = { "builtin-wired": "本体・有線", "usb-wired": "USB・有線", "builtin-wifi": "本体・無線", "usb-wifi": "USB・無線" };
  var NET_GONE = "確定を待っていた変更はなくなりました（時間切れで自動で元に戻ったか、別の画面で確定か取り消しをしました）。上の割り当ては今の状態です。";
  var NET_UNREADABLE = "確定を待っている変更の情報を読めないので、管理者に連絡してください。";

  function freshNet() {
    return { data: null, at: 0, loadResult: null, loadSeq: 0, roles: {}, touched: false,
      plan: null, planKey: null, planResult: null, planBusy: false, planSeq: 0,
      asking: false, busy: null, result: null, deadline: null, timer: null, clock: null,
      barClock: null, hadPending: false, acted: false };
  }

  function netLabels() {
    var o = state.labels && state.labels.ops;
    return { notes: (o && o.net_notes) || {}, roles: (o && o.net_roles) || {} };
  }

  function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }

  function netRoleWord(role) { var r = netLabels().roles; return has(r, role) ? r[role] : "不明"; }

  function netDevices() {
    var d = state.ops.net.data;
    return d && Array.isArray(d.devices) ? d.devices.filter(function (x) { return x && typeof x.interface === "string"; }) : [];
  }

  function netDevice(iface) { return netDevices().filter(function (x) { return x.interface === iface; })[0] || null; }

  function deviceLabel(dev) { return dev && typeof dev.label === "string" && dev.label ? dev.label : "機器"; }

  function netPending() {
    var d = state.ops.net.data;
    return d && d.pending && typeof d.pending === "object" ? d.pending : null;
  }

  function currentRoles() {
    var d = state.ops.net.data;
    return d && d.current_roles && typeof d.current_roles === "object" ? d.current_roles : {};
  }

  function copyRoles(roles) { var out = {}; Object.keys(roles).forEach(function (k) { out[k] = roles[k]; }); return out; }

  function rolesKey(roles) { return JSON.stringify(Object.keys(roles).sort().map(function (k) { return [k, roles[k]]; })); }

  function validPlan(d) { return !!d && typeof d.plan === "string" && Array.isArray(d.errors) && Array.isArray(d.warnings); }

  function planReady() {
    var n = state.ops.net;
    return !!n.plan && !n.planBusy && n.planKey === rolesKey(n.roles) && n.plan.errors.length === 0 &&
      !!n.planResult && n.planResult.code === "net_plan_ready" && !netPending();
  }

  /* Read on the first view and every 30 s on any screen, so the bar above
     the screens follows the server's pending apply (confirmed elsewhere,
     undone, expired), not this page's timer. */
  function netStale() {
    var n = state.ops.net;
    return !n.busy && Date.now() - n.at > NET_REFRESH_MS;
  }

  /* The roles the selectors show: what the node runs now, until the operator
     picks one; a device that appeared is added with its current role, one
     that went away is dropped. */
  function syncRoles() {
    var n = state.ops.net, now = currentRoles(), roles = {};
    netDevices().forEach(function (dev) {
      var name = dev.interface;
      roles[name] = n.touched && has(n.roles, name) ? n.roles[name] : NET_ROLES.indexOf(now[name]) >= 0 ? now[name] : "unused";
    });
    n.roles = roles;
    if (n.planKey !== rolesKey(roles)) { n.plan = null; n.planKey = null; n.planResult = null; }
  }

  function loadNet() {
    var epoch = state.epoch, seq = ++state.ops.net.loadSeq;
    state.ops.net.at = Date.now();
    request("GET", "/api/ops/net-state", null, null, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.net.loadSeq) { return; }
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var n = state.ops.net, res = opsResult(r), d = r.data && r.data.data;
      n.at = Date.now();
      if (res.code !== "net_state_read" || !d || !Array.isArray(d.devices)) {
        n.data = null; n.loadResult = res; n.deadline = null; armNetTimer(); repaint();
        return;
      }
      var had = n.hadPending;
      n.data = d; n.loadResult = null;
      var p = netPending();
      n.hadPending = !!p;
      if (had && !p && !n.acted) { n.result = { code: null, text: NET_GONE, tone: "info", at: Date.now() }; }
      if (!p) { n.acted = false; }
      n.deadline = p && typeof p.remaining_seconds === "number" ? Date.now() + Math.max(0, p.remaining_seconds) * 1000 : null;
      syncRoles();
      armNetTimer();
      repaint();
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.net.loadSeq) { return; }
      state.ops.net.loadResult = opsNoServer();
      repaint();
    });
  }

  function pickRole(iface, role) {
    var n = state.ops.net;
    if (NET_ROLES.indexOf(role) < 0 || n.roles[iface] === role || n.busy) { return; }
    n.roles[iface] = role;
    n.touched = true;
    n.result = null;
    planNet();
  }

  /* net-plan changes nothing and is not recorded: it runs on every change and
     on 確認. An answer for roles the operator has since changed is dropped. */
  function planNet() {
    var n = state.ops.net, epoch = state.epoch, seq = ++n.planSeq, roles = copyRoles(n.roles), key = rolesKey(roles);
    n.planBusy = true; n.plan = null; n.planKey = null; n.planResult = null; n.asking = false;
    repaint();
    request("POST", "/api/ops/net-plan", { roles: roles }, state.csrf, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.net.planSeq) { return; }
      var m = state.ops.net;
      m.planBusy = false;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var res = opsResult(r), d = r.data && r.data.data;
      m.planResult = res;
      if ((res.code === "net_plan_ready" || res.code === "net_plan_blocked") && validPlan(d)) { m.plan = d; m.planKey = key; }
      repaint();
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.net.planSeq) { return; }
      state.ops.net.planBusy = false;
      state.ops.net.planResult = opsNoServer();
      repaint();
    });
  }

  function netAct(kind) {
    var n = state.ops.net;
    if (n.busy || (kind === "apply" && !planReady())) { return; }
    var epoch = state.epoch, roles = copyRoles(n.roles), key = rolesKey(roles), digest = kind === "apply" ? n.plan.plan : null;
    n.busy = kind; n.asking = false; n.result = null;
    repaint();
    var call = kind === "apply" ? request("POST", "/api/ops/net-apply", { roles: roles, plan: digest }, state.csrf, OPS_TIMEOUT_MS)
      : kind === "confirm" ? request("POST", "/api/ops/net-confirm", {}, state.csrf, OPS_TIMEOUT_MS)
      : request("POST", "/api/ops/net-rollback", {}, state.csrf, OPS_TIMEOUT_MS);
    call.then(function (r) {
      if (epoch !== state.epoch) { return; }
      var m = state.ops.net, d = r.data && r.data.data;
      m.busy = null;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var res = m.result = opsResult(r);
      if (res.code === "demo_no_operations") { repaint(); return; }
      if (kind === "apply" && (res.code === "net_plan_changed" || res.code === "net_plan_blocked") && validPlan(d)) {
        m.plan = d; m.planKey = key; m.planResult = null;
      }
      if (kind === "apply" && res.code === "net_applied") {
        var left = d && typeof d.remaining_seconds === "number" ? d.remaining_seconds : null;
        m.touched = false; m.plan = null; m.planKey = null; m.planResult = null;
        if (m.data) { m.data.pending = { roles: roles, remaining_seconds: left }; }
        m.hadPending = true;
        m.deadline = left === null ? null : Date.now() + left * 1000;
        armNetTimer();
      }
      if (kind !== "apply" && res.code !== "login_again") { m.acted = true; }
      if (kind !== "apply" && NET_SETTLED[res.code]) {
        if (m.data) { m.data.pending = null; }
        m.hadPending = false; m.deadline = null;
        armNetTimer();
      }
      repaint();
      loadNet();
      loadRecords();
      if (kind === "confirm") { loadRc(); }
    }, function () {
      if (epoch !== state.epoch) { return; }
      state.ops.net.busy = null;
      state.ops.net.result = opsNoServer();
      repaint();
    });
  }

  // Answers after which nothing is pending any more: the bar goes at once.
  var NET_SETTLED = { net_confirmed: true, net_rolled_back: true, net_confirm_too_late: true, net_nothing_pending: true };

  function netLeft() {
    var n = state.ops.net;
    return n.deadline === null ? null : Math.max(0, Math.ceil((n.deadline - Date.now()) / 1000));
  }

  function countdownText(left) {
    if (left === null) { return "残り時間は不明"; }
    var s = left % 60;
    return "残り " + Math.floor(left / 60) + "分" + (s < 10 ? "0" : "") + s + "秒";
  }

  function rollbackWords(seconds) {
    var s = typeof seconds === "number" && seconds > 0 ? seconds : 180;
    return s % 60 === 0 ? s / 60 + " 分" : s + " 秒";
  }

  /* The countdown text is updated every second in place; the panels are
     redrawn only every five. When it reaches zero, az-opsd undoes the change
     by itself, and the state is read again shortly after. */
  function armNetTimer() {
    var n = state.ops.net;
    if (n.timer) { clearTimeout(n.timer); n.timer = null; }
    if (n.deadline === null) { return; }
    n.timer = setTimeout(tickNet, 1000);
  }

  function tickNet() {
    var n = state.ops.net;
    n.timer = null;
    if (n.deadline === null) { return; }
    var left = netLeft();
    if (n.clock) { n.clock.textContent = countdownText(left); }
    if (n.barClock) { n.barClock.textContent = countdownText(left); }
    if (left > 0) { n.timer = setTimeout(tickNet, 1000); return; }
    repaint();
    n.timer = setTimeout(loadNet, NET_RELOAD_MS);
  }

  function roleOptions(dev, ap, now) {
    var options = dev.interface === ap ? ["internal"] : /wifi$/.test(String(dev.kind)) ? ["external", "unused"] : NET_ROLES.slice();
    var keep = [state.ops.net.roles[dev.interface], now[dev.interface]];
    keep.forEach(function (role) { if (NET_ROLES.indexOf(role) >= 0 && options.indexOf(role) < 0) { options.push(role); } });
    return NET_ROLES.filter(function (role) { return options.indexOf(role) >= 0; });
  }

  function netDeviceList() {
    var n = state.ops.net, d = n.data, now = currentRoles(), ap = d.ap_interface;
    var devices = netDevices();
    if (!devices.length) { return el("p", null, "物理的なネットワーク機器が見つかりませんでした。"); }
    var ul = el("ul", "net-devices");
    devices.forEach(function (dev) {
      var name = dev.interface, chosen = n.roles[name], changed = chosen !== now[name];
      var li = el("li", "net-device" + (changed ? " is-changed" : ""));
      var who = el("div", "net-who");
      add(who, el("strong", null, deviceLabel(dev)), el("span", "net-kind", NET_KIND_JA[dev.kind] || "種類不明"), el("code", "net-if", name));
      var facts = [];
      if (name === ap) { facts.push("アクセスポイントに使用中（この画面では変えられません）"); }
      if (dev.management === true) { facts.push("いま管理の接続に使用中"); }
      if (!/wifi$/.test(String(dev.kind))) {
        if (dev.carrier === true) { facts.push("ケーブル接続あり"); } else if (dev.carrier === false) { facts.push("ケーブルなし"); }
      }
      facts.push("今の役割：" + netRoleWord(now[name]));
      who.appendChild(el("span", "small", facts.join("・")));
      var pick = el("label", "net-pick");
      var sel = el("select", "net-role");
      sel.dataset.focusKey = "net-role-" + name;
      roleOptions(dev, ap, now).forEach(function (role) {
        var o = el("option", null, netRoleWord(role));
        o.value = role;
        if (role === chosen) { o.selected = true; }
        sel.appendChild(o);
      });
      sel.value = chosen;
      sel.disabled = !!n.busy || name === ap;
      listen(sel, "change", function (sel) { pickRole(name, sel.value); });
      add(pick, el("span", "sr-only", deviceLabel(dev) + " の"), el("span", "small", "役割"), sel);
      add(li, who, pick, changed ? el("span", "net-change", netRoleWord(now[name]) + " → " + netRoleWord(chosen)) : null);
      ul.appendChild(li);
    });
    return ul;
  }

  function noteLines(items) {
    var notes = netLabels().notes;
    return items.filter(function (x) { return x && typeof x.code === "string"; }).map(function (x) {
      var dev = typeof x.interface === "string" ? netDevice(x.interface) : null;
      var said = has(notes, x.code) ? notes[x.code] : "内容を読めない注意があります。";
      return (dev ? deviceLabel(dev) + "：" : "") + said;
    });
  }

  function noteList(title, items, tone) {
    var lines = noteLines(items);
    if (!lines.length) { return null; }
    var box = el("div", "net-notes tone-" + tone);
    var ul = el("ul");
    lines.forEach(function (t) { ul.appendChild(el("li", null, t)); });
    add(box, el("p", "net-notes-title", title), ul);
    return box;
  }

  function netChanges(roles) {
    var now = currentRoles();
    return netDevices().filter(function (dev) { return roles[dev.interface] !== now[dev.interface]; }).map(function (dev) {
      return deviceLabel(dev) + " を「" + netRoleWord(now[dev.interface]) + "」から「" + netRoleWord(roles[dev.interface]) + "」に";
    });
  }

  function netPlanBox() {
    var n = state.ops.net, box = el("div", "net-plan");
    if (n.planBusy) {
      box.appendChild(el("p", "op-busy", "反映してよいか確かめています…"));
    } else if (n.plan && n.planKey === rolesKey(n.roles)) {
      if (n.planResult) { box.appendChild(opResultLine(n.planResult)); }
      add(box, noteList("反映できない点", n.plan.errors, "bad"), noteList("注意", n.plan.warnings, "warn"));
      var steps = Array.isArray(n.plan.steps) ? n.plan.steps.filter(function (s) { return typeof s === "string"; }) : [];
      if (steps.length) {
        var more = el("details", "net-steps analyst-only");
        more.open = !!state.open["net-steps"];
        listen(more, "toggle", function (more) { state.open["net-steps"] = more.open; });
        add(more, el("summary", null, "詳細：反映で実行する命令"), el("pre", "net-steps-list", steps.join("\n")));
        box.appendChild(more);
      }
    } else {
      if (n.planResult) { box.appendChild(opResultLine(n.planResult)); }
      box.appendChild(el("p", "small", "役割を選ぶと、反映してよいかをここに表示します。"));
    }
    var actions = el("div", "op net-actions");
    if (n.busy === "apply") {
      actions.appendChild(el("p", "op-busy", "反映しています…"));
    } else if (n.asking && planReady()) {
      var changes = netChanges(n.roles), ask = el("div", "op-confirm");
      add(ask, el("p", "op-ask", (changes.length ? "次のとおり変えます：" + changes.join("、") + "。" : "役割は今のままで、通信の規則だけを入れ直します。") +
          "反映したあと " + rollbackWords(n.plan.rollback_seconds) + "以内に「確定」を押さなければ、自動で元の割り当てに戻ります。" +
          "確定しても、装置を再起動すると前の割り当てに戻ります。"),
        opButton("反映する", "primary", "net-apply-yes", function () { netAct("apply"); }),
        opButton("やめる", null, "net-apply-no", function () { state.ops.net.asking = false; repaint(); }));
      actions.appendChild(ask);
    } else {
      var again = opButton("確認", null, "net-plan", planNet);
      again.disabled = n.planBusy;
      actions.appendChild(again);
      if (planReady()) {
        actions.appendChild(opButton("反映", "primary op-press", "net-apply", function () { state.ops.net.asking = true; repaint(); }));
      }
    }
    box.appendChild(actions);
    return box;
  }

  function netPendingBox(p) {
    var n = state.ops.net, box = el("div", "net-pending");
    if (p.unreadable) {
      box.appendChild(el("p", "banner bad", NET_UNREADABLE));
    } else {
      box.appendChild(el("p", "net-pending-title", "反映した割り当ては、まだ確定していません"));
      var roles = p.roles && typeof p.roles === "object" ? p.roles : {};
      var ul = el("ul", "net-pending-roles");
      Object.keys(roles).sort().forEach(function (name) {
        ul.appendChild(el("li", null, deviceLabel(netDevice(name)) + "：" + netRoleWord(roles[name])));
      });
      box.appendChild(ul);
      var left = netLeft();
      if (left === 0) {
        box.appendChild(el("p", "net-countdown tone-warn", "時間切れのため、自動で元の割り当てに戻しています…"));
      } else {
        var clock = kept(el("strong", "net-clock", countdownText(left)), function (live) { state.ops.net.clock = live; });
        add(box, add(el("p", "net-countdown"), document.createTextNode("自動で元に戻るまで "), clock),
          el("p", "small", "通信を確かめて、よければ「確定」を押してください。確定しても、装置を再起動すると前の割り当てに戻ります。"));
      }
    }
    var actions = el("div", "op net-actions");
    if (n.busy === "confirm") {
      actions.appendChild(el("p", "op-busy", "確定しています…"));
    } else if (n.busy === "rollback") {
      actions.appendChild(el("p", "op-busy", "元に戻しています…"));
    } else {
      if (!p.unreadable) { actions.appendChild(opButton("確定", "primary op-press", "net-confirm", function () { netAct("confirm"); })); }
      actions.appendChild(opButton("元に戻す", "op-press", "net-rollback", function () { netAct("rollback"); }));
    }
    box.appendChild(actions);
    return box;
  }

  /* The bar above every screen while an apply waits for 確定 (owner,
     2026-12-12): the countdown, 確定 (the same net-confirm call) and a way to
     the NOC card. Drawn from the last net-state, so a reload restores it and
     a saved fixture (no net-state) never shows it. */
  function netBar() {
    var page = $("net-bar"), bar = el("div"), n = state.ops.net, p = netPending();
    n.barClock = null;
    page.hidden = !p;
    if (!p) { clear(page); return; }
    var line = el("p", "net-bar-text");
    if (p.unreadable) {
      line.textContent = NET_UNREADABLE;
    } else {
      var left = netLeft();
      var clock = el("strong", "net-bar-clock", left === 0 ? "元に戻しています…" : countdownText(left));
      if (left !== 0) { kept(clock, function (live) { state.ops.net.barClock = live; }); }
      add(line, document.createTextNode("ネットワークの割り当てを確定待ち　"), clock);
    }
    bar.appendChild(line);
    if (n.busy === "confirm") {
      bar.appendChild(el("span", "op-busy", "確定しています…"));
    } else if (n.busy === "rollback") {
      bar.appendChild(el("span", "op-busy", "元に戻しています…"));
    } else if (!p.unreadable) {
      bar.appendChild(opButton("確定", "primary", "net-bar-confirm", function () { netAct("confirm"); }));
    }
    if (state.screen !== "noc") {
      bar.appendChild(opButton("NOC で確かめる", null, "net-bar-noc", function () { selectTab("noc", true); }));
    }
    patchChildren(page, bar);
  }

  function netRolesCard() {
    var n = state.ops.net, notes = netLabels().notes, p = netPending();
    var box = el("article", "card wide net-card tone-" + (p ? "warn" : "info"));
    n.clock = null;
    add(box, el("h3", null, "ネットワークの役割"),
      el("p", "small", "機器ごとに、外部（上流）・内部・使わないを選びます。選ぶとすぐ、反映してよいかを確かめて表示します。" +
        "反映しても " + rollbackWords(n.data && n.data.rollback_seconds) + "以内に「確定」を押さなければ、自動で元に戻ります。"));
    if (!n.data) {
      box.appendChild(n.loadResult ? opResultLine(n.loadResult) : el("p", "op-busy", "機器の一覧を読み込んでいます…"));
      return box;
    }
    if (n.data.edge_gateway_rules === true && has(notes, "edge_gateway_rules")) {
      box.appendChild(el("p", "banner", "▲ " + notes.edge_gateway_rules));
    }
    if (p) {
      box.appendChild(netPendingBox(p));
    } else {
      add(box, netDeviceList(), netPlanBox());
    }
    if (n.result) { box.appendChild(opResultLine(n.result)); }
    if (n.loadResult) { box.appendChild(opResultLine(n.loadResult)); }
    return box;
  }

  /* Re-commissioning (ADR-0028 D6 b, D7; ADR-0031 accepted), a card on NOC
     below the network roles. It is drawn whenever its state was read. When
     the roles confirmed here no longer match the signed commissioning
     (az-opsd's "needed") it offers the full run; otherwise it says so and
     offers renewing the activation approval alone (mode "renew"). Each stage is one press and one confirmation that says what
     changes and how it is undone. A signature stage offers the payload as a
     download with its SHA-256, and one field for the signature the operator
     made on the workstation (tools/operator_sign.py); the node holds no key.
     A stage the root helper runs answers later: the card says it is working
     and reads again every few seconds. The server asks for each reboot
     itself (login1) and continues after it; the card says so. */
  var RC_REFRESH_MS = 30000;
  var RC_WORKING_REFRESH_MS = 3000;
  var RC_SIGNED_BY = { proposal: "commissioning", activation: "commissioning-proposal", install: "activation" };
  var RC_PURPOSE_JA = { "commissioning": "構成の下書き", "commissioning-proposal": "構成の提案", "activation": "守りの承認" };
  var RC_ASK = {
    draft: "署名済みのコミッショニングを、この画面で確定したネットワークの役割で作り直します。管理用の端末での署名が 3 回と、装置の再起動が 2 回あります。承認を入れ替える前なら「取りやめる」で元の構成に戻せます。",
    proposal: "貼った署名で下書きを確かめ、構成の提案を作ります。署名が合わなければ何も変えません。",
    activation: "守りの承認を作ります。今の承認はまだ入れ替えません。",
    install: "貼った署名で承認を確かめ、今の承認と入れ替えます。入れ替えたあとは取りやめられず、次の起動から新しい承認で動きます。",
    reboot_1: "再起動の段に進みます。再起動のあいだこの画面は使えず、起動したらログインし直すと続きから進みます。",
    reboot_2: "再起動の段に進みます。再起動のあいだこの画面は使えず、起動したらログインし直すと続きから進みます。",
    knowledge: "知識（Knowledge Lite）の信頼を新しい構成に合わせて登録し直します。前の登録は消さずに残します。",
    verify: "今回の起動で動かす許可が出たサービスを確かめて、組み直しを終えます。何も変えません。"
  };
  function rcRenewAsk(reboot) {
    return "守りの承認を作り直し、今の承認と入れ替えます。ネットワークの役割と署名済みのコミッショニングは変えません。" +
      "管理用の端末での署名が 1 回と、装置の再起動が 2 回あります（" +
      (reboot === "automatic" ? "再起動は装置が自動で行います" : "再起動はこの画面の案内に従って手で行います") +
      "）。承認を入れ替える前なら「取りやめる」で今の承認のまま元に戻せます。";
  }
  var RC_CANCEL_ASK = "組み直しを取りやめ、作りかけの構成を捨てて元の構成に戻します。今の承認はそのままです。";
  var RC_HELPER_ABSENT = "この装置には組み直しの処理を実行する仕組みが入っていません。組み直しが必要なことを管理者に伝えてください。";
  var RC_WORKING = "この段を処理しています。終わるまでこの画面のまま待ってください（数分かかることがあります）。";
  var RC_REBOOTING = "装置を再起動します。起動したらログインし直すと、この画面が続きから進めます。数分たっても再起動しないときは、装置を再起動してください。";
  var RC_BAD_SIGNATURE = "署名は 128 桁の 16 進数です。管理用の端末に表示された署名をそのまま貼ってください。";
  var RC_WAIT_BOOT = "装置を再起動してください。起動したらログインし直すと、この画面が続きから進めます。";

  function freshRc() {
    return { data: null, at: 0, loadResult: null, loadSeq: 0, busy: null, asking: null, result: null, sig: "", payload: null,
      rebootAsked: false };
  }

  function rcStale() {
    var r = state.ops.rc, run = rcRun();
    return !r.busy && Date.now() - r.at > (run && run.working ? RC_WORKING_REFRESH_MS : RC_REFRESH_MS);
  }

  function rcStageWord(name) {
    var t = state.labels && state.labels.ops && state.labels.ops.recommission_stages;
    return t && has(t, name) ? t[name] : "不明な段";
  }

  function loadRc() {
    var epoch = state.epoch, seq = ++state.ops.rc.loadSeq;
    state.ops.rc.at = Date.now();
    request("GET", "/api/ops/recommission-state", null, null, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.rc.loadSeq) { return; }
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var rc = state.ops.rc, res = opsResult(r), d = r.data && r.data.data;
      rc.at = Date.now();
      if (res.code !== "recommission_state_read" || !d || typeof d !== "object") { rc.data = null; rc.loadResult = res; repaint(); return; }
      rc.data = d; rc.loadResult = null;
      var run = rcRun();
      // az-opsd marks the wait before it answers a reboot stage: a state without it means no reboot is coming.
      if (!run || run.status !== "running" || !run.waiting_for_boot) { rc.rebootAsked = false; }
      if (!run || !run.awaiting || !rc.payload || rc.payload.sha256 !== run.awaiting.sha256) { rc.payload = null; }
      repaint();
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.rc.loadSeq) { return; }
      state.ops.rc.loadResult = opsNoServer();
      repaint();
    });
  }

  function rcRun() {
    var d = state.ops.rc.data;
    return d && d.run && typeof d.run === "object" ? d.run : null;
  }

  function rcRunning() { var run = rcRun(); return !!run && run.status === "running"; }

  function rcSignature() { return String(state.ops.rc.sig || "").replace(/\s+/g, "").toLowerCase(); }

  /* One press of a stage, after its confirmation. A signature stage sends
     the pasted signature with the SHA-256 the card showed. */
  function rcAct(kind, stage) {
    var rc = state.ops.rc, run = rcRun();
    if (rc.busy) { return; }
    var body = {};
    if (kind === "start") {
      body = { mode: stage === "renew" ? "renew" : "full" };
    } else if (kind === "next") {
      body = { stage: stage };
      if (RC_SIGNED_BY[stage] && run && run.awaiting && run.awaiting.purpose === RC_SIGNED_BY[stage]) {
        var sig = rcSignature();
        if (!/^[0-9a-f]{128}$/.test(sig)) { rc.asking = null; rc.result = { code: null, text: RC_BAD_SIGNATURE, tone: "bad", at: Date.now() }; repaint(); return; }
        body = { stage: stage, signature: sig, payload_sha256: run.awaiting.sha256 };
      }
    }
    var epoch = state.epoch;
    rc.busy = kind; rc.asking = null; rc.result = null;
    if (kind === "next" && /^reboot/.test(String(stage)) && state.ops.rc.data && state.ops.rc.data.reboot === "automatic") { rc.rebootAsked = true; }
    repaint();
    var call = kind === "start" ? request("POST", "/api/ops/recommission-start", body, state.csrf, OPS_TIMEOUT_MS)
      : kind === "cancel" ? request("POST", "/api/ops/recommission-cancel", body, state.csrf, OPS_TIMEOUT_MS)
      : request("POST", "/api/ops/recommission-next", body, state.csrf, OPS_TIMEOUT_MS);
    call.then(function (r) {
      if (epoch !== state.epoch) { return; }
      var m = state.ops.rc;
      m.busy = null;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      m.result = opsResult(r);
      if (m.result.code === "recommission_reboot_soon" || m.result.code === "recommission_reboot_requested") { m.rebootAsked = true; }
      if (m.result.code === "demo_no_operations") { m.rebootAsked = false; repaint(); return; }
      if (m.result.code !== "login_again" && m.result.code !== "recommission_signature_refused" &&
          m.result.code !== "recommission_payload_changed") { m.sig = ""; }
      repaint();
      loadRc();
      loadRecords();
    }, function () {
      if (epoch !== state.epoch) { return; }
      state.ops.rc.busy = null;
      state.ops.rc.result = opsNoServer();
      repaint();
    });
  }

  /* The payload to sign, saved as a file. Its showing is recorded by az-opsd. */
  function rcPayload() {
    var rc = state.ops.rc;
    if (rc.busy) { return; }
    var epoch = state.epoch;
    rc.busy = "payload"; rc.result = null;
    repaint();
    request("POST", "/api/ops/recommission-payload", {}, state.csrf, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch) { return; }
      var m = state.ops.rc, d = r.data && r.data.data;
      m.busy = null;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var res = opsResult(r);
      m.result = res;
      if (res.code === "recommission_payload_ready" && d && typeof d.payload_base64 === "string" && /^[0-9a-f]{64}$/.test(String(d.payload_sha256))) {
        m.payload = { sha256: d.payload_sha256, name: typeof d.file_name === "string" ? d.file_name : "payload.json" };
        if (typeof Blob === "function" && typeof atob === "function" && typeof URL !== "undefined") {
          var raw = atob(d.payload_base64), bytes = new Uint8Array(raw.length);
          for (var i = 0; i < raw.length; i++) { bytes[i] = raw.charCodeAt(i); }
          saveBlob(m.payload.name, bytes, "application/octet-stream");
        } else {
          m.result = { code: null, text: "このブラウザーではファイルを保存できないので、別のブラウザーで開き直してください。", tone: "bad", at: Date.now() };
        }
      }
      repaint();
      if (res.code !== "demo_no_operations") { loadRecords(); }
    }, function () {
      if (epoch !== state.epoch) { return; }
      state.ops.rc.busy = null;
      state.ops.rc.result = opsNoServer();
      repaint();
    });
  }

  function rcStageList(run) {
    var ol = el("ol", "rc-stages");
    (Array.isArray(run.stages) ? run.stages : []).forEach(function (st) {
      if (!st || typeof st.name !== "string") { return; }
      var mark = st.status === "done" ? "済" : st.status === "rebooting" ? "再起動待ち" : st.status === "working" ? "処理中" : st.name === run.current ? "次" : "未";
      ol.appendChild(el("li", "rc-stage is-" + (st.status === "done" ? "done" : st.name === run.current ? "current" : "todo"),
        mark + "　" + rcStageWord(st.name)));
    });
    return ol;
  }

  function rcSignBox(run) {
    var rc = state.ops.rc, a = run.awaiting, box = el("div", "rc-sign");
    add(box, el("p", null, "署名するもの：" + (RC_PURPOSE_JA[a.purpose] || "不明")),
      kv([["SHA-256", el("code", "rc-digest", a.sha256)], ["署名の用途", el("code", null, a.purpose)]]),
      el("p", "small", "保存したデータを管理用の端末へ移し、tools/operator_sign.py --purpose " + a.purpose +
        " で署名してください（--expect-payload-sha256 には上の SHA-256 を指定）。表示された signature_hex の値（128 桁）を下に貼ります。"));
    var save = opButton("署名用データを保存", "op-press", "rc-payload", rcPayload);
    save.disabled = !!rc.busy;
    box.appendChild(save);
    if (rc.payload && rc.payload.sha256 === a.sha256) { box.appendChild(el("p", "small", "保存したファイル：" + rc.payload.name)); }
    var label = el("label", "rc-sig");
    var input = el("input", "rc-sig-input");
    input.type = "text";
    input.value = rc.sig || "";
    input.dataset.focusKey = "rc-signature";
    listen(input, "input", function (input) { state.ops.rc.sig = input.value; });
    add(label, el("span", "small", "署名（16 進数）"), input);
    box.appendChild(label);
    return box;
  }

  function recommissionCard() {
    var rc = state.ops.rc, d = rc.data, run = rcRun();
    if (!d) { return null; }  // a load failure is said once, on the network roles card
    var running = rcRunning();
    var box = el("article", "card wide rc-card tone-" + (running || d.needed ? "warn" : "info"));
    box.appendChild(el("h3", null, "守りの組み直し（再コミッショニング）"));
    if (d.needed && typeof d.roles_confirmed_at === "string") {
      box.appendChild(el("p", null, "ネットワークの役割を " + recordTime(d.roles_confirmed_at) +
        " に確定したため、署名済みのコミッショニングと合わなくなっています。組み直すまで、ゲートウェイの観測が止まることがあります。"));
    }
    if (run && run.unreadable) {
      box.appendChild(el("p", "banner bad", rcResultText("recommission_state_unreadable")));
    } else if (running) {
      box.appendChild(rcStageList(run));
      var stage = run.current;
      var actions = el("div", "op rc-actions");
      if (run.waiting_for_boot || rc.rebootAsked) {
        box.appendChild(el("p", "banner", d.reboot === "automatic" || rc.rebootAsked ? RC_REBOOTING : RC_WAIT_BOOT));
      } else if (run.working) {
        box.appendChild(el("p", "op-busy", RC_WORKING));
      } else if (stage) {
        if (RC_SIGNED_BY[stage] && run.awaiting && run.awaiting.purpose === RC_SIGNED_BY[stage]) { box.appendChild(rcSignBox(run)); }
        if (rc.busy && rc.busy !== "payload") {
          actions.appendChild(el("p", "op-busy", "進めています…"));
        } else if (rc.asking === "next") {
          var ask = el("div", "op-confirm");
          add(ask, el("p", "op-ask", (stage === "activation" && run.mode === "full"
              ? "貼った署名で提案を確かめ、守りの承認を作ります。今の承認はまだ入れ替えません。" : RC_ASK[stage] || "この段を進めます。")),
            opButton("進める", "primary", "rc-next-yes", function () { rcAct("next", stage); }),
            opButton("やめる", null, "rc-next-no", function () { state.ops.rc.asking = null; repaint(); }));
          actions.appendChild(ask);
        } else if (rc.asking === "cancel") {
          var no = el("div", "op-confirm");
          add(no, el("p", "op-ask", RC_CANCEL_ASK),
            opButton("取りやめる", "primary", "rc-cancel-yes", function () { rcAct("cancel"); }),
            opButton("続ける", null, "rc-cancel-no", function () { state.ops.rc.asking = null; repaint(); }));
          actions.appendChild(no);
        } else {
          actions.appendChild(opButton("進める：" + rcStageWord(stage), "primary op-press", "rc-next", function () { state.ops.rc.asking = "next"; state.ops.rc.result = null; repaint(); }));
          if (run.cancellable) { actions.appendChild(opButton("取りやめる", "op-press", "rc-cancel", function () { state.ops.rc.asking = "cancel"; repaint(); })); }
        }
      }
      box.appendChild(actions);
    } else if (!d.needed) {
      box.appendChild(el("p", null, d.needed === false
        ? (typeof d.roles_confirmed_at === "string"
          ? "ネットワークの役割は " + recordTime(d.roles_confirmed_at) + " に確定したものが、署名済みのコミッショニングに反映済みです。"
          : "この画面ではネットワークの役割を変えていないので、署名済みのコミッショニングを組み直す必要はありません。")
        : "役割の変更の記録を読めなかったので、組み直しが必要かどうかはわかりません。"));
      if (typeof d.last_completed_at === "string") { box.appendChild(el("p", "small", "前回の組み直しの完了：" + recordTime(d.last_completed_at))); }
      if (d.helper !== "available") {
        box.appendChild(el("p", "banner", rcResultText("recommission_helper_absent")));
      } else if (d.net_pending) {
        box.appendChild(el("p", null, rcResultText("net_pending")));
      } else if (rc.busy) {
        box.appendChild(el("p", "op-busy", "始めています…"));
      } else if (rc.asking === "renew") {
        var renew = el("div", "op-confirm");
        add(renew, el("p", "op-ask", rcRenewAsk(d.reboot)),
          opButton("更新を始める", "primary", "rc-renew-yes", function () { rcAct("start", "renew"); }),
          opButton("やめる", null, "rc-renew-no", function () { state.ops.rc.asking = null; repaint(); }));
        box.appendChild(renew);
      } else {
        box.appendChild(el("p", "small", "守りの承認だけを作り直すときは「承認を更新」を押します。"));
        box.appendChild(opButton("承認を更新", "op-press", "rc-renew", function () { state.ops.rc.asking = "renew"; state.ops.rc.result = null; repaint(); }));
      }
    } else {
      if (d.helper !== "available") {
        box.appendChild(el("p", "banner", RC_HELPER_ABSENT));
      } else if (d.net_pending) {
        box.appendChild(el("p", null, rcResultText("net_pending")));
      } else if (rc.busy) {
        box.appendChild(el("p", "op-busy", "始めています…"));
      } else if (rc.asking === "start") {
        var go = el("div", "op-confirm");
        add(go, el("p", "op-ask", RC_ASK.draft),
          opButton("始める", "primary", "rc-start-yes", function () { rcAct("start"); }),
          opButton("やめる", null, "rc-start-no", function () { state.ops.rc.asking = null; repaint(); }));
        box.appendChild(go);
      } else {
        box.appendChild(opButton("組み直す", "primary op-press", "rc-start", function () { state.ops.rc.asking = "start"; state.ops.rc.result = null; repaint(); }));
      }
    }
    // The banner already says the node is restarting; the lost connection is not said again.
    var said = running && (run.waiting_for_boot || rc.rebootAsked);
    if (rc.result && !(said && rc.result.expected)) { box.appendChild(opResultLine(rc.result)); }
    if (rc.loadResult && !(said && rc.loadResult.expected) &&
        !(rc.result && rc.result.expected && rc.loadResult.expected)) { box.appendChild(opResultLine(rc.loadResult)); }
    return box;
  }

  function rcResultText(code) { var r = opsLabels().results; return has(r, code) ? r[code] : ""; }

  /* Bandwidth limits (ADR-0028 D6 d, D8), a card on NOC. Standing settings an
     operator chooses: each user role's download and upload ceiling, a role
     and a name for each device on the protected LAN, and the role of a device
     nobody registered. Each change is one press and one confirmation that
     says what changes and how it is undone; 上限をすべて止める is the same.
     Nexus never changes these by itself and never from an alert. Devices are
     shown by the operator's name, the announced host name and the address
     the DHCP lease gives now; never by a hardware address (az-opsd sends an
     opaque id). Role names and reasons come from labels.json. */
  var BW_REFRESH_MS = 30000;
  var BW_PRESETS = [0, 256, 512, 1000, 2000, 5000, 10000, 20000, 50000, 100000];
  var BW_ROLES = ["admin", "operator", "user", "guest", "restricted"];
  var BW_DONE = { bw_state_read: "ok", bw_saved: "ok", bw_paused: "warn", bw_resumed: "ok", bw_saved_partly: "warn",
    bw_reapplied: "ok" };

  function freshBw() {
    return { data: null, at: 0, loadResult: null, loadSeq: 0, ceilings: {}, defaultRole: undefined,
      edits: {}, asking: null, busy: null, result: null };
  }

  function bwLabels() {
    var o = state.labels && state.labels.ops;
    return { roles: (o && o.bw_roles) || {}, notes: (o && o.bw_notes) || {} };
  }

  function bwRoleWord(role) {
    if (role === null || role === undefined || role === "") { return "制限なし"; }
    var r = bwLabels().roles;
    return has(r, role) ? r[role] : "不明";
  }

  function rateWord(kbit) {
    if (typeof kbit !== "number" || kbit <= 0) { return "制限なし"; }
    return kbit % 1000 === 0 ? kbit / 1000 + " Mbps" : kbit + " kbps";
  }

  function bwSavedRoles() {
    var d = state.ops.bw.data, out = {};
    (d && Array.isArray(d.roles) ? d.roles : []).forEach(function (r) {
      if (r && BW_ROLES.indexOf(r.id) >= 0 && typeof r.down_kbit === "number" && typeof r.up_kbit === "number") {
        out[r.id] = { down_kbit: r.down_kbit, up_kbit: r.up_kbit };
      }
    });
    return out;
  }

  function bwDevices() {
    var d = state.ops.bw.data;
    return d && Array.isArray(d.devices) ? d.devices.filter(function (x) { return x && typeof x.id === "string" && /^[0-9a-f]{16}$/.test(x.id); }) : [];
  }

  function bwDevice(id) { return bwDevices().filter(function (x) { return x.id === id; })[0] || null; }

  function bwSavedDefault() { var d = state.ops.bw.data; return d && typeof d.default_role === "string" ? d.default_role : null; }

  function bwCeiling(role) {
    var b = state.ops.bw, saved = bwSavedRoles()[role];
    return has(b.ceilings, role) ? b.ceilings[role] : saved;
  }

  function bwDefault() { var b = state.ops.bw; return b.defaultRole !== undefined ? b.defaultRole : bwSavedDefault(); }

  function bwRoleChanges() {
    var saved = bwSavedRoles(), out = {};
    BW_ROLES.forEach(function (role) {
      var now = bwCeiling(role), was = saved[role];
      if (now && was && (now.down_kbit !== was.down_kbit || now.up_kbit !== was.up_kbit)) { out[role] = { down_kbit: now.down_kbit, up_kbit: now.up_kbit }; }
    });
    return out;
  }

  function bwDeviceEdit(dev) {
    var e = state.ops.bw.edits[dev.id];
    var role = e && has(e, "role") ? e.role : dev.registered ? dev.role : "";
    var name = e && has(e, "name") ? e.name : typeof dev.name === "string" ? dev.name : "";
    return { role: role, name: name };
  }

  function bwDeviceChanged(dev) {
    var e = bwDeviceEdit(dev);
    if (!e.role) { return false; }
    return !dev.registered || e.role !== dev.role || e.name.trim() !== (dev.name || "");
  }

  function bwDeviceWord(dev) {
    var name = dev && typeof dev.name === "string" && dev.name ? dev.name : dev && typeof dev.host === "string" && dev.host ? dev.host : "名前のない端末";
    return "「" + name + "」" + (dev && typeof dev.address === "string" ? "（" + dev.address + "）" : "");
  }

  function bwRoleCeilingWords(role) {
    if (!role) { return "制限なし"; }
    var c = bwSavedRoles()[role];
    return c ? "下り " + rateWord(c.down_kbit) + "・上り " + rateWord(c.up_kbit) : "上限不明";
  }

  function bwStale() { var b = state.ops.bw; return !b.busy && Date.now() - b.at > BW_REFRESH_MS; }

  function bwResult(r) {
    var res = opsResult(r);
    if (BW_DONE[res.code]) { res.tone = BW_DONE[res.code]; }
    return res;
  }

  function loadBw() {
    var epoch = state.epoch, seq = ++state.ops.bw.loadSeq;
    state.ops.bw.at = Date.now();
    request("GET", "/api/ops/bw-state", null, null, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.bw.loadSeq) { return; }
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var b = state.ops.bw, res = bwResult(r), d = r.data && r.data.data;
      b.at = Date.now();
      if (res.code !== "bw_state_read" || !d || !Array.isArray(d.devices) || !Array.isArray(d.roles)) {
        b.data = null; b.loadResult = res; repaint();
        return;
      }
      b.data = d; b.loadResult = null;
      Object.keys(b.edits).forEach(function (id) { if (!bwDevice(id)) { delete b.edits[id]; } });
      repaint();
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.bw.loadSeq) { return; }
      state.ops.bw.loadResult = opsNoServer();
      repaint();
    });
  }

  function bwAct(kind, id) {
    var b = state.ops.bw;
    if (b.busy) { return; }
    var body;
    if (kind === "roles") {
      body = {};
      var changes = bwRoleChanges();
      if (Object.keys(changes).length) { body.roles = changes; }
      if (bwDefault() !== bwSavedDefault()) { body.default_role = bwDefault(); }
      if (!Object.keys(body).length) { return; }
    } else if (kind === "device") {
      var dev = bwDevice(id), e = dev && bwDeviceEdit(dev);
      if (!dev || !e.role) { return; }
      body = { devices: {} };
      body.devices[id] = { name: e.name.trim(), role: e.role };
    } else if (kind === "forget") {
      body = { devices: {} };
      body.devices[id] = null;
    } else {
      body = { enabled: kind === "resume" };
    }
    var epoch = state.epoch;
    b.busy = kind === "device" || kind === "forget" ? kind + ":" + id : kind;
    b.asking = null; b.result = null;
    repaint();
    request("POST", "/api/ops/bw-set", body, state.csrf, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch) { return; }
      var m = state.ops.bw;
      m.busy = null;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var res = m.result = bwResult(r);
      if (res.code === "demo_no_operations") { repaint(); return; }
      var done = res.code === "bw_saved" || res.code === "bw_saved_partly" || res.code === "bw_saved_not_applied";
      if (done && kind === "roles") { m.ceilings = {}; m.defaultRole = undefined; }
      if (done && (kind === "device" || kind === "forget")) { delete m.edits[id]; }
      repaint();
      loadBw();
      loadRecords();
    }, function () {
      if (epoch !== state.epoch) { return; }
      state.ops.bw.busy = null;
      state.ops.bw.result = opsNoServer();
      repaint();
    });
  }

  function bwAsk(key, words, yes, onYes) {
    var ask = el("div", "op-confirm");
    add(ask, el("p", "op-ask", words),
      opButton(yes, "primary", "bw-yes-" + key, onYes),
      opButton("やめる", null, "bw-no-" + key, function () { state.ops.bw.asking = null; repaint(); }));
    return ask;
  }

  function rateSelect(key, value, label, onPick) {
    var sel = el("select", "net-role bw-rate");
    sel.dataset.focusKey = key;
    var options = BW_PRESETS.slice();
    if (typeof value === "number" && options.indexOf(value) < 0) { options.push(value); options.sort(function (a, b) { return a - b; }); }
    options.forEach(function (kbit) {
      var o = el("option", null, rateWord(kbit));
      o.value = String(kbit);
      if (kbit === value) { o.selected = true; }
      sel.appendChild(o);
    });
    sel.value = String(value);
    sel.disabled = !!state.ops.bw.busy;
    listen(sel, "change", function (sel) { onPick(Number(sel.value)); });
    return add(el("label", "bw-field"), el("span", "sr-only", label), sel);
  }

  function roleSelect(key, value, label, withNone, onPick) {
    var sel = el("select", "net-role bw-role");
    sel.dataset.focusKey = key;
    (withNone ? [""] : []).concat(BW_ROLES).forEach(function (role) {
      var o = el("option", null, role === "" ? (withNone === true ? "制限なし" : withNone) : bwRoleWord(role));
      o.value = role;
      if (role === (value || "")) { o.selected = true; }
      sel.appendChild(o);
    });
    sel.value = value || "";
    sel.disabled = !!state.ops.bw.busy;
    listen(sel, "change", function (sel) { onPick(sel.value); });
    return add(el("label", "bw-field"), el("span", "sr-only", label), sel);
  }

  function bwRolesBox() {
    var b = state.ops.bw, saved = bwSavedRoles(), box = el("div", "bw-roles");
    box.appendChild(el("p", "net-notes-title", "役割ごとの上限（端末 1 台あたり）"));
    var ul = el("ul", "net-devices");
    BW_ROLES.forEach(function (role) {
      var c = bwCeiling(role), was = saved[role];
      if (!c || !was) { return; }
      var changed = c.down_kbit !== was.down_kbit || c.up_kbit !== was.up_kbit;
      var li = el("li", "net-device" + (changed ? " is-changed" : ""));
      var pick = el("div", "net-pick");
      add(pick, el("span", "small", "下り"), rateSelect("bw-down-" + role, c.down_kbit, bwRoleWord(role) + " の下りの上限", function (v) {
        state.ops.bw.ceilings[role] = { down_kbit: v, up_kbit: bwCeiling(role).up_kbit }; state.ops.bw.result = null; repaint();
      }), el("span", "small", "上り"), rateSelect("bw-up-" + role, c.up_kbit, bwRoleWord(role) + " の上りの上限", function (v) {
        state.ops.bw.ceilings[role] = { down_kbit: bwCeiling(role).down_kbit, up_kbit: v }; state.ops.bw.result = null; repaint();
      }));
      add(li, el("strong", null, bwRoleWord(role)), pick);
      ul.appendChild(li);
    });
    var dli = el("li", "net-device" + (bwDefault() !== bwSavedDefault() ? " is-changed" : ""));
    var dpick = el("div", "net-pick");
    add(dpick, el("span", "small", "役割"), roleSelect("bw-default", bwDefault(), "登録していない端末の役割", true, function (v) {
      state.ops.bw.defaultRole = v === "" ? null : v; state.ops.bw.result = null; repaint();
    }));
    add(dli, el("strong", null, "登録していない端末"), dpick);
    ul.appendChild(dli);
    box.appendChild(ul);
    var changes = bwRoleChanges(), defaultChanged = bwDefault() !== bwSavedDefault();
    var actions = el("div", "op net-actions");
    if (b.busy === "roles") {
      actions.appendChild(el("p", "op-busy", "反映しています…"));
    } else if (b.asking === "roles" && (Object.keys(changes).length || defaultChanged)) {
      var words = Object.keys(changes).map(function (role) {
        return "「" + bwRoleWord(role) + "」を下り " + rateWord(saved[role].down_kbit) + "・上り " + rateWord(saved[role].up_kbit) +
          " から下り " + rateWord(changes[role].down_kbit) + "・上り " + rateWord(changes[role].up_kbit) + " に";
      });
      if (defaultChanged) { words.push("登録していない端末を「" + bwRoleWord(bwSavedDefault()) + "」から「" + bwRoleWord(bwDefault()) + "」に"); }
      actions.appendChild(bwAsk("roles", "次のとおり変えて、すぐに反映します：" + words.join("、") + "。上限は端末 1 台ごとにかかります。" +
        "戻すには、前の値を選んでもう一度反映してください。このコンソールとの通信は制限しません。", "反映する", function () { bwAct("roles"); }));
    } else if (Object.keys(changes).length || defaultChanged) {
      add(actions, opButton("上限を反映", "primary op-press", "bw-roles-apply", function () { state.ops.bw.asking = "roles"; repaint(); }),
        opButton("選び直す", null, "bw-roles-reset", function () { state.ops.bw.ceilings = {}; state.ops.bw.defaultRole = undefined; repaint(); }));
    }
    box.appendChild(actions);
    return box;
  }

  function bwDeviceList() {
    var b = state.ops.bw, devices = bwDevices(), box = el("div", "bw-devices");
    box.appendChild(el("p", "net-notes-title", "LAN の端末"));
    if (!devices.length) {
      box.appendChild(el("p", null, "アドレスを割り当てた端末はまだありません。"));
      return box;
    }
    var ul = el("ul", "net-devices");
    devices.forEach(function (dev) {
      var e = bwDeviceEdit(dev), changed = bwDeviceChanged(dev), id = dev.id;
      var li = el("li", "net-device" + (changed ? " is-changed" : ""));
      var who = el("div", "net-who");
      var facts = [];
      if (typeof dev.host === "string" && dev.host) { facts.push("名乗り：" + dev.host); }
      facts.push(typeof dev.address === "string" ? "アドレス " + dev.address : "いまは接続していません");
      facts.push(dev.registered ? "今の役割：" + bwRoleWord(dev.role) + "（" + bwRoleCeilingWords(dev.role) + "）"
        : "未登録：" + bwRoleWord(dev.role) + "（" + bwRoleCeilingWords(dev.role) + "）");
      add(who, el("strong", null, dev.registered && dev.name ? dev.name : dev.host || "名前のない端末"), el("span", "small", facts.join("・")));
      var pick = el("div", "net-pick");
      var name = el("input", "net-role bw-name");
      name.type = "text";
      name.maxLength = 32;
      name.value = e.name;
      name.placeholder = "名前（例：受付の PC）";
      name.dataset.focusKey = "bw-name-" + id;
      name.disabled = !!b.busy;
      listen(name, "input", function (name) {
        var x = state.ops.bw.edits[id] || (state.ops.bw.edits[id] = {});
        x.name = name.value;
        if (!has(x, "role")) { x.role = bwDeviceEdit(dev).role; }
      });
      listen(name, "change", function (name) { repaint(); });
      add(pick, add(el("label", "bw-field"), el("span", "sr-only", bwDeviceWord(dev) + " の名前"), name), roleSelect("bw-dev-" + id, e.role, bwDeviceWord(dev) + " の役割", dev.registered ? false : "役割を選ぶ", function (v) {
        var x = state.ops.bw.edits[id] || (state.ops.bw.edits[id] = {});
        x.role = v; if (!has(x, "name")) { x.name = bwDeviceEdit(dev).name; }
        state.ops.bw.result = null; repaint();
      }));
      add(li, who, pick);
      var actions = el("div", "op net-actions");
      if (b.busy === "device:" + id || b.busy === "forget:" + id) {
        actions.appendChild(el("p", "op-busy", "反映しています…"));
      } else if (b.asking === "device:" + id && changed) {
        var nameWord = e.name.trim() ? "名前を「" + e.name.trim() + "」、" : "";
        actions.appendChild(bwAsk("device-" + id, bwDeviceWord(dev) + " を、" + nameWord + "役割を「" + bwRoleWord(e.role) + "」（" +
          bwRoleCeilingWords(e.role) + "）にして、すぐに反映します。戻すには、前の役割を選んでもう一度「変更」を押してください。",
          "変更する", function () { bwAct("device", id); }));
      } else if (b.asking === "forget:" + id && dev.registered) {
        actions.appendChild(bwAsk("forget-" + id, bwDeviceWord(dev) + " の登録を外して、登録していない端末と同じ扱い（" +
          bwRoleWord(bwSavedDefault()) + "・" + bwRoleCeilingWords(bwSavedDefault()) + "）にします。戻すには、もう一度役割を選んで「変更」を押してください。",
          "登録を外す", function () { bwAct("forget", id); }));
      } else {
        if (changed) { actions.appendChild(opButton("変更", "primary op-press", "bw-dev-apply-" + id, function () { state.ops.bw.asking = "device:" + id; repaint(); })); }
        if (dev.registered && !changed) { actions.appendChild(opButton("登録を外す", "op-press", "bw-forget-" + id, function () { state.ops.bw.asking = "forget:" + id; repaint(); })); }
      }
      if (actions.children.length) { li.appendChild(actions); }
      ul.appendChild(li);
    });
    box.appendChild(ul);
    return box;
  }

  function bwStatusLine(d) {
    var notes = bwLabels().notes;
    if (d.enabled === false) { return el("p", "banner", "帯域の上限は止めています（設定は残っています）。"); }
    if (typeof d.reason === "string" && has(notes, d.reason)) { return el("p", "banner", "▲ " + notes[d.reason]); }
    if (d.in_force === true) { return el("p", "small", "保存した上限を、いまかけています。端末のアドレスが変わると " + (d.reconcile_seconds || 30) + " 秒ほどで追従します。"); }
    if (d.limits === true) { return el("p", "small", "保存した上限を、まもなくかけ直します。"); }
    return el("p", "small", "いまは、どの端末にも上限をかけていません。");
  }

  function bwCard() {
    var b = state.ops.bw, d = b.data;
    var box = el("article", "card wide bw-card tone-info");
    add(box, el("h3", null, "帯域の上限（端末と役割）"),
      el("p", "small", "保護側の LAN の端末に役割を決めると、その役割の下り・上りの上限が端末 1 台ごとにかかります。" +
        "上限は運用者が決める設定で、警報などから自動で変わることはありません。不審な通信を止めるのは Edge です。"));
    if (!d) {
      box.appendChild(b.loadResult ? opResultLine(b.loadResult) : el("p", "op-busy", "端末の一覧を読み込んでいます…"));
      return box;
    }
    box.appendChild(bwStatusLine(d));
    add(box, bwDeviceList(), bwRolesBox());
    var actions = el("div", "op net-actions");
    if (b.busy === "pause" || b.busy === "resume") {
      actions.appendChild(el("p", "op-busy", b.busy === "pause" ? "止めています…" : "再開しています…"));
    } else if (b.asking === "pause" && d.enabled !== false) {
      actions.appendChild(bwAsk("pause", "すべての端末の帯域の上限を、すぐに止めます。設定は残り、「上限を再開」を押すと元に戻ります。", "止める", function () { bwAct("pause"); }));
    } else if (b.asking === "resume" && d.enabled === false) {
      actions.appendChild(bwAsk("resume", "保存してある帯域の上限を、すべての端末にもう一度かけます。止めるには「上限をすべて止める」を押してください。", "再開する", function () { bwAct("resume"); }));
    } else if (d.enabled === false) {
      actions.appendChild(opButton("上限を再開", "primary op-press", "bw-resume", function () { state.ops.bw.asking = "resume"; repaint(); }));
    } else if (d.configured === true) {
      actions.appendChild(opButton("上限をすべて止める", "op-press", "bw-pause", function () { state.ops.bw.asking = "pause"; repaint(); }));
    }
    box.appendChild(actions);
    if (b.result) { box.appendChild(opResultLine(b.result)); }
    return box;
  }

  /* M.I.O. settings (ADR-0028 D6 c, ADR-0030), its own screen as on the field
     console. The operator picks how M.I.O. advice may use a model: the
     on-device model with the pinned models in the order to try them, or no
     model. The external route is shown and cannot be chosen. 反映 is one
     press and one confirmation that says what changes and how to undo it;
     az-opsd writes the operator's settings, which only narrow the root-owned
     pins (the allowlist and the digests stay with the administrator). The
     state card says plainly when the advice unit is not granted and that the
     model host is not in this build: the screen still works and says so. */
  var MIO_REFRESH_MS = 30000;
  var MIO_ROUTE_JA = { local: "端末内モデル", none: "モデルなし" };
  var MIO_AUTHORITY = "どの設定でも、判断と遮断は Edge だけが行います。M.I.O. は助言だけを出し、モデルへは必ず M.I.O. を通ります。";
  var MIO_HOST_ABSENT = "この版にはまだありません。HG-05（Core の余裕の測定）が済むまで動かす許可を出しません。それまでは端末内モデルを選んでも、モデルなしの案内になります。";

  function freshMio() {
    return { data: null, at: 0, loadResult: null, loadSeq: 0, route: null, models: [], touched: false,
      asking: false, busy: false, result: null };
  }

  function mioStale() { var m = state.ops.mio; return !m.busy && Date.now() - m.at > MIO_REFRESH_MS; }

  function mioPinned() {
    var d = state.ops.mio.data;
    return d && d.pins && d.pins.state === "loaded" && Array.isArray(d.pins.models)
      ? d.pins.models.filter(function (m) { return m && typeof m.name === "string"; }) : [];
  }

  function mioAllowed() {
    var d = state.ops.mio.data;
    return d && Array.isArray(d.allowed_models) ? d.allowed_models.filter(function (n) { return typeof n === "string"; }) : [];
  }

  /* What the advice unit uses now: the baseline the form starts from and
     returns to with 今の設定に戻す. */
  function mioBaseline() {
    var e = state.ops.mio.data && state.ops.mio.data.effective;
    if (e && e.route === "local" && Array.isArray(e.models) && e.models.length) { return { route: "local", models: e.models.slice() }; }
    return { route: "none", models: [] };
  }

  function mioKey(route, models) { return JSON.stringify(route === "local" ? [route, models] : [route]); }

  function mioDirty() {
    var m = state.ops.mio, b = mioBaseline();
    return m.route !== null && mioKey(m.route, m.models) !== mioKey(b.route, b.models);
  }

  function mioValid() { var m = state.ops.mio; return m.route === "none" || (m.route === "local" && m.models.length > 0); }

  function mioWords(route, models) {
    return route === "local" ? MIO_ROUTE_JA.local + "（" + models.join(" → ") + " の順に試す）" : MIO_ROUTE_JA.none;
  }

  function mioFallbackWord(code) {
    var fb = state.labels && state.labels.mio_advice ? state.labels.mio_advice.fallback || {} : {};
    return (has(fb, code) ? fb[code] : "説明未登録の理由") + "（" + text(code) + "）";
  }

  function mioReset() {
    var m = state.ops.mio, b = mioBaseline();
    m.route = b.route; m.models = b.models; m.touched = false; m.asking = false;
  }

  function loadMio() {
    var epoch = state.epoch, seq = ++state.ops.mio.loadSeq;
    state.ops.mio.at = Date.now();
    request("GET", "/api/ops/mio-settings", null, null, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch || seq !== state.ops.mio.loadSeq) { return; }
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      var m = state.ops.mio, res = opsResult(r), d = r.data && r.data.data;
      m.at = Date.now();
      if (res.code !== "mio_settings_read" || !d || typeof d !== "object" || !d.effective || !d.pins || !d.settings) {
        m.data = null; m.loadResult = res; repaint();
        return;
      }
      m.data = d; m.loadResult = null;
      if (!m.touched) { mioReset(); }
      repaint();
    }, function () {
      if (epoch !== state.epoch || seq !== state.ops.mio.loadSeq) { return; }
      state.ops.mio.loadResult = opsNoServer();
      repaint();
    });
  }

  function mioPick(route) {
    var m = state.ops.mio;
    if (m.busy || (route === "local" && !mioPinned().length) || (route !== "local" && route !== "none")) { return; }
    m.route = route; m.touched = true; m.asking = false; m.result = null;
    if (route === "local" && !m.models.length) { m.models = mioPinned().map(function (x) { return x.name; }); }
    repaint();
  }

  function mioToggle(name) {
    var m = state.ops.mio;
    if (m.busy || m.route !== "local") { return; }
    var pinned = mioPinned().some(function (x) { return x.name === name; });
    var on = m.models.indexOf(name) >= 0;
    if (!on && !pinned) { return; }
    m.models = on ? m.models.filter(function (n) { return n !== name; }) : m.models.concat([name]);
    m.touched = true; m.asking = false; m.result = null;
    repaint();
  }

  function mioEarlier(name) {
    var m = state.ops.mio, pos = m.models.indexOf(name);
    if (m.busy || pos <= 0) { return; }
    var next = m.models.slice();
    next[pos] = next[pos - 1]; next[pos - 1] = name;
    m.models = next; m.touched = true; m.asking = false; m.result = null;
    repaint();
  }

  function mioApply() {
    var m = state.ops.mio;
    if (m.busy || !mioDirty() || !mioValid()) { return; }
    var epoch = state.epoch, body = { route: m.route, models: m.route === "local" ? m.models.slice() : [] };
    m.busy = true; m.asking = false; m.result = null;
    repaint();
    request("POST", "/api/ops/mio-settings-set", body, state.csrf, OPS_TIMEOUT_MS).then(function (r) {
      if (epoch !== state.epoch) { return; }
      var n = state.ops.mio;
      n.busy = false;
      if (r.status === 401) { showLogin(SESSION_ENDED); return; }
      n.result = opsResult(r);
      if (n.result.code === "demo_no_operations") { repaint(); return; }
      if (n.result.code === "mio_settings_saved") { n.touched = false; }
      repaint();
      loadMio();
      loadRecords();
    }, function () {
      if (epoch !== state.epoch) { return; }
      state.ops.mio.busy = false;
      state.ops.mio.result = opsNoServer();
      repaint();
    });
  }

  function mioLatestAdvice() {
    var sec = section("mio_advice") || {};
    var snap = sec.snapshot;
    if (!snap || !Array.isArray(snap.advice)) {
      return sec.status === undefined ? "助言の状態は読み取りモデルにありません"
        : "助言の記録を読めません（" + text(reasonText(sec.reason_code)) + "）";
    }
    var a = snap.advice[0];
    if (!a) { return "まだありません"; }
    var used = a.route_used === "local" ? MIO_ROUTE_JA.local + " " + text(a.model) : MIO_ROUTE_JA.none + "：" + mioFallbackWord(a.fallback_reason);
    var t = typeof a.generated_at === "string" ? Date.parse(a.generated_at) : NaN;
    return used + "（" + (isNaN(t) ? "時刻不明" : new Date(t).toLocaleString("ja-JP")) + "・インシデント " + text(a.incident_id) + "）";
  }

  /* The model host line. The product ships no host (ADR-0030); a host put on
     the machine outside the product may still answer. The line says so from
     what the records already show (the latest advice, the pins), and never
     probes the host itself (owner decision 2026-12-13). With the advice unit
     not granted no advice is made, so the line stays as it was. */
  function mioHostLine(pinsState, unitGranted) {
    var snap = (section("mio_advice") || {}).snapshot;
    var a = snap && Array.isArray(snap.advice) ? snap.advice[0] : null;
    var route = a && a.route && typeof a.route === "object" ? a.route : {};
    var used = a ? (a.route_used || route.used) : null;
    if (used === "local") {
      return "この版には含まれていません。この端末では版の外で入れた Ollama が応答し、直近の助言は " + text(a.model || route.model) + " で作りました。";
    }
    var pins = pinsState || (snap ? snap.model_pins : null);
    if (pins === "loaded" && unitGranted) {
      return "この版には含まれていません。版の外で入れた Ollama があれば、次の助言から使います（まだ使った記録はありません）。";
    }
    return MIO_HOST_ABSENT;
  }

  function mioStateCard() {
    var d = state.ops.mio.data;
    var box = el("article", "card wide mio-now tone-info");
    box.appendChild(el("h3", null, "いまの状態"));
    if (!d) {
      box.appendChild(state.ops.mio.loadResult ? opResultLine(state.ops.mio.loadResult) : el("p", "op-busy", "設定を読み込んでいます…"));
      return box;
    }
    var e = d.effective, pins = mioPinned();
    var next = e.route === "local" && Array.isArray(e.models) ? mioWords("local", e.models) : MIO_ROUTE_JA.none + "：" + mioFallbackWord(e.reason);
    var source = d.settings.state === "loaded" ? "この画面で反映した設定（" + mioWords(d.settings.route, d.settings.models || []) + "）"
      : d.settings.state === "refused" ? "設定のファイルを受け付けませんでした（モデルを使いません）。この画面で反映し直すと直ります。"
      : "この画面での設定はまだありません（使ってよいモデルの一覧の順にそのまま使います）";
    var pinWord = d.pins.state === "loaded"
      ? pins.map(function (x) { return x.name + "（sha256:" + String(x.digest).slice(0, 12) + "…）"; }).join("、")
      : d.pins.state === "refused" ? "一覧のファイルを受け付けませんでした（モデルを使いません）。直すのは管理者です。"
      : "一覧のファイルが置かれていません（モデルを使いません）。置くのは管理者です。";
    var unit = d.advice_unit === "granted" ? "今回の起動で動かす許可が出ています。"
      : "動かす許可が出ていません（既定で止まっていて、署名済みの承認が指定したときだけ動きます）。設定は保存でき、許可が出たあとの助言から使います。";
    add(box, kv([["次の助言で使うもの", next], ["設定", source], ["使ってよいモデル（ピン）", pinWord],
      ["M.I.O. 助言のユニット", unit], ["モデルの提供元（Ollama）", mioHostLine(d.pins.state, d.advice_unit === "granted")],
      ["外部の AI", "使えません（使う許可の仕組みがまだありません）。"], ["最新の助言", mioLatestAdvice()]]));
    if (d.advice_unit !== "granted") { box.appendChild(el("p", "banner", "▲ M.I.O. 助言のユニットは動いていません。この画面の設定は保存されますが、許可が出るまで助言は作られません。")); }
    return box;
  }

  function mioRadio(value, caption, enabled) {
    var m = state.ops.mio;
    var label = el("label", "choice mio-route" + (enabled ? "" : " is-disabled"));
    var input = el("input");
    input.type = "radio";
    input.name = "mio-route";
    input.value = value;
    input.checked = m.route === value;
    input.disabled = !enabled || m.busy;
    input.dataset.focusKey = "mio-route-" + value;
    listen(input, "change", function (input) { mioPick(value); });
    add(label, input, el("span", null, caption));
    return label;
  }

  function mioModelList() {
    var m = state.ops.mio, pins = mioPinned(), names = pins.map(function (x) { return x.name; });
    var order = m.models.concat(mioAllowed().filter(function (n) { return m.models.indexOf(n) < 0; }));
    var ol = el("ol", "mio-models");
    order.forEach(function (name) {
      var ticked = m.route === "local" && m.models.indexOf(name) >= 0, pos = m.models.indexOf(name), pinned = names.indexOf(name) >= 0;
      var li = el("li", "mio-model" + (ticked ? " is-on" : ""));
      var box = el("input");
      box.type = "checkbox";
      box.checked = ticked;
      box.disabled = m.route !== "local" || !pinned || m.busy;
      box.dataset.focusKey = "mio-model-" + name;
      listen(box, "change", function (box) { mioToggle(name); });
      var label = el("label", "choice");
      add(label, box, el("code", "mio-name", name));
      var up = opButton("先に試す", null, "mio-up-" + name, function () { mioEarlier(name); });
      up.disabled = !ticked || pos === 0 || m.busy;
      add(li, el("span", "mio-order", ticked ? (pos + 1) + "." : "－"), label,
        el("span", "small", pinned ? "使ってよい一覧にあります" : "使ってよい一覧にないので選べません"), up);
      ol.appendChild(li);
    });
    return ol;
  }

  function mioFormCard() {
    var m = state.ops.mio, d = m.data;
    if (!d) { return null; }
    var box = el("article", "card wide mio-form tone-" + (mioDirty() ? "warn" : "info"));
    box.appendChild(el("h3", null, "使い方を選ぶ"));
    var routes = el("fieldset", "mio-routes");
    add(routes, el("legend", null, "使い方"),
      mioRadio("local", "端末内モデル（この端末の Ollama）", mioPinned().length > 0),
      mioRadio("none", "モデルなし（決まった手順の案内だけ）", true),
      mioRadio("external", "外部の AI（使う許可の仕組みができるまで選べません）", false));
    if (!mioPinned().length) { routes.appendChild(el("p", "small", "使ってよいモデルの一覧がないので、端末内モデルは選べません。")); }
    var models = el("fieldset", "mio-model-set");
    add(models, el("legend", null, "使うモデルと試す順番（端末内モデルのとき）"), mioModelList());
    add(box, routes, models);
    var actions = el("div", "op mio-actions");
    if (m.busy) {
      actions.appendChild(el("p", "op-busy", "反映しています…"));
    } else if (m.asking && mioDirty() && mioValid()) {
      var b = mioBaseline();
      var ask = el("div", "op-confirm");
      add(ask, el("p", "op-ask", "M.I.O. の助言に使うモデルを「" + mioWords(b.route, b.models) + "」から「" + mioWords(m.route, m.models) +
          "」に変えます。次のインシデントの助言から使い、もう出た助言は変わりません。元に戻すときは「" + mioWords(b.route, b.models) +
          "」を選んで、もう一度反映してください。判断と遮断は、どの設定でも Edge だけが行います。"),
        opButton("反映する", "primary", "mio-apply-yes", mioApply),
        opButton("やめる", null, "mio-apply-no", function () { state.ops.mio.asking = false; repaint(); }));
      actions.appendChild(ask);
    } else {
      var row = el("div", "actions");
      var reset = opButton("今の設定に戻す", null, "mio-reset", function () { mioReset(); state.ops.mio.result = null; repaint(); });
      reset.disabled = !mioDirty();
      var apply = opButton("反映", "primary op-press", "mio-apply", function () {
        if (!mioDirty() || !mioValid()) { return; }
        state.ops.mio.asking = true; state.ops.mio.result = null; repaint();
      });
      apply.disabled = !mioDirty() || !mioValid();
      add(row, reset, apply);
      actions.appendChild(row);
      if (mioDirty()) {
        actions.appendChild(el("p", "small mio-dirty", mioValid() ? "▲ 変更はまだ反映していません。「反映」を押すと、次の助言からこの設定を使います。"
          : "▲ 端末内モデルを使うときは、モデルを 1 つ以上選んでください。"));
      }
    }
    box.appendChild(actions);
    return box;
  }

  function mioScreen(panel) {
    panel.appendChild(el("p", "small", "M.I.O. が助言を作るときに、モデルを使うかどうかと、使うモデルの順番を選びます。" +
      "使ってよいモデルとその指紋（ダイジェスト）は管理者が置く一覧で決まり、この画面はそこから選ぶだけです。選んだモデルが使えないときは、" +
      "モデルを使わない決まった手順の案内になります。"));
    panel.appendChild(el("p", "mio-authority", MIO_AUTHORITY));
    var grid = el("div", "grid");
    add(grid, mioStateCard(), mioFormCard());
    var m = state.ops.mio;
    if (m.result || (m.data && m.loadResult)) {
      var out = el("article", "card wide mio-result tone-info");
      if (m.result) { out.appendChild(opResultLine(m.result)); }
      if (m.data && m.loadResult) { out.appendChild(opResultLine(m.loadResult)); }
      grid.appendChild(out);
    }
    panel.appendChild(grid);
  }

  // -- connection, login, polling ---------------------------------------------

  // Fixed wording only: neither the response body nor an exception text is ever shown.
  function failReason(f) {
    if (f.kind === "refused") { return "このセッションには表示する権限がなく、サーバーが要求を拒否しました（HTTP " + f.status + "）"; }
    if (f.kind === "timeout") { return "応答が " + (VIEW_TIMEOUT_MS / 1000) + " 秒以内に返りませんでした"; }
    if (f.kind === "network") { return "UI サーバーに接続できません"; }
    if (f.kind === "server") { return "サーバー側の一時的な失敗です（HTTP " + f.status + "）"; }
    if (f.kind === "missing") { return "取得先が見つかりません（HTTP " + f.status + "）。一時的な欠落か削除かは、この画面からは判別できません"; }
    if (f.kind === "rejected") { return "要求が受け付けられませんでした（HTTP " + f.status + "）"; }
    if (f.kind === "invalid") { return "応答の形式が不正だったため、表示に使いませんでした"; }
    return "表示側で応答を処理できませんでした";
  }

  function showConn() {
    var box = $("conn");
    clear(box);
    if (state.fail) {
      var f = state.fail;
      var rebooting = (f.kind === "network" || f.kind === "timeout") && rebootExpected();
      var text = rebooting ? REBOOT_EXPECTED + "更新は止まっています。" : "更新停止：" + failReason(f) + "。";
      if (f.kind === "refused") {
        text += "前回の内容は破棄しました。";
      } else if (state.model && state.lastOk) {
        text += "下の内容は、この画面が最後に取得できた " + new Date(state.lastOk).toLocaleTimeString("ja-JP") +
          "（" + age(state.lastOk) + "）の保存された前回表示です。現在の状態を確認できたものではありません。" +
          "この時刻は画面が取得した時刻で、各項目の観測時刻とは別です。自動で再試行しています。";
      } else {
        text += "表示できる前回データはありません。自動で再試行しています。";
      }
      add(box, el("p", rebooting ? "banner" : "banner bad", text));
      return text;
    } else if (state.lastOk) {
      add(box, el("span", "small", "最終取得：" + new Date(state.lastOk).toLocaleTimeString("ja-JP")));
    }
  }

  function request(method, path, body, token, timeoutMs) {
    var headers = { "Accept": "application/json" };
    var options = { method: method, credentials: "same-origin", cache: "no-store", headers: headers,
      redirect: "error", referrerPolicy: "no-referrer" };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
      headers["X-CSRF-Token"] = token || "";
      options.body = JSON.stringify(body || {});
    }
    var timer = null;
    if (timeoutMs && typeof AbortController === "function") {
      var controller = new AbortController();
      options.signal = controller.signal;
      timer = setTimeout(function () { controller.abort(); }, timeoutMs);
    }
    return fetch(path, options).then(function (response) {
      return response.json().then(function (data) {
        if (timer) { clearTimeout(timer); }
        return { status: response.status, data: data };
      }, function () {
        if (timer) { clearTimeout(timer); }
        return { status: response.status, data: {}, invalid: true };
      });
    }, function (error) { if (timer) { clearTimeout(timer); } throw error; });
  }

  function discardView() {
    state.gen++;
    state.epoch++; state.handoff = null;
    clearObservationFreshness();
    state.model = null;
    state.lastOk = null;
    state.fail = null;
    state.failing = false;
    state.open = {};
    state.tput = [];
    // Selection, filters and layout belong to the view that was just discarded (logout, 401, 403, 421).
    state.selectedIncident = null; state.incidentFilter = "all"; state.incidentSort = "severity"; state.socLayout = true;
    if (state.ops.apTimer) { clearTimeout(state.ops.apTimer); }
    if (state.ops.net.timer) { clearTimeout(state.ops.net.timer); }
    clear($("net-bar")); $("net-bar").hidden = true;
    state.ops = freshOps();
    Object.keys(SCREENS).forEach(function (n) { clear($("panel-" + n)); });
    clear($("conn"));
    state.announced = "";
    $("live").textContent = "";
  }

  function showRefused(status) {
    stopPolling();
    discardView();
    state.fail = { kind: "refused", status: status };
    $("tabs").hidden = true;
    $("panels").hidden = true;
    showConn();
    state.timer = setTimeout(poll, POLL_MS);
  }

  function showLogin(message) {
    stopPolling();
    state.gen++;
    state.csrf = null;
    discardView();
    $("login").hidden = false;
    $("tabs").hidden = true;
    $("panels").hidden = true;
    $("logout").hidden = true;
    $("viewbar").hidden = true;
    $("login-msg").textContent = message || "";
    return request("GET", "/api/session").then(function (r) {
      state.loginToken = r.data.login_token || null;
      if (r.data.authenticated) { state.csrf = r.data.csrf; showApp(); }
    }).catch(function () { $("login-msg").textContent = "UI サーバーに接続できません。"; });
  }

  function showApp() {
    $("login").hidden = true;
    $("tabs").hidden = false;
    $("panels").hidden = false;
    $("logout").hidden = false;
    $("viewbar").hidden = false;
    $("login-code").value = "";
    poll();
  }

  function stopPolling() { if (state.timer) { clearTimeout(state.timer); state.timer = null; } }

  function elapsedSince(start) {
    return Math.max(Date.now() - start.wall, performance.now() - start.monotonic);
  }

  function observationCurrent(name) {
    var reading = state.observationWindows[name || "observation"];
    return reading && !document.hidden && !state.fail && elapsedSince(reading.start) < reading.budget;
  }

  function clearObservationFreshness() {
    state.observationTimers.forEach(function (timer) { clearTimeout(timer); });
    state.observationTimers = [];
    state.observationWindows = {};
  }

  function armObservationFreshness(start) {
    clearObservationFreshness();
    // Charge time in flight independently against both readiness budgets.
    ["observation", "gateway_observation"].forEach(function (name) {
      var observation = section(name);
      var budget = observation && observation.valid_for_ms;
      var remaining = budget - elapsedSince(start);
      if (!observation || observation.status !== "ready" || document.hidden ||
          !Number.isInteger(budget) || budget > 2000 || remaining <= 0) { return; }
      state.observationWindows[name] = { start: start, budget: budget };
      state.observationTimers.push(setTimeout(function () {
        delete state.observationWindows[name];
        if (state.model) { render(); }
      }, remaining));
    });
  }

  function validModel(d) {
    return d !== null && typeof d === "object" && !Array.isArray(d) && d.schema === UI_MODEL_SCHEMA &&
      d.sections !== null && typeof d.sections === "object" && d.pending !== null && typeof d.pending === "object";
  }

  function fail(gen, kind, status) {
    if (gen !== state.gen) { return; }
    clearObservationFreshness();
    state.fail = { kind: kind, status: status };
    state.failing = true;
    if (state.model) { render(); }
    var said = showConn();
    if (said && said !== state.announced) { state.announced = said; $("live").textContent = said; }
    state.timer = setTimeout(poll, POLL_MS);
  }

  function poll() {
    stopPolling();
    var gen = ++state.gen;
    var started = { wall: Date.now(), monotonic: performance.now() };
    request("GET", "/api/view", null, null, VIEW_TIMEOUT_MS).then(function (r) {
      if (gen !== state.gen) { return; }
      try {
        if (r.status === 401) { showLogin(SESSION_ENDED); return; }
        if (r.status === 403 || r.status === 421) { showRefused(r.status); return; }
        if (r.status === 200) {
          if (r.invalid || !validModel(r.data)) { fail(gen, "invalid", 200); return; }
          state.model = r.data;
          state.lastOk = Date.now();
          state.failing = false;
          state.fail = null;
          armObservationFreshness(started);
          $("tabs").hidden = false;
          $("panels").hidden = false;
          render();
          showConn();
          if (state.screen === "recovery" && (!state.ops.records || Date.now() - state.ops.records.at > RECORDS_REFRESH_MS)) { loadRecords(); }
          if (netStale()) { loadNet(); }
          if (state.screen === "noc" && rcStale()) { loadRc(); }
          if (state.screen === "noc" && bwStale()) { loadBw(); }
          if (state.screen === "mio" && mioStale()) { loadMio(); }
          state.timer = setTimeout(poll, POLL_MS);
          return;
        }
        if (r.status === 404 || r.status === 410) { fail(gen, "missing", r.status); return; }
        if (r.status === 408 || r.status === 429 || r.status >= 500) { fail(gen, "server", r.status); return; }
        fail(gen, "rejected", r.status);
      } catch (e) { fail(gen, "internal"); }
    }, function (error) {
      fail(gen, error && error.name === "AbortError" ? "timeout" : "network");
    });
  }

  function selectTab(name, focus) {
    // A different screen starts at its top; the periodic re-render keeps the position.
    var current = $("panel-" + name);
    if (current && current.hidden) { window.scrollTo(0, 0); }
    var left = state.screen;
    state.screen = name;
    if (left !== name) {
      state.ops.confirm = null;
      if (name !== "noc") { hideAp(); }
      if (name === "recovery" && state.model) { loadRecords(); }
      if (name === "noc" && state.model) {
        state.ops.net.asking = false; state.ops.rc.asking = null; state.ops.rc.result = null; state.ops.bw.asking = null;
        loadNet(); loadRc(); loadBw();
      }
      if (name === "mio" && state.model) { state.ops.mio.asking = false; state.ops.mio.result = null; loadMio(); }
      repaint();
    }
    // The address follows the screen, so a reload stays where the operator is.
    if (window.history && window.location && window.location.hash !== "#" + name) { window.history.replaceState(null, "", "#" + name); }
    Object.keys(SCREENS).forEach(function (n) {
      var tab = $("tab-" + n);
      var on = n === name;
      tab.setAttribute("aria-selected", on ? "true" : "false");
      tab.tabIndex = on ? 0 : -1;
      $("panel-" + n).hidden = !on;
      if (on && focus) { tab.focus(); }
    });
  }

  /* Detail level and display mode: presentation only, kept in memory for this
     page. Neither changes a request or what the page may do. */
  var MODES = ["standard", "day", "night", "focus", "wall"];

  function applyView() {
    // Firefox on the pilot machine reports neither pointer nor any-pointer as
    // coarse while its touch screen works (2026-12-09 measurement), so a touch
    // screen is recognised by its touch points as well.
    var coarse = !!(window.matchMedia && window.matchMedia("(pointer: coarse)").matches) ||
      (typeof navigator !== "undefined" && navigator.maxTouchPoints > 0);
    var root = document.documentElement;
    if (root) { root.className = "view-" + state.view + " mode-" + state.mode + (coarse ? " pointer-coarse" : ""); }
    $("view-field").setAttribute("aria-pressed", state.view === "field" ? "true" : "false");
    $("view-analyst").setAttribute("aria-pressed", state.view === "analyst" ? "true" : "false");
    MODES.forEach(function (m) { $("mode-" + m).setAttribute("aria-pressed", state.mode === m ? "true" : "false"); });
  }

  function setView(view) { state.view = view; applyView(); }

  function wire() {
    var names = Object.keys(SCREENS);
    $("view-field").addEventListener("click", function () { setView("field"); });
    $("view-analyst").addEventListener("click", function () { setView("analyst"); });
    MODES.forEach(function (m) {
      $("mode-" + m).addEventListener("click", function () { state.mode = m; applyView(); });
    });
    if (window.matchMedia) {
      var mq = window.matchMedia("(pointer: coarse)");
      if (mq.addEventListener) { mq.addEventListener("change", applyView); }
    }
    applyView();
    document.addEventListener("visibilitychange", function () {
      if (!state.model) {
        if (!document.hidden && !$("login").hidden) { recheckSession(); }
        return;
      }
      clearObservationFreshness();
      if (document.hidden) { hideAp(); }
      render();
      if (!document.hidden) { poll(); }
    });
    names.forEach(function (name, index) {
      var tab = $("tab-" + name);
      tab.addEventListener("click", function () { selectTab(name, false); });
      tab.addEventListener("keydown", function (event) {
        var next = null;
        // The list is vertical on a wide screen and wraps across on a narrow one: both pairs move.
        if (event.key === "ArrowRight" || event.key === "ArrowDown") { next = names[(index + 1) % names.length]; }
        if (event.key === "ArrowLeft" || event.key === "ArrowUp") { next = names[(index + names.length - 1) % names.length]; }
        if (event.key === "Home") { next = names[0]; }
        if (event.key === "End") { next = names[names.length - 1]; }
        if (next) { event.preventDefault(); selectTab(next, true); }
      });
    });
    $("login-form").addEventListener("submit", function (event) {
      event.preventDefault();
      submitCode($("login-code").value);
    });
    $("logout").addEventListener("click", function () {
      request("POST", "/api/logout", {}, state.csrf).then(function () { showLogin("ログアウトしました。"); },
        function () { showLogin(""); });
    });
  }

  // The login form and the launcher's code take the same path: one POST, then the
  // app, or the form with the server's reason.
  function submitCode(code) {
    request("POST", "/api/login", { code: code }, state.loginToken).then(function (r) {
      if (r.status === 200 && r.data.authenticated) { state.csrf = r.data.csrf; showApp(); return; }
      var reason = r.data && r.data.error;
      showLogin(LOGIN_ERRORS[reason] || "ログインできませんでした。");
    }).catch(function () {
      $("login").hidden = false;
      $("login-msg").textContent = "UI サーバーに接続できません。";
    });
  }

  // A tab left on the login form when the launcher logged in from another tab:
  // the session cookie is shared, so the form gives way when the tab is shown again.
  function recheckSession() {
    var gen = state.gen;
    request("GET", "/api/session").then(function (r) {
      if (gen !== state.gen || $("login").hidden || !r.data.authenticated) { return; }
      state.csrf = r.data.csrf;
      showApp();
    }, function () {});
  }

  function begin() {
    request("GET", "/static/labels.json").then(function (r) {
      state.labels = r.data;
      return request("GET", "/api/session");
    }).then(function (r) {
      state.failing = false;
      state.fail = null;
      showConn();
      var code = launchCode;
      launchCode = null;
      if (r.data.authenticated) { state.csrf = r.data.csrf; showApp(); } else {
        state.loginToken = r.data.login_token || null;
        if (code) { submitCode(code); } else { $("login").hidden = false; }
      }
    }).catch(function () {
      state.failing = true;
      state.fail = { kind: "network" };
      showConn();
      setTimeout(begin, POLL_MS);
    });
  }

  function start() {
    wire();
    var asked = window.location && window.location.hash ? window.location.hash.slice(1) : "";
    if (Object.prototype.hasOwnProperty.call(SCREENS, asked)) { selectTab(asked, false); }
    begin();
  }

  if (typeof module !== "undefined" && module.exports) module.exports = {dashboardRows: dashboardRows, gatewaySnapshot: gatewaySnapshot, gatewayContext: gatewayContext};
  else document.addEventListener("DOMContentLoaded", start);
}());
