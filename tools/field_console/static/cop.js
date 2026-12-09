/*
 * OBSIDIAN Field COP, field view (the console's 「ダッシュボード」).
 *
 * Ported from the Field COP page (#535, branch design/523-field-cop at
 * 9b763f63, runtime/src/azazel_nexus_runtime/ui_static/app.js): the field
 * INTEGRATED screen with its headline, next step, four awareness tiles with
 * heat bars, what it touches, what is not known and the service map. The
 * functions keep their names and bodies; the changes are marked "console:".
 * It reads the same ui-model/1 document and labels.json.
 *
 * Every string from the server is written with textContent. No innerHTML,
 * eval or Function constructor. Nothing here performs an action on the node.
 */
(function () {
  "use strict";

  // console: page state for this view only. `go` switches the console's tab.
  var state = { labels: null, model: null, open: {}, go: null, rerender: null };

  // -- DOM helpers (textContent only) ---------------------------------------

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

  /* An icon from the inline sprite in index.html (Lucide). Decorative: the
     word beside it carries the meaning. */
  var SVG_NS = "http://www.w3.org/2000/svg";

  function icon(name, cls) {
    if (typeof document === "undefined" || !document.createElementNS) { return null; }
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

  // -- vocabulary ------------------------------------------------------------

  function word(value) {
    var entry = state.labels && Object.prototype.hasOwnProperty.call(state.labels.words, value)
      ? state.labels.words[value] : null;
    if (value === null || value === undefined) { return { ja: "値なし", tone: "unknown", en: "null" }; }
    if (!entry) { return { ja: "未定義の語", tone: "unknown", en: String(value) }; }
    return { ja: entry[0], tone: entry[1], en: String(value) };
  }

  function reasonText(code) {
    if (code === null || code === undefined) { return null; }
    var table = state.labels ? state.labels.reasons : {};
    return Object.prototype.hasOwnProperty.call(table, code) ? table[code] : "（説明未登録の理由コード）";
  }

  function badge(value, toneOverride) {
    var w = word(value);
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

  function text(value) {
    if (value === null || value === undefined) { return "なし"; }
    if (value === true) { return "はい"; }
    if (value === false) { return "いいえ"; }
    if (Array.isArray(value)) { return value.length ? value.map(text).join("、") : "なし"; }
    if (typeof value === "object") { return JSON.stringify(value); }
    return String(value);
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

  function when(label, value, missingReason) {
    var ms = toEpoch(value);
    if (ms === null) {
      return el("span", "when", label + "：なし" + (missingReason ? "（" + reasonText(missingReason) + "）" : ""));
    }
    var d = new Date(ms);
    return el("span", "when", label + "：" + d.toLocaleString("ja-JP") + "（" + age(ms) + "）");
  }

  function section(name) { return state.model && state.model.sections ? state.model.sections[name] : undefined; }

  function label(kind, value) {
    var table = state.labels && state.labels.summary && state.labels.summary[kind] ? state.labels.summary[kind] : {};
    if (value === null || value === undefined) { return "未観測"; }
    return Object.prototype.hasOwnProperty.call(table, value) ? table[value] : "（未登録：" + value + "）";
  }

  function basisOf(answer, code) {
    return ((answer || {}).basis || []).filter(function (b) { return b.code === code; })[0] || null;
  }

  /* console: the Field COP's five screens are not here. A screen maps to one of
     the console's views; the resource tile opens its breakdown on this view. */
  var CONSOLE_VIEW = { soc: "loop", sustainment: "loop", recovery: "loop", noc: "net" };

  function goButton(cls, screen) {
    var b = el("button", cls);
    b.type = "button";
    b.addEventListener("click", function () {
      if (screen === "resources") { state.open.resources = !state.open.resources; if (state.rerender) { state.rerender(); } return; }
      if (state.go && CONSOLE_VIEW[screen]) { state.go(CONSOLE_VIEW[screen]); }
    });
    return b;
  }

  /* The read model names the screens of the earlier six-screen page
     (ui-model/1 `next`). console: a step whose screen is not in this console
     opens its guided step instead. */
  var SCREEN_OF = { incidents: "soc", knowledge: "soc", noc: "noc" };
  var SOURCE_SCREEN = { noc: "noc", services: "sustainment", knowledge_status: "soc",
    mio_status: "soc", intake: "soc", explainer: "soc", recent: "soc" };

  function screenFor(item) {
    if (item.screen === "detail" && item.sources && SOURCE_SCREEN[item.sources[0]]) { return SOURCE_SCREEN[item.sources[0]]; }
    return item.screen ? SCREEN_OF[item.screen] || null : null;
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

  var UNIT_LOOK = {
    active: ["u-active", "●", "稼働"], activating: ["u-busy", "◐", "起動中"], deactivating: ["u-busy", "◑", "停止中"],
    reloading: ["u-busy", "◐", "再読込中"], inactive: ["u-idle", "○", "停止"], failed: ["u-failed", "■", "失敗"]
  };

  var TONE_RANK = { bad: 4, warn: 3, unknown: 2, info: 1, ok: 0 };

  function toneOf(status) { return word(status).tone; }

  function routesOf(fam) {
    var noc = section("noc");
    var up = noc && noc.snapshot && noc.snapshot.uplink ? noc.snapshot.uplink : {};
    var f = up[fam];
    if (!f || f.state !== "observed" || !f.value || !f.value.table_main) { return null; }
    return f.value.table_main.default_routes;
  }

  function unitsOf() {
    var services = section("services");
    return services && services.snapshot && Array.isArray(services.snapshot.units) ? services.snapshot.units : [];
  }

  function plainUnit(name) { return text(name).replace(/^azazel-/, "").replace(/\.service$/, ""); }

  function resourceGroup(g) { return g && g.status === "measured"; }

  function resourceCounts() {
    var r = section("resources");
    if (!r || !r.pressure) { return null; }
    var groups = [r.pressure.cpu, r.pressure.memory, r.pressure.io, r.memory, r.power, r.thermal, r.throttle];
    var read = groups.filter(resourceGroup).length;
    return { read: read, all: groups.length };
  }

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
    var units = unitsOf();
    var running = units.filter(function (u) { return u.active_state === "active"; }).length;
    var failed = units.filter(function (u) { return u.active_state === "failed"; });
    var total = basisOf(s.events, "open_incidents_total");
    var v4 = routesOf("ipv4"), v6 = routesOf("ipv6");
    function fam(n) { return n === null ? "不明" : n > 0 ? n + " 本" : "なし"; }
    var res = section("resources"), counts = resourceCounts();
    // console: the resource tile opens its breakdown here ("resources").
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
      { key: "resource", en: "RESOURCE", ja: "資源", status: counts ? res.status : "not_collected", screen: "resources",
        value: null, unit: "", note: counts ? "" : "電源・負荷・温度は未取得", levels: resourceLevels() }
    ].map(function (a) { a.tone = areaTone(a.key, a.status); return a; });
  }

  var TONE_ICON = { ok: "circle-check", warn: "triangle-alert", bad: "octagon-x", unknown: "circle-help", info: "info" };
  var AREA_ICON = { service: "server", security: "shield", network: "network", resource: "gauge" };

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
      rb.setAttribute("aria-expanded", state.open.resources ? "true" : "false");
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
    add(num, el("span", "aw-value" + (known ? (String(a.value).length > 7 ? " is-long" : "") : " is-unknown"), known ? String(a.value) : "NOT MEASURED"),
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

  function fieldHeadline(areas) {
    var top = areas.reduce(function (m, a) { return Math.max(m, TONE_RANK[a.tone] || 0); }, 0);
    var tone = Object.keys(TONE_RANK).filter(function (t) { return TONE_RANK[t] === top; })[0];
    var hit = areas.filter(function (a) { return TONE_RANK[a.tone] === top; }).map(function (a) { return a.ja; });
    var box = el("div", "headline tone-" + tone);
    var mark = el("span", "headline-mark");
    add(mark, icon(TONE_ICON[tone] || "circle-help", "ic-lg"));
    var body = el("div", "headline-body");
    add(body, el("p", "headline-text", HEADLINES[tone]),
      top >= TONE_RANK.unknown ? el("p", "headline-where", hit.join("・")) : null);
    var unk = el("span", "unk-chip");
    add(unk, icon("circle-help"), el("span", null, "分からないこと " + unknownItems(areas).length));
    add(box, mark, body, unk);
    return box;
  }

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

  function affected(areas) {
    var hit = areas.filter(function (a) { return a.tone === "bad" || a.tone === "warn"; });
    var box = el("article", "card field-affected tone-" + (hit.length ? hit[0].tone : "info"));
    box.appendChild(el("h3", null, "何に影響しているか"));
    var lines = [];
    unitsOf().filter(function (u) { return u.active_state === "failed"; }).forEach(function (u) {
      var group = SERVICE_GROUPS.filter(function (g) { return g[1].indexOf(u.unit) !== -1; })[0];
      lines.push("止まった unit：" + plainUnit(u.unit) + (group ? "（" + group[0] + "）" : ""));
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
     being a specialist. The page runs nothing. console: the incident step
     points to this console's 連携ループ instead of the SOC screen and its
     handoff package, which this console does not have. */
  var STEP_GUIDE = {
    read_model_unavailable: { who: "この端末で、またはこの画面を管理する人が", changes: false,
      expect: "状態の一覧が出れば、この画面の側の問題です。", otherwise: "エラーが出たら、その文をそのまま管理者か専門家に伝えてください。" },
    check_uplink: { who: "現場の担当者が", changes: false, expect: "ケーブル・無線・上流の機器の電源を、目で見て確かめます。", otherwise: "直らなければ、ネットワークの担当者に連絡してください。" },
    review_incidents_and_hand_off: { who: "現場の担当者が", changes: false, expect: "連携ループの画面で最近のインシデントを確かめ、ID と時刻を専門家に伝えます。", otherwise: "専門家と連絡が取れなければ、ID と時刻を記録して待ちます。Nexus は何も止めません。" },
    check_failed_units: { who: "管理者が", changes: false, expect: "止まった unit の名前を管理者に伝えます。", otherwise: "管理者がいなければ、名前と時刻を記録しておきます。" },
    enable_observers: { who: "管理者が（いなければ現場の担当者が）", changes: true, expect: "1〜2 分で、NOC と unit の表示が出ます。", otherwise: "出なければ、表示されたエラーを専門家に伝えてください。" },
    check_unreadable_sources: { who: "管理者が", changes: false, expect: "読めない情報源の名前が出ます。", otherwise: "直すには導入のやり直しが要ることがあります。専門家に相談してください。" },
    check_stale_sources: { who: "管理者が", changes: false, expect: "古くなった情報源を書く daemon が動いているか確かめます。", otherwise: "止まっていれば、専門家に伝えてください。" },
    continue_setup: { who: "管理者が", changes: true, expect: "セットアップの次の手順が 1 つ進みます。", otherwise: "失敗したら、表示された文をそのまま専門家に伝えてください。" },
    keep_monitoring: { who: "", changes: false, expect: "", otherwise: "" }
  };

  var NEXT_ICON = {
    read_model_unavailable: "eye", check_uplink: "wifi-off", review_incidents_and_hand_off: "send",
    check_failed_units: "server", enable_observers: "eye", check_unreadable_sources: "lock",
    check_stale_sources: "clock", continue_setup: "settings", keep_monitoring: "circle-check"
  };
  var NEXT_SHORT = {
    read_model_unavailable: "この画面が状態を読めない", check_uplink: "外への経路を確かめる",
    review_incidents_and_hand_off: "インシデントを専門家へ引き継ぐ", check_failed_units: "止まった機能を管理者に伝える",
    enable_observers: "観測を有効にする", check_unreadable_sources: "読めない情報を管理者に伝える",
    check_stale_sources: "古い情報を管理者に伝える", continue_setup: "セットアップを進める",
    keep_monitoring: "このまま見守る"
  };

  function fieldNext() {
    var s = state.model.summary || {};
    var a = s.next || { status: null, items: [] };
    var item = (a.items || [])[0];
    var box = el("article", "field-next tone-" + toneOf(a.status));
    box.appendChild(el("h3", "sr-only", "次に何をするか"));
    if (!item) {
      box.appendChild(el("p", "field-step", "この画面が求めている手順はありません。"));
      return box;
    }
    var g = STEP_GUIDE[item.code] || { who: "", changes: false, expect: "", otherwise: "" };
    var more = (a.items || []).length - 1;
    var to = screenFor(item);
    var okey = "field-cmd-" + item.code;
    var act = to ? goButton("primary field-go", to) : el("button", "primary field-go");
    act.type = "button";
    act.dataset.focusKey = "field-next";
    var words = el("span", "go-words");
    add(words, el("span", "go-kicker", "次にすること"), el("span", "field-step", NEXT_SHORT[item.code] || label("next", item.code)),
      el("span", "go-sub", (g.who ? "誰が：" + g.who.replace(/が$/, "") : "") + (more > 0 ? (g.who ? "・" : "") + "ほかに " + more + " 件" : "")));
    add(act, icon(NEXT_ICON[item.code] || "chevron-right", "ic-lg"), words, icon("chevron-right"));
    if (!to) { act.addEventListener("click", function () { state.open[okey] = true; if (state.rerender) { state.rerender(); } }); }
    box.appendChild(act);
    var guide = el("details", "field-cmd");
    var changes = !!item.command && (g.changes || /^sudo\b/.test(item.command));
    if (changes) { guide.className = "field-cmd changes"; }
    add(guide, el("summary", "field-cmd-kind", !item.command ? "手順と注意を見る"
        : changes ? "▲ 端末での手順を見る（ノードを変える操作です）" : "◆ 端末での手順を見る（読むだけの操作です）"),
      el("p", null, label("next", item.code)),
      item.command ? el("p", "small", changes ? "管理者の権限（sudo）が要ります。" : "何も変えません。") : null,
      item.command ? el("code", "cmd", item.command) : null,
      g.expect ? el("p", "small", (item.command ? "うまくいけば：" : "") + g.expect) : null,
      g.otherwise ? el("p", "small", (item.command ? "違ったら：" : "") + g.otherwise) : null);
    guide.open = state.open[okey] === true;
    guide.addEventListener("toggle", function () { state.open[okey] = guide.open; });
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
    ["監査", ["azazel-auditd.service"], "recovery"],
    ["観測", ["azazel-noc-observe.service", "azazel-units-observe.service"], "noc"]
  ];

  function unitChip(u, name) {
    var look = !u ? ["u-none", "？", "未観測"] : u.load_state === "not-loaded" ? ["u-none", "–", "読込なし"] :
      (UNIT_LOOK[u.active_state] || ["u-none", "？", "不明"]);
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
    var edgeNode = copNode("判断・執行", "Edge", edge.status || null, [edge.reason_code ? reasonText(edge.reason_code) : null], "soc");
    var mission = el("div", "smap-mission tone-unknown");
    add(mission, el("span", "smap-gname", "任務に必須のサービス"), badge("unknown"),
      el("span", "small", "依存関係も健全性も観測していません"));
    var observed = comm.status === "path_observed";
    add(map, up, link(observed ? "is-observed" : "is-unknown", observed ? "経路を観測" : "経路は未確認"), core,
      link(edge.status === "absent" || !edge.status ? "is-unknown" : "is-observed", "判断は Edge"), edgeNode);
    var box = el("article", "card smap-card tone-info");
    add(box, el("h3", null, "サービス状況図"), map, mission,
      el("p", "small", "線は製品の固定の構成で、観測した依存関係ではありません。各 unit の印は観測した状態です（● 稼働 ○ 停止 ■ 失敗 ？ 不明）。押すと関係する画面を開きます。"),
      services && services.source ? when("unit の観測時刻", services.source.written_at) : null);
    return box;
  }

  // The kernel's battery words (host_resources.BATTERY_STATUS_WORDS) in Japanese.
  var CHARGE_WORDS = { Charging: "充電中", Discharging: "放電中", "Not charging": "充電していない", Full: "満充電", Unknown: "状態不明" };

  /* console: the resource tile's breakdown, in place of the SUSTAINMENT screen.
     Every level the tile draws from, with the same heat bars and colours. */
  function resourceDetail() {
    var r = section("resources") || {};
    var box = el("article", "card field-resources tone-info");
    box.appendChild(el("h3", null, "資源の内訳"));
    var list = el("div", "heats heats-detail");
    var levels = resourceLevels();
    levels.filter(function (l) { return l.key !== "temp"; }).forEach(function (l) { list.appendChild(heatRow(l)); });
    var temp = levels.filter(function (l) { return l.key === "temp"; })[0];
    add(box, list, el("p", "aw-note heat-temp tone-" + temp.tone, "CPU の温度 " + temp.text));
    var power = r.power;
    if (resourceGroup(power)) {
      var mains = (power.mains || [])[0], bat = (power.batteries || [])[0];
      box.appendChild(el("p", "small", "電源：" + (mains ? (mains.online === true ? "AC 接続" : mains.online === false ? "AC なし" : "AC 不明") : "AC 不明") +
        (bat ? "・電池 " + (CHARGE_WORDS[bat.charge_state] || "状態不明") : "・電池なし")));
    }
    add(box,
      el("p", "small", "30% 未満は赤、60% 未満は黄、60% 以上は緑です。温度は CPU 自身の上限で色を決めます。読めなかった値は灰色で「未取得」と出し、緑にはしません。"),
      r.source ? when("資源の読取時刻", r.source.observed_at) : null);
    return box;
  }

  function fieldCop(panel) {
    var areas = awareness();
    var field = el("div", "field field-only");
    var row = el("div", "aw-row");
    areas.forEach(function (a) { row.appendChild(awarenessTile(a)); });
    var grid = el("div", "field-grid");
    add(grid, affected(areas), unknowns(areas));
    // Read order for a glance on a 563 px high screen: what is happening, what
    // to do, then the four areas; what it touches and what is not known follow.
    add(field, el("h3", "sr-only", "現場向けの状況"), fieldHeadline(areas), fieldNext(), row,
      state.open.resources ? resourceDetail() : null, grid, serviceMap());
    panel.appendChild(field);
  }

  /* One line for a screen reader when the state changes. */
  function summaryLine() {
    var areas = awareness();
    return "ダッシュボード：" + areas.map(function (a) {
      return a.ja + " " + (state.labels && state.labels.tones[a.tone] ? state.labels.tones[a.tone].ja : "不明");
    }).join("、");
  }

  var api = {
    /* Draw the dashboard into `panel` (its children are replaced). */
    render: function (panel, model, labels, hooks) {
      state.model = model;
      state.labels = labels;
      state.go = hooks && hooks.go;
      state.rerender = hooks && hooks.rerender;
      while (panel.firstChild) { panel.removeChild(panel.firstChild); }
      fieldCop(panel);
      return summaryLine();
    },
    // For tests (node): the colour rules without a page.
    levelTone: levelTone,
    resourceLevels: function (model) { state.model = model; return resourceLevels(); },
    areaTone: function (model, labels, key, status) { state.model = model; state.labels = labels; return areaTone(key, status); }
  };

  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
  else { window.FieldCop = api; }
}());
