// Drives the real app.js as the console launcher opens it (#login=<code>), against a
// stub DOM, window and fetch. Prints one JSON object: the ordered events and the outcome.
const fs = require("fs"), vm = require("vm");
const [,, jsPath, labelsPath, hash, sessionKind, loginStatus] = process.argv;
const LABELS = JSON.parse(fs.readFileSync(labelsPath, "utf8"));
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
  get attributes() { return Object.keys(this.attrs).map(name => ({ name, value: this.attrs[name] })); }
  setAttribute(k, v) { this.attrs[k] = String(v); } getAttribute(k) { return this.attrs[k]; } removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { this.ls[t] = f; } focus() {} closest() { return null; } querySelectorAll() { return []; }
}
const events = [], listeners = {}, nodes = {};
const doc = { hidden: false, getElementById: id => nodes[id] || (nodes[id] = new N(id)), createElement: t => new N(t),
  createTextNode: s => { const n = new N("#t"); n.nodeValue = String(s); return n; },
  addEventListener: (type, f) => { listeners[type] = f; } };
const loc = { hash: hash === "-" ? "" : hash, pathname: "/" };
const history = { replaceState: (s, t, url) => { events.push({ replace: url, hash_before: loc.hash }); loc.hash = ""; } };
const sandbox = { document: doc, console, performance: { now: () => 0 },
  window: { scrollY: 0, scrollTo() {}, location: loc, history: history },
  setTimeout: () => 0, clearTimeout: () => {}, Date, AbortController, Promise, JSON, Object, Array, Math, String, Number, isNaN, isFinite, Error };
const ok = b => ({ status: 200, body: b });
const routes = {
  "/static/labels.json": () => ok(LABELS),
  "/api/session": () => ok(sessionKind === "authenticated" ? { authenticated: true, csrf: "c" } : { authenticated: false, login_token: "t" }),
  "/api/login": () => (loginStatus === "200" ? ok({ authenticated: true, csrf: "c" }) : { status: Number(loginStatus), body: { error: "login_refused" } }),
  "/api/view": () => ({ status: 503, body: {} }),
};
sandbox.fetch = async (p, o) => {
  events.push({ fetch: p, method: o.method, body: o.body || null, hash_at_request: loc.hash });
  const r = routes[p](); return { status: r.status, json: async () => r.body };
};
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(jsPath, "utf8"), sandbox);
(async () => {
  listeners.DOMContentLoaded();
  for (let i = 0; i < 40; i++) await new Promise(r => setImmediate(r));
  process.stdout.write(JSON.stringify({ events, hash_after: loc.hash, login_hidden: doc.getElementById("login").hidden,
    login_msg: doc.getElementById("login-msg").textContent, logout_hidden: doc.getElementById("logout").hidden,
    code_field: doc.getElementById("login-code").value }) + "\n");
})().catch(e => { process.stdout.write(JSON.stringify({ harness_error: String(e && e.stack || e) }) + "\n"); });
