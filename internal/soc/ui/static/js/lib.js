// Small helpers shared by all pages. Every string shown may come from an
// attacker: h() and svg() only ever create text nodes, and nothing in this
// folder uses innerHTML.
function build(e, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (typeof v === "function") e.addEventListener(k, v);
    else if (k === "value") e.value = v;
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) if (k != null && k !== false && k !== "") e.append(k instanceof Node ? k : String(k));
  return e;
}
export const h = (tag, props, ...kids) => build(document.createElement(tag), props, kids);
export const svg = (tag, props, ...kids) => build(document.createElementNS("http://www.w3.org/2000/svg", tag), props, kids);
export const $ = (id) => document.getElementById(id);

// --- the interface of the server

export class SignedOut extends Error {}
export class Failure extends Error {
  constructor(message, code) { super(message); this.code = code; }
}
export async function api(path, method = "GET", body) {
  let r;
  try {
    r = await fetch("/api/v1" + path, { method, headers: { "Content-Type": "application/json", "X-Tameng": "1" }, body: body && JSON.stringify(body) });
  } catch { throw new Failure("The server does not answer.", "offline"); }
  const data = r.status === 204 ? {} : await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/login") throw new SignedOut("Not signed in.");
  if (!r.ok) {
    const say = data.error?.message || `The request failed with status ${r.status}.`;
    throw new Failure(say[0].toUpperCase() + say.slice(1) + (/[.?!]$/.test(say) ? "" : "."), data.error?.code);
  }
  return data;
}
// Turns { q: "x", empty: "" } into "?q=x".
export function query(o) {
  const q = new URLSearchParams(Object.entries(o).filter(([, v]) => v != null && v !== ""));
  return q.size ? "?" + q : "";
}

// --- numbers and times

export const num = (n) => Number(n || 0).toLocaleString("en-US");
export const count = (n, one, many = one + "s") => `${num(n)} ${n === 1 ? one : many}`;
export const pct = (n) => Math.round((n || 0) * 100) + "%";
export const compact = (n) => (n < 10000 ? num(n) : Number(n).toLocaleString("en-US", { notation: "compact", maximumFractionDigits: 1 }));
export function bytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  for (n = n || 0; n >= 1000 && i < 4; i++) n /= 1000;
  return (n < 10 && i ? n.toFixed(1) : Math.round(n)) + " " + u[i];
}
export function length(s) {
  if (s == null || !isFinite(s)) return "–";
  if (s > 0 && s < 1e-6) return Math.round(s * 1e9) + " ns";
  if (s < 0.001) return +(s * 1e6).toFixed(s < 1e-5 ? 1 : 0) + " µs";
  if (s < 1) return Math.round(s * 1000) + " ms";
  if (s < 90) return +s.toFixed(s < 10 ? 1 : 0) + " s";
  if (s < 5400) return Math.round(s / 60) + " min";
  if (s < 172800) return Math.round(s / 3600) + " h";
  return count(Math.round(s / 86400), "day");
}
export function ago(t) {
  if (!t || t.startsWith?.("0001")) return "never";
  const s = (Date.now() - new Date(t)) / 1000;
  return Math.abs(s) < 5 ? "just now" : s < 0 ? "in " + length(-s) : length(Math.max(1, Math.floor(s))) + " ago";
}
export const clock = (t) => new Date(t).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "medium" });
export const hour = (t, seconds) => new Date(t).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined });
// The time of day, with the date when it is not from today.
export function when(t, seconds = true) {
  const d = new Date(t), today = new Date().toDateString() === d.toDateString();
  return h("time", { datetime: d.toISOString(), title: clock(t), class: "when" }, today ? "" : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + ", ", hour(t, seconds));
}

// --- severities: the colours were checked for the common kinds of colour
// blindness, and a word always stands next to them

export const LEVELS = ["informational", "low", "medium", "high", "critical"];
export const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
export const words = (s) => cap(String(s).replaceAll(/[-_]/g, " "));
export function severity(l) {
  const n = typeof l === "number" ? l : LEVELS.indexOf(l);
  return h("span", { class: "sev" }, h("i", { class: "swatch s" + n, "aria-hidden": "true" }), cap(LEVELS[n] || "?"));
}
export const swatch = (cls) => h("i", { class: "swatch " + cls, "aria-hidden": "true" });
export const lamp = (state, ...text) => h("span", { class: "lamp " + state }, ...text);

// --- building blocks

export const mono = (...t) => h("span", { class: "mono" }, ...t);
export const soft = (...t) => h("span", { class: "soft" }, ...t);
export const empty = (...t) => h("p", { class: "empty" }, ...t);
export const link = (to, ...t) => h("a", { href: "#/" + to }, ...t);
export const button = (label, click, cls = "do quiet") => h("button", { type: "button", class: cls, click }, label);
export const heading = (title, lead, ...right) => h("div", { class: "heading" }, h("div", {}, h("h1", {}, title), lead && h("p", { class: "soft" }, lead)), h("div", { class: "right" }, ...right));
export const facts = (...rows) => h("dl", { class: "facts" }, rows.filter(Boolean).map(([k, ...v]) => h("div", {}, h("dt", {}, k), h("dd", {}, ...v))));
export const pairs = (...rows) => h("dl", { class: "health" }, rows.filter(Boolean).map(([k, ...v]) => [h("dt", {}, k), h("dd", {}, ...v)]));

export function panel(title, props, ...kids) {
  const { note, tools, cls = "" } = props || {};
  return h("section", { class: "panel " + cls }, h("header", {}, h("h2", {}, title), h("p", { class: "soft" }, note || ""), tools), ...kids);
}
// A heading that starts with # marks a column of numbers. go(row) names the
// page that belongs to a row; it is also the link in its first cell.
export function table(head, rows, go) {
  const cls = head.map((x) => (x[0] === "#" ? "num" : ""));
  return h("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": "Table" }, h("table", {},
    h("thead", {}, h("tr", {}, head.map((x, n) => h("th", { scope: "col", class: cls[n] }, x.replace("#", ""))))),
    h("tbody", {}, rows.map((r, i) => {
      const to = go?.(i);
      return h("tr", to ? { class: "go", click: (e) => { if (!e.target.closest("a,button,input,select") && getSelection().isCollapsed) location.hash = "#/" + to; } } : {}, r.map((c, n) => h("td", { class: cls[n] }, to && n === 0 ? h("a", { href: "#/" + to, class: "first" }, c) : c)));
    }))));
}

// --- filters: they live in the address, so a view can be shared and kept

export function filters(ctx, fields) {
  const read = (form) => ctx.set(Object.fromEntries([...new FormData(form)]));
  const form = h("form", { class: "filters", submit: (e) => { e.preventDefault(); read(form); } },
    fields.filter(Boolean).map((f) => h("label", { class: f.options ? "" : "text" }, h("span", {}, f.label), f.options
      ? pick(f.name, f.options, ctx.q.get(f.name) ?? f.value ?? "", () => read(form))
      : h("input", { name: f.name, type: "search", value: ctx.q.get(f.name) || "", placeholder: f.hint, autocomplete: "off", spellcheck: "false", change: () => read(form), search: () => read(form) }))));
  return form;
}
export const pick = (name, options, value, change) => {
  const s = h("select", { name, change }, Object.entries(options).map(([k, v]) => h("option", { value: k }, v)));
  s.value = value;
  // What a script has set may be none of our choices. It must not be lost only
  // because somebody changes another field of the form.
  if (value != null && value !== "" && s.selectedIndex < 0) { s.append(h("option", { value }, String(value))); s.value = value; }
  return s;
};
export const RANGES = { "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" };
export const choice = (options, current, go, label) => h("div", { class: "choice", role: "group", "aria-label": label }, Object.entries(options).map(([k, v]) => h("button", { type: "button", "aria-pressed": String(k === current), click: () => go(k) }, v)));
export const range = (ctx, first = "24h") => choice(RANGES, ctx.q.get("range") || first, (k) => ctx.set({ range: k }), "Time range");

export const PAGE = 50;
export function pager(ctx, total, size = PAGE) {
  const at = Number(ctx.q.get("offset") || 0);
  if (total <= size) return h("p", { class: "pager soft" }, total ? `${num(total)} in total` : "");
  return h("div", { class: "pager" }, soft(`${num(at + 1)} to ${num(Math.min(total, at + size))} of ${num(total)}`),
    h("button", { type: "button", class: "do quiet", disabled: at === 0, click: () => ctx.set({ offset: at > size ? at - size : "" }, true) }, "Previous"),
    h("button", { type: "button", class: "do quiet", disabled: at + size >= total, click: () => ctx.set({ offset: at + size }, true) }, "Next"));
}

// Pages with several parts: the part is the piece of the address after the page.
export const tabs = (page, current, parts) => h("nav", { class: "tabs", "aria-label": "Parts of this page" }, Object.entries(parts).filter(([, v]) => v).map(([k, v]) => h("a", { href: "#/" + page + (k ? "/" + k : ""), "aria-current": k === current && "page" }, v)));

// --- dialogs

export function dialog(title, ...kids) {
  const d = h("dialog", { class: "dialog", close: () => d.remove(), "aria-label": title }, h("h2", {}, title), ...kids);
  document.body.append(d);
  d.showModal();
  return d;
}
// Asks for the fields and calls run(values). What run throws is shown in the
// dialog, which stays open.
export function ask(title, { about, fields = [], go = "Save", danger }, run) {
  const error = h("p", { class: "error", role: "alert" });
  const submit = h("button", { class: "do" + (danger ? " danger" : "") }, go);
  const form = h("form", { class: "fields", submit: async (e) => {
    e.preventDefault();
    submit.disabled = true; error.textContent = "";
    const v = Object.fromEntries(new FormData(form));
    for (const f of fields.filter(Boolean)) { if (f.type === "number") v[f.name] = Number(v[f.name] || 0); if (f.type === "checkbox") v[f.name] = !!v[f.name]; }
    try { await run(v); d.close(); } catch (err) { error.textContent = err.message; } finally { submit.disabled = false; }
  } }, about && h("p", { class: "soft" }, about), fields.filter(Boolean).map(field), error, h("div", { class: "end" }, submit, button("Cancel", () => d.close())));
  const d = dialog(title, form);
  (form.querySelector("input,textarea,select") || submit).focus();
  return d;
}
export function field(f) {
  const id = "f-" + f.name;
  const input = f.options ? pick(f.name, f.options, f.value ?? Object.keys(f.options)[0])
    : f.type === "textarea" ? h("textarea", { name: f.name, rows: f.rows || 4, spellcheck: "false", value: f.value || "", required: f.required })
    : f.type === "checkbox" ? h("input", { type: "checkbox", name: f.name, checked: !!f.value })
    : h("input", { name: f.name, type: f.type || "text", value: f.value ?? "", required: f.required, min: f.min, max: f.max, minlength: f.minlength, placeholder: f.placeholder, autocomplete: f.autocomplete || "off", spellcheck: "false", inputmode: f.inputmode });
  input.id = id;
  if (f.list) input.setAttribute("list", id + "-list");
  return h("div", { class: "field" + (f.type === "checkbox" ? " tick" : "") }, h("label", { for: id }, f.label), input, f.list && h("datalist", { id: id + "-list" }, f.list.map((v) => h("option", { value: v }))), f.hint && h("p", { class: "soft" }, f.hint));
}
export function copyable(text) {
  const b = button("Copy", async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; } catch { getSelection().selectAllChildren(box); b.textContent = "Selected, now copy it"; }
  });
  const box = h("pre", { tabindex: "0" }, text);
  return h("div", { class: "copyable" }, box, b);
}
// Shows something that can never be shown again.
export const once = (title, about, ...texts) => { const d = dialog(title, h("p", { class: "soft" }, about), texts.map((t) => (typeof t === "string" ? copyable(t) : t)), h("div", { class: "end" }, button("Done", () => d.close(), "do"))); };

// --- roles, each may do what the ones before it may do

const RANK = { viewer: 1, analyst: 2, responder: 3, admin: 4 };
let mine = 0;
export const setRole = (r) => { mine = RANK[r] || 0; };
export const may = (role) => mine >= RANK[role];
