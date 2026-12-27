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
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) e.append(k instanceof Node ? k : String(k));
  return e;
}
export const h = (tag, props, ...kids) => build(document.createElement(tag), props, kids);
export const svg = (tag, props, ...kids) => build(document.createElementNS("http://www.w3.org/2000/svg", tag), props, kids);
export const $ = (id) => document.getElementById(id);

export class SignedOut extends Error {}
export async function api(path, method = "GET", body) {
  const r = await fetch(path, { method, headers: { "Content-Type": "application/json", "X-Tameng": "1" }, body: body && JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/api/login") throw new SignedOut("Not signed in.");
  if (!r.ok) throw new Error(data.error || "The request failed.");
  return data;
}

export const num = (n) => Number(n || 0).toLocaleString("en-US");
export const count = (n, one, many = one + "s") => `${num(n)} ${n === 1 ? one : many}`;
export const pct = (n) => Math.round((n || 0) * 100) + "%";
export const share = (part, all) => { const p = all ? part * 100 / all : 0; return (p > 0 && p < 10 ? p.toFixed(p < .1 ? 2 : 1) : Math.round(p)) + "%"; };
export const ms = (n) => (n >= 1 ? n.toFixed(n < 10 ? 1 : 0) + " ms" : Math.round(n * 1000) + " µs");
export const compact = (n) => (n < 10000 ? num(n) : Number(n).toLocaleString("en-US", { notation: "compact", maximumFractionDigits: 1 }));
export function ago(t) {
  const s = (Date.now() - new Date(t)) / 1000;
  if (s < 5) return "just now";
  if (s < 60) return Math.floor(s) + " s ago";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return count(Math.floor(s / 86400), "day") + " ago";
}
export const clock = (t) => new Date(t).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
export const hour = (t, seconds) => new Date(t).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined });

// What happened to a request, in the order in which it gets more serious. The
// colours were checked for the common kinds of colour blindness, and a word
// always stands next to them.
export const OUTCOME = {
  observe: { name: "Recorded", cls: "o1", key: "recorded" },
  slow: { name: "Delayed", cls: "o2", key: "delayed" },
  deny: { name: "Refused", cls: "o3", key: "refused" },
  block: { name: "Blocked", cls: "o4", key: "blocked" },
};
export function outcome(e) {
  const o = OUTCOME[e.action] || OUTCOME.observe;
  if (e.refused && (e.action === "observe" || e.action === "slow" || !e.action)) return { ...OUTCOME.deny, name: "Answer withheld" };
  if (!e.refused && (e.action === "deny" || e.action === "block")) return { ...o, name: o === OUTCOME.block ? "Would be blocked" : "Would be refused" };
  return o;
}
export const swatch = (cls) => h("i", { class: "swatch " + cls, "aria-hidden": "true" });

export function panel(title, props, ...kids) {
  const { note, tools, cls = "" } = props || {};
  return h("section", { class: "panel " + cls }, h("header", {}, h("h2", {}, title), note && h("p", { class: "soft" }, note), tools), ...kids);
}
// A heading that starts with # marks a numeric column.
export function table(head, rows, onRow) {
  const cls = head.map((x) => (x[0] === "#" ? "num" : ""));
  return h("div", { class: "scroll", tabindex: "0" }, h("table", {},
    h("thead", {}, h("tr", {}, head.map((x, n) => h("th", { scope: "col", class: cls[n] }, x.replace("#", ""))))),
    h("tbody", {}, rows.map((r, i) => h("tr", onRow ? { class: "go", click: (e) => { if (!e.target.closest("a,button")) onRow(i); } } : {}, r.map((c, n) => h("td", { class: cls[n] }, c)))))));
}
// Asks before something that changes what the gateway does.
export function sure(title, about, go, danger, run) {
  const d = h("dialog", { class: "dialog", close: () => d.remove(), "aria-label": title }, h("h2", {}, title), h("p", { class: "soft" }, about),
    h("div", { class: "end" }, h("button", { type: "button", class: "do" + (danger ? " danger" : ""), click: () => { d.close(); run(); } }, go), h("button", { type: "button", class: "do quiet", click: () => d.close() }, "Cancel")));
  document.body.append(d);
  d.showModal();
}
export const mono = (t) => h("span", { class: "mono" }, t);
export const soft = (...t) => h("span", { class: "soft" }, ...t);
export const level = (i) => h("span", { class: "level " + i.level, title: "Priority " + i.priority + " of 100" }, i.level);
