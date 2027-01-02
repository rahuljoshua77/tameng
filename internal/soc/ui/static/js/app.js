import { $, h, api, SignedOut, setRole, may, query, button, field, ask, once, panel, empty, count, LEVELS } from "./lib.js";
import { merge } from "./charts.js";
import { tape } from "./tape.js";
import { overview, incidents, alerts, timeline, events } from "./watch.js";
import { logins, network, endpoints } from "./areas.js";
import { response, reputation } from "./respond.js";
import { rules, coverage, intelligence } from "./rules.js";
import { assets, health, audit, settings } from "./manage.js";
import { vulnerabilities } from "./vulns.js";

const pages = { overview, incidents, alerts, timeline, events, logins, network, endpoints, vulnerabilities, response, reputation, rules, coverage, intelligence, assets, health, audit, settings };
const NAV = [
  ["overview", "Overview"], ["incidents", "Incidents"], ["alerts", "Alerts"], ["timeline", "Attack timeline"], ["events", "Events"], null,
  ["logins", "Logins"], ["network", "Network"], ["endpoints", "Endpoints"], ["vulnerabilities", "Vulnerabilities"], null,
  ["response", "Response"], ["reputation", "Reputation"], ["intelligence", "Threat intelligence"], null,
  ["rules", "Detection rules"], ["coverage", "ATT&CK coverage"], null,
  ["assets", "Assets"], ["health", "System health"], ["audit", "Audit log", "admin"], ["settings", "Settings"]];
let me = null, busy = false, seq = 0, since = 0, drawn = "", stop = null;

// An address that somebody has typed or cut off may not decode; it is taken as it is.
const plain = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
function here() {
  const [path, q] = location.hash.replace(/^#\/?/, "").split("?");
  const [page, ...rest] = path.split("/");
  return { page: pages[page] ? page : "overview", id: rest.length ? plain(rest.join("/")) : "", q: new URLSearchParams(q) };
}

let kept = false; // the message belongs to the page that is about to come
const ctx = {
  me: null, q: null, id: "", refresh: () => refresh(),
  // Changes filters. Anything but turning a page starts at the first page.
  set(changes, turning) {
    const { page, id, q } = here();
    if (!turning) { q.delete("offset"); q.delete("cursor"); }
    for (const [k, v] of Object.entries(changes)) v === "" || v == null ? q.delete(k) : q.set(k, v);
    const to = "#/" + page + (id ? "/" + encodeURIComponent(id) : "") + query(Object.fromEntries(q));
    if (to !== location.hash) location.hash = to;
  },
  go: (to) => { location.hash = "#/" + to; },
  say,
  // Runs one change, tells how it ended and shows the new state.
  async act(fn, done) {
    if (busy) return;
    busy = true;
    try { const r = await fn(); say(typeof done === "function" ? done(r) : done || ""); } catch (e) { if (e instanceof SignedOut) return door(); say(e.message, true); } finally { busy = false; }
    refresh();
  },
  // The same behind a dialog; a failure is shown there.
  // It stays when the change leads to another page.
  ask: (title, how, run, done) => ask(title, how, async (v) => { const from = location.hash, r = await run(v); kept = location.hash !== from; say(typeof done === "function" ? done(r) || "" : done || ""); refresh(); }),
  // For a page that keeps something running, until the next one is shown.
  until: (f) => { stop = f; },
};
function say(text, bad) { $("notice").textContent = text; $("notice").className = bad ? "bad" : ""; }

// What happened in the last 24 hours, on every page. A column leads to the
// course of the attacks in it, or to its events when nothing was noticed.
const strip = tape($("tape"), "Events and alerts of the last 24 hours", (p, step) => ctx.go((p.cls ? "timeline" : "events") + query({ from: new Date(p.time).toISOString(), to: new Date(+new Date(p.time) + step).toISOString() })));
const all = (p) => Object.entries(p || {}).reduce((n, [k, v]) => n + (k === "time" ? 0 : v), 0);
function stretch(day) {
  const alerts = new Map(merge(day.alerts).map((p) => [p.time, p]));
  strip(merge(day.events).map((p) => {
    const a = alerts.get(p.time), worst = LEVELS.findLastIndex((l) => a?.[l] > 0), n = all(p);
    return { time: p.time, n, cls: worst < 0 ? "" : "s" + worst, lines: [count(n, "event"), worst < 0 ? "Nothing was noticed" : `${count(all(a), "alert")}, at most ${LEVELS[worst]}`] };
  }));
}

// The header stays dark as long as everything works. Light means that somebody
// has to do something, so it answers one question: can the detection be trusted?
function frame(o, page) {
  const bad = o.problems.filter((p) => p.level === "critical"), warn = o.problems.length - bad.length;
  $("bar").className = bad.length ? "broken" : o.automatic_response_paused ? "paused" : "";
  $("state").replaceChildren(h("a", { href: "#/health" }, h("b", {}, bad.length ? "Detection is limited" : "Detection is working")),
    bad.length ? h("span", {}, bad[0].text) : o.automatic_response_paused ? h("span", {}, "Automatic measures are paused.") : warn > 0 ? h("a", { href: "#/health", class: "wait" }, count(warn, "warning")) : "");
  $("who").replaceChildren(h("a", { href: "#/settings" }, me.name), button("Sign out", async () => { try { await api("/logout", "POST"); } catch { /* the session has ended already */ } door(); }, "link"));
  const urgent = o.open_by_severity.critical || 0, badge = { incidents: [o.open, urgent ? "hot" : ""], response: [o.waiting_actions, "wait"], health: [o.problems.length, bad.length ? "hot" : "wait"] };
  $("rail").replaceChildren(...NAV.filter((n) => !n || !n[2] || may(n[2])).map((n) => (n ? h("a", { href: "#/" + n[0], "aria-current": n[0] === page && "page" }, n[1], badge[n[0]]?.[0] > 0 && h("b", { class: badge[n[0]][1] }, badge[n[0]][0])) : h("hr"))));
}

async function refresh() {
  const mine = ++seq, { page, id, q } = here(), place = page + "/" + id, fresh = drawn !== place;
  Object.assign(ctx, { id, q, me });
  since = Date.now();
  const slow = fresh && setTimeout(() => { if (mine === seq) $("view").replaceChildren(h("p", { class: "empty", role: "status" }, "Loading…")); }, 250);
  try {
    const range = page === "overview" ? q.get("range") || "24h" : "24h";
    const [o, day] = await Promise.all([api("/overview" + query({ range })), range === "24h" ? null : api("/overview?range=24h")]);
    ctx.overview = o;
    let after = null;
    // Each round has its own, so that a slow one cannot hand what it keeps running to a newer one.
    const nodes = await pages[page]({ ...ctx, until: (f) => { after = f; } }, id);
    if (mine !== seq) return after?.(); // a newer refresh already won
    stop?.(); stop = after;
    show(true); frame(o, page); stretch(day || o);
    $("view").dataset.page = page;
    $("view").replaceChildren(...nodes.filter(Boolean));
    document.title = (nodes[0]?.querySelector?.("h1")?.textContent || "Overview") + " – Tameng";
    if (fresh) scrollTo(0, 0);
    // On a narrow screen the sections are one row; the present one is in sight.
    if (drawn !== place) $("rail").scrollLeft = ($("rail").querySelector("[aria-current]")?.offsetLeft || 0) - innerWidth / 3;
    drawn = place;
  } catch (e) {
    if (e instanceof SignedOut) return door();
    if (mine !== seq) return;
    show(true);
    if (fresh) { stop?.(); stop = null; $("view").replaceChildren(panel(e.code === "not_found" ? "This does not exist, or not any more" : "This could not be loaded", {}, empty(e.message, " "), h("p", { class: "body" }, button("Try again", refresh)))); }
    else say(e.message, true);
  } finally { clearTimeout(slow); if (mine === seq) since = 0; }
}
addEventListener("hashchange", () => { if (!kept) say(""); kept = false; refresh(); });
$("find").addEventListener("submit", (e) => { e.preventDefault(); const v = $("find-text").value.trim(); if (v) { $("find-text").value = ""; ctx.go("reputation/" + encodeURIComponent(v)); } });

// --- the door: login, second factor, first password

let outside = false; // the login form is there; do not draw it again under somebody who types
function show(inside) {
  outside = !inside; $("app").hidden = !inside; $("door").hidden = inside;
  if (inside) $("door-form").replaceChildren(); // the password that was typed does not stay in the page
}
function door() {
  if (outside) return;
  seq++; stop?.(); stop = null; me = null; drawn = "";
  document.querySelectorAll("dialog").forEach((d) => d.close());
  show(false);
  entry([{ name: "name", label: "Name", autocomplete: "username", required: true }, { name: "password", label: "Password", type: "password", autocomplete: "current-password", required: true }], "Sign in", signIn,
    "The first password of admin was printed when the server started for the first time.");
}
function entry(fields, go, run, hint) {
  const error = h("p", { class: "error", role: "alert" }), send = h("button", { class: "do" }, go);
  const form = h("form", { submit: async (e) => {
    e.preventDefault();
    send.disabled = true; error.textContent = "";
    try { await run(Object.fromEntries(new FormData(form)), form); } catch (err) { error.textContent = err.message; } finally { send.disabled = false; }
  } }, fields.map(field), send, error, hint && h("p", { class: "hint" }, hint));
  $("door-form").replaceChildren(form);
  form.querySelector("input").focus();
}
async function signIn(v) {
  try { me = await api("/login", "POST", v); } catch (e) {
    if (e.code !== "code") throw e;
    return entry([{ name: "code", label: "Code from your authenticator app", inputmode: "numeric", autocomplete: "one-time-code", required: true }], "Continue", (c) => signIn({ ...v, code: c.code }));
  }
  enter(v.password);
}
function enter(password) {
  setRole(me.role);
  if (!me.must_change_password) return refresh();
  entry([{ name: "new", label: "Choose your own password", type: "password", autocomplete: "new-password", minlength: 12, required: true, hint: "At least 12 characters." }, { name: "again", label: "The same again", type: "password", autocomplete: "new-password", required: true }], "Save and continue", async (v) => {
    if (v.new !== v.again) throw new Error("The two passwords are different.");
    if (password == null) throw new Error("Sign in again first.");
    await api("/me/password", "POST", { old: password, new: v.new });
    me = await api("/login", "POST", { name: me.name, password: v.new });
    refresh();
  });
}

// Do not redraw under someone who is typing, reading a selection or using the
// keyboard inside the page. A round that is still loading is given a minute: a
// newer one would throw its result away, and a slow server would show nothing.
setInterval(() => {
  if (!$("app").hidden && !busy && Date.now() - since > 60000 && !document.hidden && !document.querySelector("dialog") && getSelection().isCollapsed && !$("view").querySelector(":focus-visible, [data-still]")) refresh();
}, 10000);

try { me = await api("/me"); if (me.must_change_password) door(); else enter(); } catch (e) { if (e instanceof SignedOut) door(); else { show(false); $("door-form").replaceChildren(h("p", {}, e.message), button("Try again", () => location.reload(), "do")); } }
