// What is done about it: measures, blocks, policies, protection, reputation.
import { h, api, query, num, count, ago, when, lamp, mono, soft, empty, link, button, heading, facts, panel, table, filters, pager, PAGE, LEVELS, words, cap, may, tabs, pct } from "./lib.js";
import { incidentTable, matches, entity } from "./watch.js";
import { bars } from "./charts.js";

const STATE = { proposed: ["wait", "Waiting for you"], refused: ["off", "Refused by a safeguard"], rejected: ["off", "Rejected"], queued: ["wait", "About to run"], running: ["wait", "Running"], done: ["good", "Active"], failed: ["bad", "Failed"], undoing: ["wait", "Being undone"], undone: ["off", "Undone"], expired: ["off", "Ended"] };
const target = (v) => h("span", { class: "mono" + (v.length < 46 ? " whole" : "") }, v);
const TIMES = { 15: "15 minutes", 60: "1 hour", 240: "4 hours", 1440: "1 day", 10080: "7 days", 43200: "30 days" };
const TARGET = { ip: ["Address", "203.0.113.5"], network: ["Network", "203.0.113.0/24"], user: ["User"], session: ["Session"], host: ["Machine"], process: ["Process"], text: ["Channel"] };
let kinds = null;
export const allKinds = async () => (kinds ||= await api("/actions/kinds"));
export const kindName = (id) => kinds?.find((k) => k.id === id)?.name || words(id);

// Asks for a measure. Responders may run it at once, analysts only propose it.
export async function propose(ctx, { incident, kind, target, agent, name }) {
  const list = await allKinds(), k = list.find((x) => x.id === kind);
  if (!k) { // choose one first
    const choose = Object.fromEntries(list.filter((x) => x.where === "list").map((x) => [x.id, x.name]));
    return ctx.ask("Choose a measure", { about: "Measures that an agent carries out are offered in incidents and on the pages of machines.", go: "Continue", fields: [{ name: "kind", label: "Measure", options: choose }] }, (v) => { setTimeout(() => propose(ctx, { incident, kind: v.kind, target }), 0); });
  }
  const [label, hint] = TARGET[k.target], run = may("responder"), times = may("admin") ? { ...TIMES, 0: "Until somebody ends it" } : TIMES;
  const lasting = k.undo;
  return ctx.ask(name || k.name, { about: k.about, danger: run && !k.undo, go: run ? k.name : "Propose it", fields: [
    { name: "target", label, value: target, required: true, placeholder: hint },
    lasting && { name: "minutes", label: "For how long", options: times, value: "60" },
    { name: "reason", label: "Reason", required: true, hint: "Kept in the audit log." },
    run && { name: "now", label: "Run it now", type: "checkbox", value: true, hint: "Without this it waits for a second person." }] },
  (v) => api("/actions", "POST", { kind: k.id, target: v.target, agent, incident, reason: v.reason, minutes: Number(v.minutes || 0), now: !!v.now }), (a) => (a.status === "proposed" ? "The measure waits for approval." : "The measure is being carried out."));
}

const TABS = { "": "Waiting", all: "All measures", blocked: "Blocked now", protected: "Never block", policies: "Policies" };
export async function response(ctx, tab) {
  await allKinds();
  const paused = ctx.overview.automatic_response_paused;
  return [
    heading("Response", paused ? "Automatic measures are paused. People can still act." : "Nothing is done automatically unless a policy allows it.",
      may("responder") && button(paused ? "Allow automatic measures" : "Pause automatic measures", () => ctx.act(() => api("/system/pause", "POST", { on: !paused }), paused ? "Automatic measures are allowed again." : "All automatic measures are paused."), paused ? "do" : "do quiet"),
      may("analyst") && button("New measure", () => propose(ctx, {}), "do")),
    tabs("response", tab, TABS),
    ...(await ({ "": waiting, all: measures, blocked, protected: shielded, policies }[tab] || waiting)(ctx)),
  ];
}

async function waiting(ctx) {
  const r = await api("/actions?status=proposed&limit=100");
  return [panel(count(r.total, "proposal"), { note: "each ends by itself after 24 hours" }, r.items.length ? table(["Proposed", "Measure", "Target", "Why", "By", "Incident", ""], r.items.map((a) => [when(a.requested), kindName(a.kind), target(a.target), h("span", { class: "why" }, a.reason), a.requested_by, a.incident_id ? link("incidents/" + a.incident_id, a.incident_id) : "", may("responder") ? h("span", { class: "buttons" }, button("Approve", () => approve(ctx, a), "do"), button("Reject", () => ctx.ask("Reject the proposal", { go: "Reject", fields: [{ name: "reason", label: "Reason", required: true }] }, (v) => api(`/actions/${a.id}/reject`, "POST", v), "The proposal was rejected."))) : soft("needs a responder")]))
    : empty("Nothing waits for a decision."))];
}
const approve = (ctx, a) => ctx.ask(`${kindName(a.kind)}: ${a.target}`, { about: a.reason, go: "Approve", fields: [{ name: "reason", label: "Note", hint: "Optional. It is written into the audit log." }] }, (v) => api(`/actions/${a.id}/approve`, "POST", v), "The measure is being carried out.");

async function measures(ctx) {
  const q = ctx.q, r = await api("/actions" + query({ status: q.get("status"), kind: q.get("kind"), q: q.get("q"), limit: PAGE, offset: q.get("offset") }));
  return [
    filters(ctx, [{ name: "q", label: "Text", hint: "target, reason or person" }, { name: "status", label: "State", options: { "": "Any", ...Object.fromEntries(Object.entries(STATE).map(([k, v]) => [k, v[1]])) } }, { name: "kind", label: "Measure", options: { "": "Any", ...Object.fromEntries(kinds.map((k) => [k.id, k.name])) } }]),
    panel(count(r.total, "measure"), {}, r.items.length ? table(["Requested", "Measure", "Target", "State", "By", "Decided by", "Ends", "Result", ""], r.items.map((a) => {
      const undo = kinds.find((k) => k.id === a.kind)?.undo && a.status === "done" && may("responder");
      return [when(a.requested), [kindName(a.kind), a.incident_id && [h("br"), link("incidents/" + a.incident_id, "Incident " + a.incident_id)]], target(a.target), lamp(...(STATE[a.status] || ["off", a.status])), a.requested_by, a.decided_by || "", a.until ? (a.status === "done" ? ago(a.until) : when(a.until, false)) : "", h("span", { class: "why" }, a.result || a.reason), undo && button("Undo", () => ctx.act(() => api(`/actions/${a.id}/undo`, "POST"), (x) => x.status === "undone" ? cap(x.result) + "." : "The measure is being undone."), "link")];
    })) : empty("No measure fits."), pager(ctx, r.total)),
  ];
}

async function blocked(ctx) {
  const q = ctx.q, r = await api("/decisions" + query({ q: q.get("q"), all: q.get("all"), limit: PAGE, offset: q.get("offset") }));
  return [
    filters(ctx, [{ name: "q", label: "Target", hint: "203.0.113.5" }, { name: "all", label: "Show", options: { "": "Active", 1: "Ended too" } }]),
    panel(count(r.total, "entry", "entries"), { note: "what gateways, firewalls and agents fetch from /api/v1/enforce" }, r.items.length ? table(["Since", "Target", "Kind", "Why", "Ends", ""], r.items.map((d) => [when(d.created), /^(ip|network)$/.test(d.kind) ? entity("source.ip", d.value) : target(d.value), words(d.kind), h("span", { class: "why" }, d.reason), d.active ? (d.until ? ago(d.until) : "when somebody ends it") : soft("ended ", ago(d.ended)), d.active && d.action_id && may("responder") ? button("Unblock", () => ctx.act(() => api(`/actions/${d.action_id}/undo`, "POST"), "The block is being lifted."), "link") : ""]))
      : empty("Nobody is blocked."), pager(ctx, r.total))];
}

async function shielded(ctx) {
  const r = await api("/allowlist");
  const add = () => ctx.ask("Protect something", { about: "No measure can hit it, neither an automatic one nor one of a person. What hits it now is taken back.", go: "Protect it", fields: [{ name: "kind", label: "Kind", options: { network: "Address or network", user: "User", host: "Machine" } }, { name: "value", label: "Value", required: true, placeholder: "203.0.113.0/24" }, { name: "reason", label: "Reason", required: true }, { name: "days", label: "Until", options: { 0: "Somebody removes it", 1: "Tomorrow", 7: "In 7 days", 30: "In 30 days" } }] },
    (v) => api("/allowlist", "POST", { kind: v.kind, value: v.value, reason: v.reason, ...(Number(v.days) && { until: new Date(Date.now() + v.days * 86400e3).toISOString() }) }), (r) => "It is protected now." + (r.ended.length ? ` ${count(r.ended.length, "measure")} against it ${r.ended.length === 1 ? "is" : "are"} being taken back.` : ""));
  return [panel(count(r.total, "entry", "entries"), { note: "private networks, this server and its administrators are always protected", tools: may("responder") && button("Add", add, "tool link") }, r.items.length ? table(["Value", "Kind", "Why", "By", "Added", "Ends", ""], r.items.map((x) => [mono(x.value), words(x.kind), x.reason, x.created_by, when(x.created, false), x.until && !x.until.startsWith("0001") ? ago(x.until) : "never", may("responder") && button("Remove", () => ctx.act(() => api("/allowlist/" + x.id, "DELETE"), "The protection was removed."), "link")]))
    : empty("Add your office, your monitoring and your partners here, so that they can never be blocked by mistake."))];
}

const MODE = { propose: "Asks a person", automatic: "Acts by itself" };
async function policies(ctx) {
  const [r, ch] = await Promise.all([api("/policies"), api("/channels")]);
  const says = (p) => `${kindName(p.spec.action)}${p.spec.minutes ? " for " + (TIMES[p.spec.minutes] || p.spec.minutes + " minutes") : ""} when an alert is ${p.spec.min_level}${p.spec.min_level === "critical" ? "" : " or higher"} and at least ${pct(p.spec.min_confidence)} sure${p.spec.rules?.length ? ", from the rules " + p.spec.rules.join(", ") : ""}; at most ${p.spec.max_per_hour} in an hour.`;
  const edit = (p) => {
    const s = p?.spec || {}, auto = kinds.filter((k) => k.where !== "agent" && k.target !== "network" && k.target !== "session"); // an alert names neither
    ctx.ask(p ? "Change the policy" : "New policy", { about: "A policy that acts by itself can only block single addresses or call a webhook, for a day at most, and only on sure alerts. Protected things are never hit.", fields: [
      { name: "name", label: "Name", value: p?.name, required: true },
      { name: "mode", label: "What it does", options: { propose: "Asks a person first", automatic: "Acts by itself" }, value: p?.mode },
      { name: "action", label: "Measure", options: Object.fromEntries(auto.map((k) => [k.id, k.name + (k.automatic ? "" : " (only with a person)")])), value: s.action },
      { name: "min_level", label: "Severity at least", options: Object.fromEntries(LEVELS.slice(1).map((l) => [l, cap(l)])), value: s.min_level || "high" },
      { name: "min_confidence", label: "Confidence at least, in percent", type: "number", min: 0, max: 100, value: Math.round((s.min_confidence ?? .75) * 100) },
      { name: "minutes", label: "For how long", options: { 15: TIMES[15], 60: TIMES[60], 240: TIMES[240], 1440: TIMES[1440], ...(s.minutes && !TIMES[s.minutes] && { [s.minutes]: count(s.minutes, "minute") }) }, value: String(s.minutes || 60) },
      { name: "max_per_hour", label: "At most in an hour", type: "number", min: 1, value: s.max_per_hour || 20 },
      { name: "rules", label: "Only from these rules", value: (s.rules || []).join(", "), hint: "Identifiers with commas, * at the end is allowed. Empty means all rules." },
      ch.items.some((c) => c.kind === "webhook") && { name: "channel", label: "Webhook to call", options: { 0: "None", ...Object.fromEntries(ch.items.filter((c) => c.kind === "webhook").map((c) => [c.id, c.name])) }, value: String(s.channel || 0) }] },
    (v) => api("/policies", "POST", { id: p?.id || 0, revision: p?.revision, name: v.name, enabled: p?.enabled ?? true, mode: v.mode, spec: { rules: v.rules.split(",").map((x) => x.trim()).filter(Boolean), min_level: v.min_level, min_confidence: v.min_confidence / 100, action: v.action, minutes: Number(v.minutes), max_per_hour: v.max_per_hour, channel: Number(v.channel || 0) } }), "The policy was saved.");
  };
  const flip = (p) => ctx.act(() => api("/policies", "POST", { id: p.id, revision: p.revision, name: p.name, mode: p.mode, spec: p.spec, enabled: !p.enabled }), p.enabled ? "The policy is off." : "The policy is on.");
  return [panel(count(r.items.length, "policy", "policies"), { tools: may("admin") && button("New policy", () => edit(), "tool link") }, r.items.length ? table(["Policy", "State", "Mode", "What it says", "Changed", ""], r.items.map((p) => [p.name, lamp(p.enabled ? "good" : "off", p.enabled ? "On" : "Off"), MODE[p.mode], says(p), [when(p.updated, false), soft(" by ", p.updated_by)], may("admin") && h("span", { class: "buttons" }, button("Change", () => edit(p), "link"), button(p.enabled ? "Switch off" : "Switch on", () => flip(p), "link"), button("Remove", () => ctx.ask("Remove the policy?", { about: p.name, go: "Remove", danger: true }, () => api("/policies/" + p.id, "DELETE"), "The policy was removed."), "link"))]))
    : empty("Without a policy, people decide everything."))];
}

// --- one address, domain or checksum

export async function reputation(ctx, value) {
  const look = h("form", { class: "filters", submit: (e) => { e.preventDefault(); const v = new FormData(e.target).get("value").trim(); if (v) ctx.go("reputation/" + encodeURIComponent(v)); } }, h("label", { class: "text long" }, h("span", {}, "Address, domain, URL or checksum"), h("input", { name: "value", type: "search", value, autocomplete: "off", spellcheck: "false", placeholder: "203.0.113.5" })), h("button", { class: "do" }, "Look up"));
  if (!value) {
    const [a, hits] = await Promise.all([api("/overview?range=7d"), api("/sums?name=intel&range=7d&limit=8")]);
    return [heading("Reputation", "Everything that is known about an address, domain or checksum: here, in feeds, and at reputation services."), look, h("div", { class: "grid" },
      panel("Sources with most alerts", { note: "last 7 days", cls: "half" }, a.top_sources.length ? bars(a.top_sources.map((x) => ({ name: x.value, value: x.n, to: "reputation/" + encodeURIComponent(x.value) }))) : empty("No alerts in the last 7 days.")),
      panel("Matches with threat intelligence", { note: "events in the last 7 days, by feed", cls: "half" }, hits.items.length ? bars(hits.items.map((x) => ({ name: x.value, value: x.n, to: "intelligence" }))) : empty("No event has matched an indicator."), ))];
  }
  const r = await api("/reputation" + query({ value })), v = encodeURIComponent(r.value), active = r.decisions.filter((d) => d.active);
  const list = (title, items, to, name = (x) => x) => panel(title, { cls: "third" }, items.length ? bars(items.map((x) => ({ name: name(x.value), value: x.n, to: to(encodeURIComponent(x.value)) }))) : empty("Nothing."));
  const verdict = active.length ? ["bad", "Blocked now"] : r.protected ? ["good", "Protected"] : r.incidents.some((i) => i.status !== "closed") ? ["bad", "Part of an open incident"] : r.matches.length ? ["wait", "Known to a feed"] : r.incident_total ? ["wait", "Was part of incidents"] : ["off", "Nothing bad is known here"];
  return [
    heading(r.value, "", r.kind === "ip" && may("analyst") && !active.length && !r.protected && button("Block", () => propose(ctx, { kind: "block_ip", target: r.value }), "do"),
      r.services.length > 0 && may("analyst") && button("Ask reputation services", () => ctx.ask("Ask reputation services", { about: `Only this value is sent: ${r.value}. The services will know that somebody asked for it. Services: ${r.services.join(", ")}.`, go: "Ask them" }, () => api("/reputation/ask", "POST", { value: r.value }), "The answers appear here in a moment."))),
    look,
    facts(["Verdict", lamp(...verdict)], ["Events", `${num(r.events_7d)} in 7 days`], ["Incidents", num(r.incident_total)], r.protected && ["Why protected", r.protected], active[0] && ["Block ends", active[0].until ? ago(active[0].until) : "when somebody ends it"]),
    h("div", { class: "grid" },
      panel("Threat intelligence", { note: "a hint, not a proof", cls: "half" }, r.matches.length ? matches(r.matches) : empty("No feed and no service knows it.")),
      panel("Blocks", { cls: "half" }, r.decisions.length ? table(["Since", "Why", "Ends"], r.decisions.map((d) => [when(d.created), d.reason, d.active ? (d.until ? ago(d.until) : "when somebody ends it") : soft("ended ", ago(d.ended))])) : empty("It was never blocked.")),
      panel("Incidents", { tools: r.incident_total > 0 && link(`incidents?status=new,investigating,contained,closed&entity=${v}`, "All") }, r.incidents.length ? incidentTable(r.incidents, true) : empty("It was never part of an incident.")),
      list("What it did", r.actions, (x) => `events?range=7d&ip=${v}&action=${x}`, words), list("On which machines", r.hosts, (x) => `events?range=7d&ip=${v}&host=${x}`), list("With which users", r.users, (x) => `events?range=7d&ip=${v}&user=${x}`)),
    h("p", { class: "pager" }, link(`events?range=7d&ip=${v}`, "All events with it")),
  ];
}
