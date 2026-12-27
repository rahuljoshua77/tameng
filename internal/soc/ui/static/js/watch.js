// What happens: overview, incidents, alerts, the course of attacks, events.
import { h, api, query, num, count, compact, pct, length, ago, when, clock, severity, swatch, lamp, mono, soft, empty, link, button, heading, facts, pairs, panel, table, filters, choice, range, pager, PAGE, LEVELS, words, cap, may, pick } from "./lib.js";
import { chartPanel, timeChart, merge, bars, lanes, SEVERITIES } from "./charts.js";
import { propose, allKinds, kindName } from "./respond.js";
import { except } from "./rules.js";

export const STATUS = { new: "New", investigating: "In progress", contained: "Contained", closed: "Closed" };
export const VERDICT = { "": "Not judged yet", attack: "Attack", false_positive: "False positive", harmless: "Correct, but harmless" };
export const KINDS = [["authentication", "Logins", "o3"], ["web", "Web", "o1"], ["network", "Network", "o2"], ["process", "Processes", "o4"]];
const LEVEL_FILTER = { "": "Any", low: "Low or higher", medium: "Medium or higher", high: "High or critical", critical: "Critical" };
const span = (q, first = "24h") => (q.get("from") ? { from: q.get("from"), to: q.get("to") } : { range: q.get("range") || first });

// Where an entity leads to.
export function entity(kind, value) {
  const v = encodeURIComponent(value);
  const to = /(^|\.)ip$|hash|domain/.test(kind) ? "reputation/" + v : kind === "host" || kind === "host.name" ? "events?range=7d&host=" + v : /^user\./.test(kind) ? "events?range=7d&user=" + v : `events?range=7d&field.${kind}=${v}`;
  return h("a", { href: "#/" + to, class: "mono" + (value.length < 46 ? " whole" : "") }, value);
}
const ENTITY = { "source.ip": "Source address", "destination.ip": "Destination address", host: "Machine", "host.name": "Machine", "user.name": "User", "user.target.name": "Affected user", "process.name": "Program" };
export const entityName = (k) => ENTITY[k] || words(k.replaceAll(".", " "));

const chosen = (ctx) => (ctx.q.get("from") ? h("p", { class: "chosen" }, `${clock(ctx.q.get("from"))} to ${clock(ctx.q.get("to"))} `, button("Show the last 24 hours", () => ctx.set({ from: "", to: "" }), "link")) : range(ctx));
const toEvents = (ctx, page) => (a, b) => ctx.go(page + query({ from: a.toISOString(), to: b.toISOString() }));

// --- overview

export async function overview(ctx) {
  const o = ctx.overview, sys = await api("/system"), kinds = Object.keys(o.events);
  const known = KINDS.map((k) => k[0]), points = merge(o.events);
  for (const p of points) p.other = kinds.reduce((n, k) => n + (known.includes(k) ? 0 : p[k] || 0), 0);
  const total = points.reduce((n, p) => n + kinds.reduce((m, k) => m + (p[k] || 0), 0), 0);
  const alerts = merge(o.alerts), raised = alerts.reduce((n, p) => n + LEVELS.reduce((m, k) => m + (p[k] || 0), 0), 0);
  const m = o.step_seconds / 60, per = m < 60 ? (m === 1 ? "minute" : m + " minutes") : m < 1440 ? (m === 60 ? "hour" : m / 60 + " hours") : m === 1440 ? "day" : m / 1440 + " days";
  const urgent = o.open_by_severity.critical, p = sys.pipeline;
  const stat = (to, label, value, detail, cls = "") => h("a", { class: "stat " + cls, href: "#/" + to }, h("p", { class: "soft" }, label), h("p", { class: "figure" }, value), h("p", { class: "soft" }, detail));
  const top = (list, to) => (list.length ? bars(list.map((x) => ({ name: x.value, value: x.n, to: to(x.value) }))) : empty("No alerts in this period."));
  return [
    heading("Overview", "", range(ctx)),
    h("div", { class: "stats" },
      stat("incidents", "Open incidents", num(o.open), urgent ? `${num(urgent)} critical` : "none is critical", urgent ? "hot" : ""),
      stat("alerts?range=" + (ctx.q.get("range") || "24h"), "Alerts", compact(raised), "in this period"),
      stat("response", "Waiting for you", num(o.waiting_actions), "proposed measures", o.waiting_actions ? "warm" : ""),
      stat("response/blocked", "Blocked now", num(o.active_decisions), o.active_decisions ? "for a limited time" : "nobody"),
      stat("events?range=" + (ctx.q.get("range") || "24h"), "Events", compact(total), `${p.per_second.toFixed(1)} per second now`),
      stat("health", "Time to detect", p.processed ? length(p.delay_p95_seconds) : "–", "or less, for 95%")),
    h("div", { class: "grid" },
      panel("Most urgent", { note: "open incidents by risk", tools: link("incidents", "All incidents"), cls: "wide" },
        o.urgent.length ? incidentTable(o.urgent, true) : empty("Nothing to decide. New incidents appear here within seconds.")),
      panel("State of the detection", { cls: "third" }, pairs(
        ["Pipeline", o.problems.some((x) => /^(stuck|storing|database)$/.test(x.id)) || p.store_error ? lamp("bad", "Standing still") : lamp("good", "Working")],
        ["Waiting", lamp(sys.queue.waiting_bytes > sys.queue.limit_bytes / 2 ? "bad" : "good", sys.queue.waiting_bytes ? bytesText(sys.queue.waiting_bytes) : "Nothing")],
        ["Lost", lamp(p.dropped + sys.queue.corrupted_bytes ? "bad" : "good", [p.dropped && count(p.dropped, "message"), sys.queue.corrupted_bytes && bytesText(sys.queue.corrupted_bytes) + " of the queue"].filter(Boolean).join(" and ") || "Nothing")],
        ["Not understood", lamp(p.failed ? "wait" : "good", p.failed ? link("health/dead", count(p.failed, "record")) : "Nothing")],
        ["Rules", lamp("none", `${num(sys.rules)} active`, sys.rules_without_data ? [", ", link("rules?data=without", `${num(sys.rules_without_data)} without data`)] : "")],
        o.problems.length > 0 && ["To do", h("ul", { class: "plain" }, o.problems.map((x) => h("li", {}, lamp(x.level === "critical" ? "bad" : "wait", x.text))))])),
      chartPanel("Alerts", "per " + per + ", by severity", timeChart(alerts, SEVERITIES, { stacked: true, pick: toEvents(ctx, "alerts") }), "half"),
      chartPanel("Events", "per " + per + ", by kind", timeChart(points, [...KINDS.map(([key, name, cls]) => ({ key, name, cls })), { key: "other", name: "Other", cls: "o0" }], { stacked: true, format: compact, pick: toEvents(ctx, "events") }), "half"),
      panel("Where attacks come from", { note: "alerts by source address", cls: "third" }, top(o.top_sources, (v) => "reputation/" + encodeURIComponent(v))),
      panel("Which machines are affected", { note: "alerts by machine", cls: "third" }, top(o.top_hosts, (v) => "alerts?range=7d&host=" + encodeURIComponent(v))),
      panel("What was detected", { note: "alerts by rule", cls: "third" }, top(o.top_rules, (v) => "alerts?range=7d&q=" + encodeURIComponent(v)))),
  ];
}
const bytesText = (n) => (n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : Math.ceil(n / 1e3) + " KB");

// --- incidents

export const risk = (i) => h("b", { class: "risk s" + i.level, title: `Risk ${i.risk} of 100: severity, confidence, importance of the machine and progress of the attack` }, i.risk);
export function incidentTable(list, short) {
  return short
    ? table(["Risk", "Incident", "Severity", "Status", "Last seen"], list.map((i) => [risk(i), i.title, severity(i.level), STATUS[i.status], soft(ago(i.last))]), (n) => "incidents/" + list[n].id)
    : table(["Risk", "Incident", "Severity", "Confidence", "Status", "Assigned to", "#Alerts", "First seen", "Last seen"], list.map((i) => [risk(i), [i.title, i.escalated && soft(" (escalated)")], severity(i.level), pct(i.confidence), i.status === "closed" ? [STATUS.closed, soft(", " + (VERDICT[i.verdict] || "").toLowerCase())] : STATUS[i.status], i.assignee || soft("nobody"), num(i.alerts), when(i.first, false), when(i.last, false)]), (n) => "incidents/" + list[n].id);
}

export async function incidents(ctx, id) {
  if (id) return incident(ctx, id);
  const q = ctx.q, r = await api("/incidents" + query({ status: q.get("status") ?? "open", level: q.get("level"), assignee: q.get("assignee"), verdict: q.get("verdict"), q: q.get("q"), entity: q.get("entity"), kind: q.get("kind"), order: q.get("order"), limit: PAGE, offset: q.get("offset") }));
  const any = ["level", "assignee", "verdict", "q", "entity"].some((k) => q.get(k));
  return [
    heading("Incidents", "Alerts that belong together: the same address, account or machine within a few hours."),
    filters(ctx, [
      { name: "q", label: "Title", hint: "for example brute force" },
      { name: "status", label: "Status", value: "open", options: { open: "Open", new: "New", investigating: "In progress", contained: "Contained", closed: "Closed", "new,investigating,contained,closed": "All" } },
      { name: "level", label: "Severity", options: LEVEL_FILTER },
      { name: "assignee", label: "Assigned to", options: { "": "Anybody or nobody", [ctx.me.name]: "Me", nobody: "Nobody" } },
      q.get("status") === "closed" && { name: "verdict", label: "Result", options: { ...VERDICT, "": "Any" } },
      { name: "order", label: "Order", options: { "": "Most urgent first", newest: "Newest first" } }]),
    q.get("entity") && h("p", { class: "chosen" }, "Only with ", mono(q.get("entity")), " ", button("Show all", () => ctx.set({ entity: "", kind: "" }), "link")),
    panel(count(r.total, "incident"), {}, r.items.length ? incidentTable(r.items) : empty(any ? "No incident fits these filters." : "There is no open incident. When rules raise alerts, they are joined to incidents here."), pager(ctx, r.total)),
  ];
}

const WHAT = { opened: "Opened", severity: "Severity changed", status: "Status changed", verdict: "Judged", assigned: "Assigned to", escalated: "Escalated", "alert added": "Alert added" };
async function incident(ctx, id) {
  const [i, people] = await Promise.all([api("/incidents/" + encodeURIComponent(id)), may("admin") ? api("/users") : { items: [] }, allKinds()]);
  const change = (c, done) => ctx.act(() => api("/incidents/" + i.id, "PATCH", c), done);
  const edit = may("analyst"), closed = i.status === "closed";
  // One lane for each rule, in the order in which they noticed something.
  const lane = new Map();
  for (const a of [...i.alert_list].sort((a, b) => new Date(a.first) - new Date(b.first))) {
    if (!lane.has(a.rule_id)) lane.set(a.rule_id, { name: a.title, to: "rules/" + a.rule_id, marks: [] });
    lane.get(a.rule_id).marks.push({ time: a.first, level: a.level, title: a.title, detail: a.reason, to: "alerts/" + a.id });
  }
  const names = [...new Set([ctx.me.name, ...people.items.filter((u) => !u.disabled && u.role !== "viewer").map((u) => u.name), i.assignee].filter(Boolean))];
  const close = () => ctx.ask("Close the incident", { about: "The result is counted for the rules that raised the alerts.", go: "Close incident", fields: [{ name: "verdict", label: "Result", options: { attack: VERDICT.attack, false_positive: VERDICT.false_positive, harmless: VERDICT.harmless }, value: i.verdict || "attack" }, { name: "text", label: "Note", type: "textarea" }] }, async (v) => {
    if (v.text.trim()) await api(`/incidents/${i.id}/notes`, "POST", { text: v.text });
    await api("/incidents/" + i.id, "PATCH", { status: "closed", verdict: v.verdict });
  }, "The incident is closed.");
  const intel = i.alert_list.flatMap((a) => a.intel);

  return [
    h("div", { class: "title" }, h("b", { class: "rank s" + i.level, title: "Risk, of 100" }, i.risk), h("div", {}, h("h1", {}, i.title), h("p", { class: "soft" }, `Incident ${i.id}, `, count(i.alerts, "alert"), " from ", count(i.events, "event")))),
    facts(["Severity", severity(i.level)], ["Confidence", pct(i.confidence)], ["Status", STATUS[i.status]], ["Result", VERDICT[i.verdict]], ["Assigned to", i.assignee || "nobody"], ["First seen", when(i.first)], ["Last seen", when(i.last)], i.escalated && ["Escalated", "yes"]),
    edit && h("div", { class: "actions" },
      !closed && !i.assignee && button("Take it", () => change({ assignee: ctx.me.name, status: i.status === "new" ? "investigating" : i.status }, "The incident is assigned to you."), "do"),
      !closed && h("label", {}, soft("Assigned to "), pick("assignee", { "": "nobody", ...Object.fromEntries(names.map((n) => [n, n])) }, i.assignee, (e) => change({ assignee: e.target.value }, "Saved."))),
      !closed && h("label", {}, soft("Status "), pick("status", { new: STATUS.new, investigating: STATUS.investigating, contained: STATUS.contained }, i.status, (e) => change({ status: e.target.value }, "Saved."))),
      h("label", {}, soft("Severity "), pick("level", Object.fromEntries(LEVELS.map((l, n) => [n, cap(l)])), String(i.level), (e) => change({ level: Number(e.target.value) }, "Saved."))),
      !closed && button(i.escalated ? "Take back the escalation" : "Escalate", () => change({ escalated: !i.escalated }, i.escalated ? "Saved." : "Escalated. Notification channels are told.")),
      closed ? button("Open again", () => change({ status: "investigating" }, "The incident is open again.")) : button("Close", close),
      h("a", { class: "do quiet", href: `/api/v1/incidents/${i.id}/report?format=markdown`, download: `incident-${i.id}.md` }, "Report"),
      h("a", { class: "do quiet", href: `/api/v1/incidents/${i.id}/report?format=json`, download: `incident-${i.id}.json` }, "Report as JSON")),
    h("div", { class: "grid" },
      panel("Course of the attack", { note: "one lane for each rule" }, lanes([...lane.values()], i.first, i.last, { note: "Alerts of this incident, one lane for each rule" })),
      h("div", { class: "wide stack" },
        panel("Alerts", { note: "oldest first" }, table(["Time", "Alert", "Severity", "Why"], [...i.alert_list].sort((a, b) => new Date(a.first) - new Date(b.first)).map((a) => [when(a.first), a.title, severity(a.level), h("span", { class: "why" }, a.reason)]), (n) => "alerts/" + [...i.alert_list].sort((a, b) => new Date(a.first) - new Date(b.first))[n].id)),
        panel("Evidence", { note: "the original records" }, i.evidence.length ? h("div", { class: "long" }, eventTable(i.evidence)) : empty("The records are older than the time for which events are kept.")),
        panel("History", {}, h("ol", { class: "history" }, [...i.history].reverse().map((x) => h("li", {}, when(x.at), h("span", {}, h("b", {}, WHAT[x.what] || words(x.what)), x.detail ? ": " + ({ true: "yes", false: "no" }[x.detail] || (x.what === "status" ? STATUS[x.detail] : x.what === "verdict" ? VERDICT[x.detail] : "") || x.detail) : "", soft(", " + x.actor))))))),
      h("div", { class: "third stack" },
        panel("Next steps", {}, h("div", { class: "body" }, i.recommended.map((r) => [h("h3", {}, r.rule), h("ul", { class: "dots" }, r.steps.map((s) => h("li", {}, s)))]))),
        panel("Response", { tools: may("analyst") && button("Other measure", () => propose(ctx, { incident: i.id }), "tool link") }, possible(ctx, i), i.actions.length > 0 && h("ul", { class: "measures" }, i.actions.map((a) => h("li", {}, link("response/all?q=" + encodeURIComponent(a.target), kindName(a.kind), " ", mono(a.target)), h("br"), soft(words(a.status), ", ", a.requested_by, ", ", ago(a.requested)))))),
        panel("Who and what is involved", {}, h("dl", { class: "health" }, i.entities.map((e) => [h("dt", {}, entityName(e.kind)), h("dd", {}, entity(e.kind, e.value))]))),
        intel.length > 0 && panel("Threat intelligence", { note: "a hint, not a proof" }, matches(intel)),
        i.assets.length > 0 && panel("Machines", {}, h("ul", { class: "body plain" }, i.assets.map((a) => h("li", {}, link("assets/" + a.id, a.name), soft(`, ${IMPORTANCE[a.criticality].toLowerCase()} importance`, a.owner && ", " + a.owner))))),
        panel("Why this risk", {}, h("ul", { class: "body dots" }, i.why.map((w) => h("li", {}, w)))),
        panel("ATT&CK", {}, h("p", { class: "body tags" }, i.techniques.map((t) => link("coverage/" + t, t)))),
        i.related.length > 0 && panel("Related incidents", { note: "share something with this one" }, h("ul", { class: "body plain" }, i.related.map((r) => h("li", {}, link("incidents/" + r.id, r.title), soft(", " + STATUS[r.status].toLowerCase()))))),
        panel("Notes", { tools: edit && button("Add a note", () => ctx.ask("Add a note", { fields: [{ name: "text", label: "Note", type: "textarea", required: true, hint: "Write no passwords and no personal data that is not needed." }], go: "Add note" }, (v) => api(`/incidents/${i.id}/notes`, "POST", v), "The note was added."), "tool") }, i.notes.length ? h("ul", { class: "body notes" }, i.notes.map((n) => h("li", {}, h("p", {}, n.text), soft(n.author, ", ", ago(n.created))))) : empty("Nobody has written anything yet.")))),
  ];
}
export const IMPORTANCE = { 1: "Low", 2: "Normal", 3: "High", 4: "Vital" };
export const matches = (list) => h("ul", { class: "body plain" }, list.map((m) => h("li", {}, mono(m.value), soft(` in ${m.feed}, confidence ${m.confidence}%`, m.about && ": " + m.about))));

function possible(ctx, i) {
  if (!i.possible_actions.length) return empty("None of the measures fits what is known.");
  return h("ul", { class: "measures" }, i.possible_actions.map((p) => h("li", {}, p.refused
    ? [h("b", {}, p.name), " ", mono(p.target), h("br"), soft(p.refused)]
    : [button(p.name, () => propose(ctx, { incident: i.id, kind: p.kind, target: p.target, agent: p.agent, name: p.name }), "do quiet"), " ", mono(p.target)])));
}

// --- alerts

const whole = (text) => text && h("span", { class: text.length < 32 ? "whole" : "" }, text);
export function alertTable(list) {
  return table(["Time", "Alert", "Severity", "Source", "User", "Machine", "Why"], list.map((a) => [when(a.last), [a.title, a.count > 1 && soft(`\u00a0×\u00a0${num(a.count)}`)], severity(a.level), a.source_ip ? entity("source.ip", a.source_ip) : "", whole(a.user), whole(a.host), h("span", { class: "why" }, a.reason)]), (n) => "alerts/" + list[n].id);
}
export async function alerts(ctx, id) {
  if (id) return alert(ctx, id);
  const q = ctx.q, r = await api("/alerts" + query({ ...span(q), level: q.get("level"), q: q.get("q"), src: q.get("src"), user: q.get("user"), host: q.get("host"), rule: q.get("rule"), limit: PAGE, offset: q.get("offset") }));
  return [
    heading("Alerts", "Every time a rule has found something. Incidents join the alerts that belong together.", chosen(ctx)),
    filters(ctx, [{ name: "q", label: "Text", hint: "title, reason or address" }, { name: "level", label: "Severity", options: LEVEL_FILTER }, { name: "src", label: "Source address", hint: "203.0.113.5" }, { name: "user", label: "User" }, { name: "host", label: "Machine" }]),
    q.get("rule") && h("p", { class: "chosen" }, "Only from the rule ", mono(q.get("rule")), " ", button("Show all", () => ctx.set({ rule: "" }), "link")),
    panel(count(r.total, "alert"), {}, r.items.length ? alertTable(r.items) : empty("No alert fits these filters in this period."), pager(ctx, r.total)),
  ];
}
async function alert(ctx, id) {
  const a = await api("/alerts/" + encodeURIComponent(id));
  return [
    heading(a.title, `Alert ${a.id}`, a.incident_id && h("a", { class: "do", href: "#/incidents/" + a.incident_id }, "Open incident " + a.incident_id), may("analyst") && button("Make an exception", () => except(ctx, a.rule_id, a.entities))),
    facts(["Severity", severity(a.level)], ["Confidence", pct(a.confidence)], ["First seen", when(a.first)], ["Last seen", when(a.last)], ["Events", num(a.count)], ...Object.entries(a.entities).map(([k, v]) => [entityName(k), entity(k, v)])),
    h("div", { class: "grid" },
      h("div", { class: "wide stack" }, panel("Why", {}, h("p", { class: "body why" }, a.reason)), panel("Evidence", { note: "the original records" }, a.evidence.length ? h("div", { class: "long" }, eventTable(a.evidence)) : empty("The records are older than the time for which events are kept."))),
      h("div", { class: "third stack" },
        a.rule && panel("The rule", { tools: link("rules/" + a.rule_id, "Open") }, h("div", { class: "body" }, h("p", {}, a.rule.description), a.rule.false_positives.length > 0 && [h("h3", {}, "Can be harmless"), h("ul", { class: "dots" }, a.rule.false_positives.map((x) => h("li", {}, x)))], a.rule.response.length > 0 && [h("h3", {}, "What to do"), h("ul", { class: "dots" }, a.rule.response.map((x) => h("li", {}, x)))])),
        a.intel.length > 0 && panel("Threat intelligence", { note: "a hint, not a proof" }, matches(a.intel)),
        panel("ATT&CK", {}, h("p", { class: "body tags" }, a.techniques.map((t) => link("coverage/" + t, t)))))),
  ];
}

// --- the course of attacks

const STAGES = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];
export async function timeline(ctx) {
  const q = ctx.q, by = q.get("by") || "stage", r = await api("/alerts" + query({ ...span(q), level: q.get("level"), src: q.get("src"), host: q.get("host"), limit: 500 }));
  const list = [...r.items].sort((a, b) => new Date(a.first) - new Date(b.first)), rows = new Map();
  const put = (key, name, to, a) => { if (!rows.has(key)) rows.set(key, { name, to, marks: [] }); rows.get(key).marks.push({ time: a.first, level: a.level, title: a.title, detail: a.reason, to: "alerts/" + a.id }); };
  if (by === "stage") for (const s of STAGES) for (const a of list) if (a.tactics.includes(s)) put(s, words(s), "coverage", a);
  if (by === "incident") {
    const all = await api("/incidents" + query({ status: "new,investigating,contained,closed", limit: 200 })), name = new Map(all.items.map((i) => [i.id, i.title]));
    for (const a of list) if (a.incident_id) put(a.incident_id, name.get(a.incident_id) || "Incident " + a.incident_id, "incidents/" + a.incident_id, a);
  }
  if (by === "source") for (const a of list) if (a.source_ip) put(a.source_ip, a.source_ip, "reputation/" + encodeURIComponent(a.source_ip), a);
  if (by === "host") for (const a of list) if (a.host) put(a.host, a.host, "alerts?range=7d&host=" + encodeURIComponent(a.host), a);
  const shown = [...rows.values()].slice(0, 40), away = list.length - new Set([...rows.values()].flatMap((r) => r.marks.map((m) => m.to))).size;
  const notes = [r.total > list.length && `the latest of ${num(r.total)}; choose a shorter time to see all`, rows.size > 40 && `40 of ${rows.size} lanes`, away > 0 && `${num(away)} without ${{ stage: "a stage", incident: "an incident", source: "a source address", host: "a machine" }[by]} are not in the picture`];
  // The axis begins shortly before the first alert, not at an empty past.
  const a = list.length ? new Date(list[0].first) : new Date(), b = list.length ? new Date(Math.max(...list.map((x) => new Date(x.first)))) : new Date(), pad = Math.max(30000, (b - a) * .02);
  return [
    heading("Attack timeline", "How attacks went on, from the first look around to the damage.", chosen(ctx)),
    filters(ctx, [{ name: "by", label: "One lane for each", value: "stage", options: { stage: "Stage of an attack", incident: "Incident", source: "Source address", host: "Machine" } }, { name: "level", label: "Severity", options: LEVEL_FILTER }, { name: "src", label: "Source address", hint: "203.0.113.5" }, { name: "host", label: "Machine" }]),
    panel(count(list.length, "alert"), { note: notes.filter(Boolean).join("; ") }, shown.length ? lanes(shown, a - pad, +b + pad) : empty("No alert fits these filters in this period.")),
  ];
}

// --- events

const result = (e) => e.outcome && e.outcome !== "unknown" && !/refused|failed|denied|opened|closed|started/.test(e.action) && soft(", " + e.outcome);
export function eventTable(list) {
  return table(["Time", "What", "Machine", "User", "Source", "Record"], list.map((e) => [when(e.time), [words(e.action || e.category || e.dataset), result(e)], e.host || soft(e.source), e.fields?.["user.name"] || "", e.fields?.["source.ip"] ? entity("source.ip", e.fields["source.ip"]) : "", h("span", { class: "mono two" }, e.message)]), (n) => "events/" + list[n].id);
}
const EVENT_FILTERS = ["q", "category", "outcome", "dataset", "host", "user", "ip", "source", "agent", "action", "src", "dst"];
export async function events(ctx, id) {
  if (id) return event(ctx, id);
  const q = ctx.q, f = Object.fromEntries([...q].filter(([k]) => EVENT_FILTERS.includes(k) || k.startsWith("field.")));
  if (q.get("live")) return watch(ctx, f);
  const [r, bar, sets] = await Promise.all([api("/events" + query({ ...f, ...span(q), limit: PAGE, cursor: q.get("cursor") })), api("/events/histogram" + query({ ...f, ...span(q) })), api("/sums" + query({ name: "dataset", range: "30d", limit: 100 }))]);
  const total = bar.items.reduce((n, p) => n + p.n, 0), extra = Object.entries(f).filter(([k]) => k.startsWith("field.") || ["source", "agent", "action", "src", "dst"].includes(k));
  return [
    heading("Events", "What machines, applications and networks have reported.", chosen(ctx), button("Watch live", () => ctx.set({ live: 1, cursor: "" }))),
    eventFilters(ctx, sets.items),
    extra.length > 0 && h("p", { class: "chosen" }, "Only with ", extra.map(([k, v]) => [mono(k.replace("field.", ""), " = ", v), " ", button("Remove", () => ctx.set({ [k]: "" }), "link"), " "])),
    h("div", { class: "grid" },
      chartPanel("Events found", num(total), timeChart(bar.items.map((p) => ({ time: p.time, n: p.n })), [{ key: "n", name: "Events", cls: "o1" }], { stacked: true, height: 120, format: compact, pick: toEventsHere(ctx) })),
      panel("Records", { note: "newest first" }, r.items.length ? eventTable(r.items) : empty("Nothing fits these filters in this period. Choose a longer time, or remove a filter."),
        h("div", { class: "pager" }, q.get("cursor") && button("Back to the newest", () => ctx.set({ cursor: "" })), r.next && button("Older", () => ctx.set({ cursor: r.next }, true))))),
  ];
}
const toEventsHere = (ctx) => (a, b) => ctx.set({ from: a.toISOString(), to: b.toISOString(), range: "" });
const eventFilters = (ctx, sets) => filters(ctx, [
  { name: "q", label: "Text", hint: "anything in the record" },
  { name: "category", label: "Kind", options: { "": "Any", authentication: "Logins", web: "Web", network: "Network", process: "Processes", file: "Files", iam: "Accounts and rights", configuration: "Configuration", container: "Containers", database: "Database", intrusion_detection: "Sensors", host: "Machine", other: "Other" } },
  { name: "outcome", label: "Result", options: { "": "Any", success: "Success", failure: "Failure" } },
  { name: "dataset", label: "Log", options: { "": "Any", ...Object.fromEntries(sets.map((d) => [d.value, d.value])) } },
  { name: "host", label: "Machine" }, { name: "user", label: "User" }, { name: "ip", label: "Address", hint: "source or destination" }]);

// New events as they arrive. The page is not redrawn while it runs.
async function watch(ctx, f) {
  const sets = await api("/sums" + query({ name: "dataset", range: "30d", limit: 100 }));
  const body = h("tbody", {}), state = h("span", { role: "status" }, "Connecting…"), hold = button("Pause", () => { paused = !paused; hold.textContent = paused ? "Continue" : "Pause"; if (!paused) flush(); say(); });
  let paused = false, seen = 0, lost = 0, waiting = [];
  const say = () => { state.textContent = `${paused ? "Paused, " + count(waiting.length, "event") + " waiting" : count(seen, "event") + " since this page was opened"}${lost ? `, ${num(lost)} skipped because they came too fast` : ""}`; };
  const row = (e) => h("tr", { class: "go", click: (x) => { if (!x.target.closest("a") && getSelection().isCollapsed) ctx.go("events/" + e.id); } }, h("td", {}, h("a", { class: "first", href: "#/events/" + e.id }, when(e.time))), h("td", {}, words(e.action || e.category || e.dataset), result(e)), h("td", {}, e.host || soft(e.source)), h("td", {}, e.fields?.["user.name"] || ""), h("td", {}, e.fields?.["source.ip"] || ""), h("td", {}, h("span", { class: "mono two" }, e.message)));
  const flush = () => { for (const e of waiting.splice(0)) body.prepend(row(e)); while (body.childElementCount > 200) body.lastChild.remove(); };
  const stream = new EventSource("/api/v1/events/live" + query(f));
  stream.onopen = say;
  stream.onmessage = (m) => { seen++; waiting.push(JSON.parse(m.data)); if (waiting.length > 200) waiting.shift(); if (!paused) flush(); say(); };
  stream.addEventListener("skipped", (m) => { lost += Number(m.data) || 0; say(); });
  stream.onerror = () => { state.textContent = stream.readyState === EventSource.CLOSED ? "The connection was refused. Too many people may be watching." : "The connection was lost, trying again…"; };
  ctx.until(() => stream.close());
  return [
    heading("Events, live", "New events appear here as soon as they arrive.", hold, button("Search stored events", () => ctx.set({ live: "" }))),
    eventFilters(ctx, sets.items),
    h("section", { class: "panel", "data-still": true }, h("header", {}, h("h2", {}, "Records"), h("p", { class: "soft" }, state)), h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Time", "What", "Machine", "User", "Source", "Record"].map((x) => h("th", { scope: "col" }, x)))), body))),
  ];
}

async function event(ctx, id) {
  const e = await api("/events/" + encodeURIComponent(id));
  const only = (k, v) => link("events" + query({ range: "7d", ["field." + k]: v }), "Show similar");
  const all = { "event.dataset": e.dataset, "event.category": e.category, "event.action": e.action, "event.outcome": e.outcome, "host.name": e.host, "agent.id": e.agent, "event.source": e.source, ...e.fields };
  return [
    heading(words(e.action || e.category || "Event"), `Event ${e.id}`),
    facts(["Time", when(e.time)], ["Received", when(e.received)], ["Delay", length(Math.max(0, (new Date(e.received) - new Date(e.time)) / 1000))], ["Source", e.source], e.host && ["Machine", entity("host", e.host)]),
    h("div", { class: "grid" },
      panel("Original record", { note: "passwords and keys were removed before it was stored" }, h("pre", { tabindex: "0", class: "record" }, e.message)),
      panel("Fields", { note: "what rules can use" }, table(["Field", "Value", ""], Object.entries(all).filter(([, v]) => v).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [mono(k), h("span", { class: "mono" }, v), v.length < 200 ? only(k, v) : ""])))),
  ];
}
