// The platform itself: machines, health, audit log, settings.
import { h, api, query, num, count, pct, bytes, length, ago, when, lamp, mono, soft, empty, link, button, heading, facts, pairs, panel, table, filters, pager, PAGE, LEVELS, words, cap, may, tabs, pick, once, copyable, dialog } from "./lib.js";
import { alertTable, eventTable, IMPORTANCE } from "./watch.js";

// --- machines and services

export async function assets(ctx, id) {
  if (id) return asset(ctx, id);
  const q = ctx.q, r = await api("/assets" + query({ q: q.get("q"), limit: PAGE, offset: q.get("offset") }));
  return [
    heading("Assets", "Machines and services that have reported something. Their importance counts for the risk of an incident.", may("analyst") && button("Add an asset", () => edit(ctx, null), "do")),
    filters(ctx, [{ name: "q", label: "Text", hint: "name, owner or address" }]),
    panel(count(r.total, "asset"), {}, r.items.length ? table(["Name", "Kind", "Importance", "Owner", "System", "Addresses", "Agent", "Last seen"], r.items.map((a) => [a.name, words(a.kind), IMPORTANCE[a.criticality], a.owner || soft("nobody"), a.os || "", mono(a.addresses.join(", ")), a.agent ? lamp("good", "yes") : lamp("off", "no"), ago(a.last_seen)]), (n) => "assets/" + r.items[n].id) : empty(q.get("q") ? "No asset fits." : "Machines appear here by themselves with their first event."), pager(ctx, r.total)),
  ];
}
const edit = (ctx, a) => ctx.ask(a ? a.name : "Add an asset", { fields: [
  !a && { name: "name", label: "Name", required: true, hint: "As it appears in logs." },
  { name: "criticality", label: "Importance", options: IMPORTANCE, value: String(a?.criticality || 2) }, { name: "owner", label: "Owner", value: a?.owner, hint: "A team, or the person to call." }, { name: "notes", label: "Notes", type: "textarea", value: a?.notes }] },
  (v) => api("/assets", "POST", { ...(a ? { id: a.id, revision: a.revision } : { name: v.name }), criticality: Number(v.criticality), owner: v.owner, notes: v.notes }), "Saved.");
async function asset(ctx, id) {
  const a = await api("/assets/" + encodeURIComponent(id)), i = a.inventory || {};
  const [al, ev] = await Promise.all([api("/alerts" + query({ host: a.name, range: "30d", limit: 15 })), api("/events" + query({ host: a.name, range: "7d", limit: 15 }))]);
  const list = (title, l, head, row) => l?.length > 0 && panel(title, { note: num(l.length), cls: "third" }, h("div", { class: "long" }, table(head, l.map(row))));
  return [
    heading(a.name, a.os, a.agent && h("a", { class: "do quiet", href: "#/endpoints/" + encodeURIComponent(a.agent) }, "Open the agent"), may("analyst") && button("Change", () => edit(ctx, a)), may("admin") && button("Remove", () => ctx.ask("Remove the asset?", { about: `${a.name} appears again with its next event.`, go: "Remove", danger: true }, async () => { await api("/assets/" + a.id, "DELETE"); ctx.go("assets"); }, "The asset was removed."))),
    facts(["Kind", words(a.kind)], ["Importance", IMPORTANCE[a.criticality]], ["Owner", a.owner || "nobody"], ["Addresses", a.addresses.length ? mono(a.addresses.join(", ")) : "not known"], ["First seen", when(a.first_seen)], ["Last seen", ago(a.last_seen)], i.kernel && ["Kernel", i.kernel], i.processors && ["Processors", num(i.processors)], i.memory_kb && ["Memory", bytes(i.memory_kb * 1024)]),
    a.notes && h("p", { class: "chosen" }, a.notes),
    h("div", { class: "grid" },
      panel("Alerts", { note: "last 30 days" }, al.items.length ? alertTable(al.items) : empty("None about this machine.")),
      list("Listening", i.listening, ["Port", "Address", "Program"], (x) => [num(x.port), mono(x.address), x.process || soft("not known")]),
      list("Accounts that can log in", i.accounts, ["Name", "Number", "Shell"], (x) => [x.name, x.uid, mono(x.shell)]),
      list("Packages", i.packages, ["Name", "Version"], (x) => [x.name, mono(x.version)]),
      panel("Latest records", { note: "last 7 days", tools: link("events?range=7d&host=" + encodeURIComponent(a.name), "All") }, ev.items.length ? eventTable(ev.items) : empty("Nothing in the last 7 days."))),
  ];
}

// --- health

const HEALTH = { "": "State", sources: "Sources", dead: "Not understood" };
export async function health(ctx, tab) {
  return [heading("System health", "If this page is not well, attacks can be missed."), tabs("health", tab, { ...HEALTH, dead: may("analyst") && HEALTH.dead }), ...(await ({ sources, dead }[tab] || state)(ctx))];
}
async function state(ctx) {
  const s = await api("/system"), p = s.pipeline, q = s.queue;
  const stat = (label, value, detail, cls = "") => h("div", { class: "stat " + cls }, h("p", { class: "soft" }, label), h("p", { class: "figure" }, value), h("p", { class: "soft" }, detail));
  return [
    s.problems.length > 0 && panel("Problems", {}, h("ul", { class: "body plain" }, s.problems.map((x) => h("li", {}, lamp(x.level === "critical" ? "bad" : "wait", x.text), soft(" Since ", ago(x.since)))))),
    h("div", { class: "stats below" },
      stat("Events per second", p.per_second.toFixed(1), "right now"), stat("Time to detect", p.processed ? length(p.delay_p95_seconds) : "–", "or less, for 95%"),
      stat("Waiting", bytes(q.waiting_bytes), `room for ${bytes(q.limit_bytes)}`, q.waiting_bytes > q.limit_bytes / 2 ? "hot" : ""), stat("Lost", num(p.dropped), q.corrupted_bytes ? `since the start, and ${bytes(q.corrupted_bytes)} of the queue were damaged` : "since the start", p.dropped + q.corrupted_bytes ? "hot" : ""),
      stat("Processor", pct(s.cpu_share), `of one of ${s.processors}`), stat("Memory", bytes(s.memory_bytes), "in use")),
    h("div", { class: "grid" },
      panel("Pipeline", { note: "since the start", cls: "third" }, pairs(["Received", num(p.received)], ["Processed", num(p.processed)], ["Seen before", num(p.repeated)], ["Refused, queue full", lamp(p.refused ? "wait" : "good", num(p.refused))], ["Not understood", lamp(p.failed ? "wait" : "good", num(p.failed))], ["Alerts", num(p.alerts)], ["Errors in rules", lamp(p.panics ? "bad" : "good", num(p.panics))], ["Half detected within", p.processed ? length(p.delay_p50_seconds) : "–"], ["Last event", p.last_event ? ago(p.last_event) : "none"], ["Stored", p.store_error ? lamp("bad", p.store_error) : lamp("good", "without errors")])),
      panel("Memory of the rules", { cls: "third" }, pairs(["Groups counted", num(p.engine.groups)], ["Entries", num(p.engine.entries)], ["Open alerts", num(p.engine.open)], ["Removed early", lamp(p.engine.evicted ? "wait" : "good", num(p.engine.evicted))], ["Kept quiet by exceptions", num(p.engine.excepted)], ["Saved", p.last_checkpoint ? ago(p.last_checkpoint) : "not yet"], ["Size", bytes(p.state_bytes)], ["Rules", [num(s.rules), " active, ", link("rules?data=without", num(s.rules_without_data) + " without data")]])),
      panel("Storage", { cls: "third", tools: may("admin") && button("Back up now", () => ctx.act(() => api("/system/backup", "POST"), (r) => `The backup was written to ${r.path} on the server.`), "tool") }, pairs(["Events", num(s.stored_events)], ["Days", s.oldest_day ? `${num(s.stored_days)}, since ${new Date(s.oldest_day).toLocaleDateString("en-GB", { dateStyle: "medium" })}` : "0"], ["Database", bytes(s.database_bytes)], ["Free on the disk", lamp(s.disk_free_bytes < s.disk_total_bytes * .1 ? "wait" : "good", `${bytes(s.disk_free_bytes)} of ${bytes(s.disk_total_bytes)}`)], ["Last backup", lamp(s.last_backup ? "good" : "wait", s.last_backup ? ago(s.last_backup) : "never")], ["Backups by schedule", s.scheduled_backup ? "yes" : "no, set backup_every_hours"], ["Version", s.version], ["Running since", when(s.started)], ["System", `${s.os}, ${s.go}`])),
      s.files.length > 0 && panel("Log files that the server reads", {}, table(["File", "State", "#Lines", "Behind", "Last line"], s.files.map((f) => [mono(f.path), lamp(f.problem ? "bad" : "good", f.problem || "Reading"), num(f.lines), bytes(f.behind_bytes), f.last ? ago(f.last) : "none"]))),
      panel("Interface", { note: "answers since the start" }, table(["Route", "#Requests", "#Failed", "#Mean", "#95% within"], [...s.routes].sort((a, b) => b.count - a.count).slice(0, 15).map((r) => [mono(r.route), num(r.count), num(r.failed), length(r.mean_ms / 1000), length(r.p95_ms / 1000)])))),
  ];
}
async function sources(ctx) {
  const r = await api("/sources");
  return [panel(count(r.items.length, "source"), { note: "what delivers events" }, r.items.length ? table(["Source", "State", "#Events", "Data", "#Not understood", "First seen", "Last event", "Tell me after a silence of"], r.items.map((s) => [mono(s.id), s.silent ? lamp("bad", "Silent") : lamp("good", "Delivering"), num(s.events), bytes(s.bytes), num(s.failures), when(s.first_seen, false), ago(s.last_seen),
    may("analyst") ? pick("silence", { ...{ 0: "never", 10: "10 minutes", 60: "1 hour", 360: "6 hours", 1440: "1 day" }, ...(s.silence_seconds % 60 === 0 && ![0, 600, 3600, 21600, 86400].includes(s.silence_seconds) && { [s.silence_seconds / 60]: length(s.silence_seconds) }) }, String(Math.max(0, s.silence_seconds) / 60), (e) => ctx.act(() => api("/sources", "PUT", { id: s.id, minutes: Number(e.target.value) }), "Saved.")) : s.silence_seconds > 0 ? length(s.silence_seconds) : "never"])) : empty("Nothing has delivered events yet. Use an agent, syslog, or the interface under /api/v1/ingest."))];
}
async function dead(ctx) {
  if (!may("analyst")) return [empty("This needs the role analyst.")];
  const q = ctx.q, r = await api("/dead-letters" + query({ q: q.get("q"), source: q.get("source"), limit: PAGE, offset: q.get("offset") }));
  return [
    filters(ctx, [{ name: "q", label: "Text" }, { name: "source", label: "Source" }]),
    panel(count(r.total, "record"), { note: "kept until they can be read", tools: r.total > 0 && h("span", { class: "buttons" }, button("Process them again", () => ctx.act(() => api("/dead-letters/retry", "POST", { ids: [] }), "The oldest records are being processed again."), "tool"), may("admin") && button("Remove all", () => ctx.ask("Remove all records?", { about: `${num(r.total)} records that no rule has seen will be gone.`, go: "Remove all", danger: true }, () => api("/dead-letters", "DELETE"), "The records were removed."), "tool")) },
      r.items.length ? table(["Received", "Source", "Why", "Record", ""], r.items.map((d) => [when(d.at), mono(d.source), d.reason, h("span", { class: "mono two" }, d.data), h("span", { class: "buttons" }, button("Read", () => { const x = dialog("Record", h("p", { class: "soft" }, d.reason), copyable(d.data), h("div", { class: "end" }, button("Close", () => x.close(), "do"))); }, "link"), d.retried ? soft("tried again") : button("Again", () => ctx.act(() => api("/dead-letters/retry", "POST", { ids: [d.id] }), "The record is being processed again."), "link"))]))
        : empty("Every record was understood."), pager(ctx, r.total))];
}

// --- audit log

export async function audit(ctx) {
  if (!may("admin")) return [heading("Audit log"), empty("This needs the role administrator.")];
  const q = ctx.q, [r, ok] = await Promise.all([api("/audit" + query({ actor: q.get("actor"), action: q.get("action"), q: q.get("q"), limit: PAGE, offset: q.get("offset") })), api("/audit/check")]);
  return [
    heading("Audit log", "Who has changed what. Every entry is sealed together with the one before it, so that a later change is noticed."),
    h("p", { class: "chosen" }, ok.intact ? lamp("good", `Unbroken: all ${num(ok.entries)} entries fit together`) : lamp("bad", `Not to be trusted from entry ${ok.first_broken} on: ${ok.why}`), ok.keyed_from > 1 && r.items.some((e) => e.id < ok.keyed_from) && soft(` Entries before number ${ok.keyed_from} come from an earlier version, which did not protect them with a key.`)),
    filters(ctx, [{ name: "actor", label: "Who" }, { name: "action", label: "Action", hint: "for example login" }, { name: "q", label: "Text" }]),
    panel(count(r.total, "entry", "entries"), {}, r.items.length ? table(["Time", "Who", "Address", "Action", "Object", "Detail"], r.items.map((e) => [when(e.at), e.actor, mono(e.ip || ""), words(e.action.replaceAll(".", ", ")), e.object || "", soft(e.detail || "")])) : empty("No entry fits."), pager(ctx, r.total)),
  ];
}

// --- settings

const ROLES = { viewer: "Viewer: reads everything", analyst: "Analyst: works on incidents and rules, proposes measures", responder: "Responder: also approves and runs measures", admin: "Administrator: everything" };
const MACHINE = { gateway: "Gateway: delivers events and fetches blocks", ingest: "Delivery: only delivers events", enforcer: "Enforcement: only fetches what to block", viewer: "Viewer: reads everything", analyst: "Analyst", responder: "Responder", admin: "Administrator" };
export async function settings(ctx, tab) {
  const t = { "": "My account", people: may("admin") && "People", keys: may("admin") && "API keys", channels: "Notifications", keep: "Storage and defaults", config: may("admin") && "Configuration" };
  return [heading("Settings"), tabs("settings", tab, t), ...(await ({ people, keys, channels, keep, config }[t[tab] ? tab : ""] || account)(ctx))];
}
async function account(ctx) {
  const me = await api("/me");
  const secure = async () => {
    try {
      const t = await api("/me/totp", "POST");
      ctx.ask("Add a second factor", { about: "Enter this key in an authenticator app, then the code that the app shows.", go: "Turn it on", fields: [{ name: "key", label: "Key", value: t.secret.replace(/(.{4})/g, "$1 ").trim() }, { name: "code", label: "Code from the app", required: true, inputmode: "numeric", autocomplete: "one-time-code" }, { name: "password", label: "Your password", type: "password", required: true, autocomplete: "current-password" }] }, (v) => api("/me/totp", "PUT", { secret: t.secret, code: v.code, password: v.password }), "The second factor is on.");
    } catch (e) { ctx.say(e.message, true); }
  };
  return [h("div", { class: "grid" }, panel(me.name, { cls: "half" }, pairs(["Role", ROLES[me.role] || me.role], ["Second factor", me.two_factor ? lamp("good", "On") : lamp("wait", "Off")]), h("p", { class: "body buttons" },
    button("Change password", () => ctx.ask("Change password", { about: "All your sessions end, and you sign in again.", go: "Change password", fields: [{ name: "old", label: "Old password", type: "password", required: true, autocomplete: "current-password" }, { name: "new", label: "New password", type: "password", required: true, minlength: 12, autocomplete: "new-password", hint: "At least 12 characters." }] }, (v) => api("/me/password", "POST", v))),
    me.two_factor ? button("Turn off the second factor", () => ctx.ask("Turn off the second factor", { danger: true, go: "Turn it off", fields: [{ name: "password", label: "Your password", type: "password", required: true, autocomplete: "current-password" }] }, (v) => api("/me/totp", "DELETE", { ...v, code: "" }), "The second factor is off.")) : button("Add a second factor", secure, "do"))),
    panel("This server", { cls: "half" }, pairs(["Version", me.version], ["Interface", h("a", { href: "/api/v1/openapi.json", target: "_blank" }, "OpenAPI document")])))];
}
// API keys belong to programs, so they go on working without the person who made them.
const KEYS = { name: "revoke", label: "Also revoke the API keys this person has made", type: "checkbox", hint: "Programs that use them stop working at once." };
const left = (r) => (r.keys_left?.length ? ` ${count(r.keys_left.length, "API key")} of theirs still ${r.keys_left.length === 1 ? "works" : "work"}: ${r.keys_left.join(", ")}.` : "");
async function people(ctx) {
  const r = await api("/users"), done = (what) => (x) => { once(what, "The first password is shown only now. It has to be changed at the first login.", x.password); };
  const add = () => ctx.ask("Add a person", { go: "Add", fields: [{ name: "name", label: "Name", required: true, autocomplete: "off" }, { name: "role", label: "Role", options: ROLES, value: "analyst" }] }, async (v) => { const x = await api("/users", "POST", v); setTimeout(() => done("Tell " + v.name)(x), 0); }, "The person was added.");
  return [panel(count(r.total, "person", "people"), { tools: button("Add a person", add, "tool link") }, table(["Name", "Role", "State", "Second factor", "Created", "Last login", ""], r.items.map((u) => [u.name, u.name === ctx.me.name ? cap(u.role) : pick("role", Object.fromEntries(Object.keys(ROLES).map((k) => [k, k === "admin" ? "Administrator" : cap(k)])), u.role, (e) => ctx.act(() => api("/users/" + u.id, "PUT", { role: e.target.value }), "The role was changed. It counts at once.")), u.disabled ? lamp("off", "Locked out") : u.failed_logins >= 5 ? lamp("wait", count(u.failed_logins, "wrong password", "wrong passwords") + " since the last login") : u.must_change_password ? lamp("wait", "First password") : lamp("good", "Active"), u.two_factor ? lamp("good", "On") : lamp("wait", "Off"), when(u.created, false), u.last_login ? ago(u.last_login) : "never",
    u.name !== ctx.me.name && h("span", { class: "buttons" }, button("New password", () => ctx.ask("Set a new first password?", { about: `All sessions of ${u.name} end.`, go: "Set it" }, async () => { const x = await api(`/users/${u.id}/password`, "POST"); setTimeout(() => done("Tell " + u.name)(x), 0); }), "link"), u.two_factor && button("Remove second factor", () => ctx.ask("Remove the second factor?", { about: `Only if ${u.name} has lost it, and you are sure who is asking.`, go: "Remove", danger: true }, () => api(`/users/${u.id}/totp`, "DELETE"), "The second factor was removed."), "link"), u.disabled ? button("Let in again", () => ctx.act(() => api("/users/" + u.id, "PUT", { disabled: false }), "The account is active again."), "link")
      : button("Lock out", () => ctx.ask("Lock out " + u.name + "?", { about: "All sessions end at once.", go: "Lock out", danger: true, fields: [KEYS] }, (v) => api("/users/" + u.id, "PUT", { disabled: true, revoke_keys: v.revoke }), (r) => "The account is locked out." + left(r)), "link"), button("Remove", () => ctx.ask("Remove " + u.name + "?", { about: "Open incidents of this person belong to nobody afterwards.", go: "Remove", danger: true, fields: [KEYS] }, (v) => api("/users/" + u.id + query({ revoke_keys: v.revoke ? 1 : "" }), "DELETE"), (r) => "The person was removed." + left(r)), "link"))])))];
}
async function keys(ctx) {
  const r = await api("/keys");
  const add = () => ctx.ask("New API key", { about: "For programs. A gateway uses one to deliver what it sees and to fetch blocks.", go: "Make the key", fields: [{ name: "name", label: "What it is for", required: true, placeholder: "gateway of the shop" }, { name: "role", label: "May do", options: MACHINE }, { name: "days", label: "Valid for", options: { 365: "1 year", 90: "90 days", 30: "30 days", 0: "Until it is revoked" }, value: "365" }] }, async (v) => {
    const x = await api("/keys", "POST", { name: v.name, role: v.role, days: Number(v.days) });
    const url = location.origin;
    setTimeout(() => once("New API key", "The key is shown only now. Keep it out of files that others can read.", x.token, ...(v.role === "gateway" ? [h("p", { class: "soft" }, "For a Tameng gateway, set:"), `TAMENG_PLATFORM_URL=${url}\nTAMENG_PLATFORM_KEY=<the key above>`] : v.role === "ingest" ? [h("p", { class: "soft" }, "To try it:"), `curl -H "Authorization: Bearer $KEY" --data-binary @access.log ${url}/api/v1/ingest`] : v.role === "enforcer" ? [h("p", { class: "soft" }, "To fetch the list for a firewall:"), `curl -H "Authorization: Bearer $KEY" "${url}/api/v1/enforce/blocklist?format=nftables"`] : [])), 0);
  }, "The key was made.");
  return [panel(count(r.total, "key"), { tools: button("New key", add, "tool link") }, r.items.length ? table(["Name", "May do", "State", "Made by", "Made", "Last used", "Ends", ""], r.items.map((k) => { const over = k.expires && !k.expires.startsWith("0001"); return [k.name, MACHINE[k.role] || k.role, k.revoked && !String(k.revoked).startsWith("0001") ? lamp("off", "Revoked") : over && new Date(k.expires) < new Date() ? lamp("off", "Ended") : lamp("good", "Valid"), k.created_by, when(k.created, false), k.last_used ? ago(k.last_used) : "never", over ? ago(k.expires) : "never", !(k.revoked && !String(k.revoked).startsWith("0001")) && button("Revoke", () => ctx.ask("Revoke the key?", { about: `${k.name}. Programs that use it stop working at once.`, go: "Revoke", danger: true }, () => api("/keys/" + k.id, "DELETE"), "The key was revoked."), "link")]; })) : empty("Programs that deliver events or fetch blocks need a key."))];
}
async function channels(ctx) {
  const r = await api("/channels"), level = Object.fromEntries(LEVELS.slice(1).map((l) => [l, cap(l) + (l === "critical" ? "" : " or higher")]));
  const edit = (c) => ctx.ask(c ? "Change the channel" : "New channel", { about: "Messages name the rule, the severity and the number of the incident, but no addresses and no users.", fields: [{ name: "name", label: "Name", value: c?.name, required: true }, { name: "kind", label: "Kind", options: { slack: "Slack, Mattermost, Discord with /slack", webhook: "Webhook, signed JSON" }, value: c?.kind }, { name: "url", label: "Address", placeholder: "https://", required: !c, hint: c && "Empty keeps the present one." }, { name: "secret", label: "Secret for the signature", type: "password", hint: c ? "Only for webhooks. Empty keeps the present one." : "Only for webhooks. Stored encrypted." }, { name: "min_level", label: "Tell me about", options: level, value: c ? LEVELS[c.min_level] || c.min_level : "high" }] },
    (v) => api("/channels", "POST", { id: c?.id, revision: c?.revision, ...v, enabled: c?.enabled ?? true }), "The channel was saved. Send a test message to be sure.");
  return [panel(count(r.total, "channel"), { tools: may("admin") && button("New channel", () => edit(), "tool link") }, r.items.length ? table(["Name", "Kind", "Tells about", "State", ""], r.items.map((c) => [c.name, words(c.kind), level[LEVELS[c.min_level] || c.min_level], !c.enabled ? lamp("off", "Off") : c.error ? lamp("bad", c.error) : c.last_ok ? lamp("good", "Last message ", ago(c.last_ok)) : lamp("wait", "Nothing sent yet"), may("admin") && h("span", { class: "buttons" }, button("Send a test", () => ctx.act(() => api(`/channels/${c.id}/test`, "POST"), "The test message was accepted."), "link"), button("Change", () => edit(c), "link"), button(c.enabled ? "Switch off" : "Switch on", () => ctx.act(() => api("/channels", "POST", { id: c.id, revision: c.revision, name: c.name, kind: c.kind, min_level: LEVELS[c.min_level] || c.min_level, enabled: !c.enabled }), "Saved."), "link"), button("Remove", () => ctx.ask("Remove the channel?", { about: c.name, go: "Remove", danger: true }, () => api("/channels/" + c.id, "DELETE"), "The channel was removed."), "link"))])) : empty("Nobody is told about incidents yet."))];
}
async function keep(ctx) {
  const s = await api("/system/settings"), admin = may("admin");
  const change = () => ctx.ask("Storage and defaults", { about: "Shorter times remove old data within an hour.", fields: [{ name: "event_days", label: "Keep events for how many days", type: "number", min: 1, max: 3650, value: s.event_days }, { name: "incident_days", label: "Keep incidents and alerts for how many days", type: "number", min: 1, max: 3650, value: s.incident_days }, { name: "audit_days", label: "Keep the audit log for how many days", type: "number", min: 30, max: 3650, value: s.audit_days }, { name: "silence_minutes", label: "Tell me when a new source is silent for so many minutes", type: "number", min: 0, value: s.silence_minutes, hint: "0 means never. Each source can have its own time under System health." }, { name: "lookups", label: "People may ask reputation services", type: "checkbox", value: s.lookups, hint: "They learn the address, domain or checksum that somebody looks up. Nothing is asked without a person, and never about a private address." }] }, (v) => { const { automatic_response_paused, ...rest } = s; return api("/system/settings", "PUT", { ...rest, ...v }); }, "Saved.");
  return [panel("Storage and defaults", { cls: "half", tools: admin && button("Change", change, "tool link") }, pairs(["Events", count(s.event_days, "day")], ["Incidents and alerts", count(s.incident_days, "day")], ["Audit log", count(s.audit_days, "day")], ["New sources", s.silence_minutes ? `alert after ${count(s.silence_minutes, "minute")} of silence` : "silence is not reported"], ["Reputation services", s.lookups ? "may be asked by hand" : "are not asked"], ["Automatic measures", s.automatic_response_paused ? lamp("wait", "Paused") : lamp("good", "Allowed, where a policy says so")]))];
}
async function config() {
  const c = await api("/system/config");
  return [panel("Configuration in use", { note: "from the file and the environment; changes need a restart" }, h("pre", { class: "source", tabindex: "0" }, JSON.stringify(c.file, null, 2))),
    h("div", { class: "below" }, panel("Certificate and keys", {}, pairs(["Fingerprint", c.fingerprint ? mono(c.fingerprint) : "TLS is off, or the certificate comes from a file"], ["Key for secrets", c.master_key_from_environment ? "from the environment" : "from a file in the data directory; keep a copy of it apart from the backups"], ...Object.entries(c.reputation_keys).map(([k, v]) => [{ abuseipdb: "AbuseIPDB", crowdsec: "CrowdSec CTI", virustotal: "VirusTotal" }[k] || k, v ? lamp("good", "Key is set") : lamp("off", "No key")]))))];
}
