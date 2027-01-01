// What is recognised, and how: rules, exceptions, decoders, coverage, feeds.
import { h, api, query, num, count, compact, length, ago, when, severity, lamp, mono, soft, empty, link, button, heading, facts, pairs, panel, table, filters, pager, PAGE, LEVELS, words, cap, may, tabs, pick, pct } from "./lib.js";
import { entityName } from "./watch.js";

const TABS = { "": "Rules", _exceptions: "Exceptions", _decoders: "Decoders" };
const HOW = { signature: "Single event", "correlation: event_count": "Many events", "correlation: value_count": "Many different values", "correlation: temporal": "Several alerts together", "correlation: temporal_ordered": "Several alerts in order", "baseline: new_value": "Something new", "baseline: volume": "Unusual amount" };
// "5m0s" as the server writes it, in words.
const spanText = (w) => { const m = w.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/); return m ? [[m[1], "hour"], [m[2], "minute"], [m[3], "second"]].filter(([n]) => Number(n)).map(([n, u]) => count(Number(n), u)).join(" ") : w; };
const how = (k) => HOW[k] || cap(k.replace(/^\w+: /, "").replaceAll("_", " "));

export async function rules(ctx, id) {
  if (id === "_exceptions") return exceptions(ctx);
  if (id === "_decoders") return decoders(ctx);
  if (id === "_new") return editor(ctx, null);
  if (id.startsWith("_edit/")) return editor(ctx, id.slice(6));
  if (id) return rule(ctx, id);
  const q = ctx.q, { items } = await api("/rules"), kinds = [...new Set(items.map((r) => r.kind))];
  const text = (q.get("q") || "").toLowerCase(), level = LEVELS.indexOf(q.get("level"));
  const list = items.filter((r) => (!text || [r.id, r.title, r.description, ...r.techniques].join(" ").toLowerCase().includes(text)) && (level < 0 || LEVELS.indexOf(r.level) >= level) && (!q.get("kind") || r.kind === q.get("kind")) && (!q.get("origin") || r.origin === q.get("origin"))
    && ({ "": !r.building_block, off: !r.enabled, parts: r.building_block, without: r.enabled && !r.building_block && !r.has_data, noisy: r.results.false_positives > r.results.confirmed }[q.get("data") || ""]));
  const order = { alerts: (a, b) => b.results.alerts - a.results.alerts, level: (a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level), time: (a, b) => b.performance.nanos_per_event - a.performance.nanos_per_event }[q.get("order")];
  if (order) list.sort(order);
  return [
    heading("Detection rules", "Written in the Sigma format. Every rule carries tests, which run before it is accepted.", may("analyst") && button("New rule", () => ctx.go("rules/_new"), "do")),
    tabs("rules", "", TABS),
    filters(ctx, [{ name: "q", label: "Text", hint: "name, identifier or T1110" }, { name: "level", label: "Severity", options: { "": "Any", medium: "Medium or higher", high: "High or critical", critical: "Critical" } }, { name: "kind", label: "Method", options: { "": "Any", ...Object.fromEntries(kinds.map((k) => [k, how(k)])) } },
      { name: "data", label: "Show", options: { "": "All that raise alerts", without: "Without data since the start", noisy: "More false than correct", off: "Switched off", parts: "Parts of other rules" } }, { name: "origin", label: "Origin", options: { "": "Any", builtin: "Built in", custom: "Own" } }, { name: "order", label: "Order", options: { "": "Name", alerts: "Most alerts", level: "Severity", time: "Slowest first" } }]),
    panel(count(list.length, "rule"), {}, list.length ? table(["Rule", "Severity", "Method", "State", "#Alerts", "#Confirmed", "#False", "#Time per event", "ATT&CK"], list.map((r) => [r.title, severity(r.level), how(r.kind), !r.enabled ? lamp("off", "Off") : r.has_data ? lamp("good", "On") : lamp("wait", "No data yet"), num(r.results.alerts), num(r.results.confirmed), num(r.results.false_positives), r.performance.checked ? length(r.performance.nanos_per_event / 1e9) : "–", soft(r.techniques.join(", "))]), (n) => "rules/" + encodeURIComponent(list[n].id)) : empty("No rule fits these filters.")),
  ];
}

async function rule(ctx, id) {
  const [r, ex] = await Promise.all([api("/rules/" + encodeURIComponent(id)), api("/exceptions")]), own = r.origin !== "builtin";
  const mine = ex.items.filter((x) => x.rule_id === id || x.rule_id === "*"), l = r.log, judged = r.results.confirmed + r.results.false_positives;
  return [
    heading(r.title, r.description,
      may("analyst") && button(r.enabled ? "Switch off" : "Switch on", () => (r.enabled ? ctx.ask("Switch the rule off?", { about: r.used_by.length ? `It raises no alerts until somebody switches it on again. What it finds still counts as a step for: ${r.used_by.join(", ")}.` : "Nothing will be recognised by it until somebody switches it on again.", go: "Switch off", danger: true }, () => api(`/rules/${encodeURIComponent(id)}/enabled`, "PUT", { on: false }), "The rule is off.") : ctx.act(() => api(`/rules/${encodeURIComponent(id)}/enabled`, "PUT", { on: true }), "The rule is on."))),
      may("analyst") && h("a", { class: "do quiet", href: "#/rules/_edit/" + encodeURIComponent(id) }, own ? "Change" : "Copy to an own rule"),
      may("analyst") && own && button("Remove", () => ctx.ask("Remove the rule?", { about: r.title, go: "Remove", danger: true }, async () => { await api("/rules/" + encodeURIComponent(id), "DELETE"); ctx.go("rules"); }, "The rule was removed."))),
    facts(["Identifier", mono(r.id)], ["Severity", severity(r.level)], ["Confidence", pct(r.confidence)], ["Method", how(r.kind)], r.threshold && ["Limit", `${num(r.threshold)} within ${spanText(r.window)}`], r.group_by && ["Counted for each", r.group_by.map(entityName).join(", ").toLowerCase()], ["State", r.enabled ? lamp("good", "On") : lamp("off", r.used_by.length ? "Off, still counted by other rules" : "Off")], ["Version", `${r.version}, ${own ? "own rule" : "built in"}`]),
    h("div", { class: "grid" },
      h("div", { class: "wide stack" },
        panel("Rule", { note: "Sigma" }, h("pre", { class: "source", tabindex: "0" }, r.source)),
        panel("Tests", { note: count(r.test_results.length, "test") + ", run just now" }, r.test_results.length ? table(["Test", "Expected", "Result", "Why"], r.test_results.map((t) => [t.test, t.want ? "alert" : "no alert", t.error ? lamp("bad", t.error) : lamp(t.want === t.got ? "good" : "bad", t.want === t.got ? "passed" : "failed"), soft(t.reason || "")])) : empty("This rule has no tests.")),
        panel("Versions", {}, table(["Version", "Saved", "By", "Note", "SHA-256"], r.versions.map((v) => [num(v.version), when(v.created), v.author, v.note, mono(v.sha256.slice(0, 16))])))),
      h("div", { class: "third stack" },
        panel("Results", { tools: link(`alerts?range=30d&rule=${encodeURIComponent(id)}`, "Alerts") }, pairs(["Alerts", num(r.results.alerts)], ["Confirmed", num(r.results.confirmed)], ["False positives", judged ? `${num(r.results.false_positives)} (${pct(r.results.false_positives / judged)} of those judged)` : num(r.results.false_positives)], ["Last alert", r.results.last ? ago(r.results.last) : "never"], ...(r.kind.startsWith("correlation") ? [["Counts", "what other rules have found"]] : [["Events checked", compact(r.performance.checked)], ["Events matched", compact(r.performance.matched)], ["Time per event", r.performance.checked ? length(r.performance.nanos_per_event / 1e9) : "–"]]))),
        panel("What it needs", {}, pairs(["Log", [l.product, l.category, l.service].filter(Boolean).join(", ") || "alerts of other rules"], ["Fields", r.required_fields.length ? r.required_fields.map((f) => [mono(f), h("br")]) : "–"])),
        panel("Exceptions", { tools: may("analyst") && button("Add", () => except(ctx, id, {}), "tool link") }, mine.length ? h("ul", { class: "body plain" }, mine.map((x) => h("li", {}, Object.entries(x.match).map(([k, v]) => [mono(`${k} = ${v}`), h("br")]), soft(x.reason)))) : empty("None.")),
        panel("What to do", {}, h("ul", { class: "body dots" }, r.response.map((x) => h("li", {}, x)))),
        panel("Can be harmless", {}, h("ul", { class: "body dots" }, r.false_positives.map((x) => h("li", {}, x)))),
        panel("ATT&CK", {}, h("p", { class: "body tags" }, r.techniques.map((t) => link("coverage/" + t, t))), r.references.length > 0 && h("ul", { class: "body plain" }, r.references.map((x) => h("li", {}, /^https:\/\//.test(x) ? h("a", { href: x, rel: "noreferrer", target: "_blank" }, x.replace("https://", "")) : x)))))),
  ];
}

const EXAMPLE = `title: Administrator logs in from outside
id: own-admin-login
status: experimental
description: Somebody used the account of the administrator from an address outside of the office.
tags: [attack.initial_access, attack.t1078]
falsepositives: [The administrator travels]
level: high
detection:
  login:
    event.action: login
    event.outcome: success
    user.name: administrator
  office:
    source.ip|cidr: 10.0.0.0/8
  condition: login and not office
tameng:
  confidence: 0.7
  entity: [source.ip, user.name]
  response:
    - Ask the person whether this was them.
  tests:
    - name: from outside
      fires: true
      events:
        - {event.action: login, event.outcome: success, user.name: administrator, source.ip: 203.0.113.5}
    - name: from the office
      fires: false
      events:
        - {event.action: login, event.outcome: success, user.name: administrator, source.ip: 10.1.2.3}
`;
const drafts = new Map(); // unsaved texts and the version they started from, while the page is open
async function editor(ctx, id) {
  const key = id || "_new";
  let draft = drafts.get(key);
  if (!draft) {
    draft = { text: EXAMPLE };
    if (id) { const r = await api("/rules/" + encodeURIComponent(id)); draft = r.origin === "builtin" ? { text: r.source.replace(/^id: .*$/m, "id: own-" + r.id) } : { text: r.source, version: r.version }; }
  }
  const keepDraft = () => drafts.set(key, { ...draft, text: area.value });
  const out = h("div", { class: "result", role: "status" }, empty("Check the rule to run its tests, or try it on events that are stored here."));
  const area = h("textarea", { class: "code", rows: 34, spellcheck: "false", "aria-label": "Rule in the Sigma format", value: draft.text, input: keepDraft, keydown: (e) => { if (e.key === "Tab" && !e.shiftKey && !e.altKey) { e.preventDefault(); area.setRangeText("  ", area.selectionStart, area.selectionEnd, "end"); keepDraft(); } } });
  const over = pick("range", { 24: "24 hours", 168: "7 days", 720: "30 days" }, "24");
  const show = (...n) => out.replaceChildren(...n.flat(Infinity).filter(Boolean));
  const run = (label, f) => async (e) => { const b = e.currentTarget; b.disabled = true; show(empty(label)); try { await f(); } catch (x) { show(h("p", { class: "error" }, x.message)); } finally { b.disabled = false; } };
  const report = (r) => [h("p", {}, lamp(r.failed ? "bad" : "good", r.failed ? `${count(r.failed, "test")} failed` : r.tests.length ? `All ${count(r.tests.length, "test")} passed` : "The rule is valid, but has no tests")),
    r.tests.length > 0 && table(["Test", "Expected", "Result", "Why"], r.tests.map((t) => [t.test, t.want ? "alert" : "no alert", t.error ? lamp("bad", t.error) : lamp(t.want === t.got ? "good" : "bad", t.got ? "alert" : "no alert"), soft(t.reason || "")])),
    r.advice.length > 0 && h("ul", { class: "dots" }, r.advice.map((a) => h("li", {}, a)))];
  const check = run("Running the tests…", async () => show(report(await api("/rules/check", "POST", { source: area.value }))));
  const replay = run("Reading stored events…", async () => {
    const r = await api("/rules/replay", "POST", { source: area.value, from: new Date(Date.now() - over.value * 3600e3).toISOString(), to: new Date().toISOString() });
    show(h("p", {}, lamp(r.alerts ? "wait" : "good", `${count(r.alerts, "alert")} in ${count(r.events, "event")}`), soft(` in ${length(r.seconds)}`, !r.complete && "; stopped at the limit, choose a shorter time")),
      r.examples?.length > 0 && table(["Time", "About", "Why"], r.examples.map((x) => [when(x.last), Object.values(x.entities).join(", "), soft(x.reason)])), h("p", { class: "soft" }, "Nothing was stored and nobody was told."));
  });
  const save = () => ctx.ask("Save the rule", { about: "Its tests run first. It is active at once.", fields: [{ name: "note", label: "What has changed", hint: "Kept with the version." }], go: "Save and switch on" }, async (v) => { const r = await api("/rules", "POST", { source: area.value, note: v.note, version: draft.version }); drafts.delete(key); ctx.go("rules/" + encodeURIComponent(r.ids[0])); }, "The rule is active.");
  return [
    heading(id ? "Change a rule" : "New rule", "The Sigma format, with tests and details for Tameng under the key tameng."),
    h("div", { class: "grid", "data-still": true }, h("section", { class: "panel half" }, h("header", {}, h("h2", {}, "Rule")), area),
      h("section", { class: "panel half" }, h("header", {}, h("h2", {}, "Trial")), h("div", { class: "trial" }, button("Check", check, "do"), button("Try on stored events", replay), h("label", {}, soft("of the last "), over), button("Save", save, "do")), out)),
  ];
}

// Keeps a rule quiet for something harmless, as narrow as possible.
export function except(ctx, rule, entities) {
  const e = Object.entries(entities);
  ctx.ask("Make an exception", { about: "The rule stays quiet when all of these fields have these values. Choose as many as possible, so that an attack is still seen.", go: "Make the exception", fields: [
    ...(e.length ? e.map(([k, v]) => ({ name: "m:" + k, label: `${entityName(k)}: ${v}`, type: "checkbox", value: true })) : [{ name: "field", label: "Field", required: true, placeholder: "source.ip", value: "source.ip" }, { name: "value", label: "Value", required: true, placeholder: "203.0.113.5" }]),
    { name: "reason", label: "Why is this harmless?", required: true },
    // The value is needed: keys that are numbers come in rising order, "Ever" first.
    { name: "days", label: "Valid for", options: { 30: "30 days", 7: "7 days", 90: "90 days", 365: "1 year", 0: "Ever" }, value: "30" }] },
  (v) => {
    const match = e.length ? Object.fromEntries(e.filter(([k]) => v["m:" + k])) : { [v.field]: v.value };
    if (!Object.keys(match).length) throw new Error("Choose at least one field.");
    return api("/exceptions", "POST", { rule, match, reason: v.reason, days: Number(v.days) });
  }, "The exception is active.");
}
async function exceptions(ctx) {
  const r = await api("/exceptions");
  return [heading("Detection rules", "Exceptions keep a rule quiet for something that is known to be harmless."), tabs("rules", "_exceptions", TABS),
    panel(count(r.total, "exception"), {}, r.items.length ? table(["Rule", "When", "Why", "By", "Added", "Ends", ""], r.items.map((x) => [x.rule_id === "*" ? "All rules" : link("rules/" + encodeURIComponent(x.rule_id), x.rule_id), Object.entries(x.match).map(([k, v]) => [mono(`${k} = ${v}`), h("br")]), x.reason, x.created_by, when(x.created, false), x.until && !x.until.startsWith("0001") ? ago(x.until) : "never", may("analyst") && button("Remove", () => ctx.act(() => api("/exceptions/" + x.id, "DELETE"), "The exception was removed."), "link")])) : empty("None. Make one from an alert that turned out to be harmless."))];
}

const DECODER = `name: own-shop
about: Logins of the shop
pattern: '^(?P<time>\\S+) login (?P<result>ok|bad) user=(?P<user__name>\\S+) ip=(?P<source__ip>\\S+)$'
auto: true
time: time
dataset: shop.login
category: authentication
action: login
outcome: {field: result, success: [ok], failure: [bad]}
log: {category: authentication, service: shop}
sample: '2026-01-31T08:00:00Z login bad user=alice ip=203.0.113.9'
`;
async function decoders(ctx) {
  const r = await api("/decoders"), out = h("div", { class: "result", role: "status" }, empty("Paste a line of a log to see which fields rules can use."));
  const line = h("textarea", { class: "code", rows: 5, "aria-label": "Line of a log", spellcheck: "false", value: "Jan 10 12:00:00 web-1 sshd[100]: Failed password for root from 203.0.113.5 port 40000 ssh2" });
  const format = pick("format", { "": "Recognise the format", ...Object.fromEntries([...r.builtin, ...r.own].map((d) => [d.name, d.name])) }, "");
  const run = async (e) => {
    const b = e.currentTarget; b.disabled = true;
    try {
      const x = await api("/decoders/try", "POST", { format: format.value, data: line.value });
      const all = { "event.dataset": x.dataset, "event.category": x.category, "event.action": x.action, "event.outcome": x.outcome, "host.name": x.host, ...x.fields };
      out.replaceChildren(table(["Field", "Value"], Object.entries(all).filter(([, v]) => v).map(([k, v]) => [mono(k), mono(v)])));
    } catch (x) { out.replaceChildren(h("p", { class: "error" }, x.message)); } finally { b.disabled = false; }
  };
  const edit = (d) => ctx.ask(d ? "Change the decoder" : "New decoder", { about: "Named groups of the pattern become fields; two underscores stand for a dot. The sample is tested before the decoder is saved.", fields: [{ name: "source", label: "Decoder", type: "textarea", rows: 16, value: d?.source || DECODER, required: true }] }, (v) => api("/decoders", "POST", { source: v.source, enabled: true }), "The decoder is active. Records that were not understood can be tried again under System health.");
  return [heading("Detection rules", "Decoders turn a line of a log into fields."), tabs("rules", "_decoders", TABS),
    h("div", { class: "grid" },
      h("section", { class: "panel", "data-still": true }, h("header", {}, h("h2", {}, "Try a line")), line, h("div", { class: "trial" }, format, button("Try", run, "do")), out),
      panel("Own decoders", { cls: "half", tools: may("analyst") && button("New decoder", () => edit(), "tool link") }, r.own.length ? table(["Name", "State", "Changed", ""], r.own.map((d) => [mono(d.name), lamp(d.enabled ? "good" : "off", d.enabled ? "On" : "Off"), [when(d.updated, false), soft(" by ", d.updated_by)], may("analyst") && h("span", { class: "buttons" }, button("Change", () => edit(d), "link"), button("Remove", () => ctx.act(() => api("/decoders/" + encodeURIComponent(d.name), "DELETE"), "The decoder was removed."), "link"))])) : empty("None. Write one for logs that the built-in decoders do not understand.")),
      panel("Built-in decoders", { cls: "half" }, table(["Name", "Reads"], r.builtin.map((d) => [mono(d.name), d.about]))))];
}

// --- ATT&CK

export async function coverage(ctx, id) {
  const r = await api("/coverage"), sel = r.techniques.find((t) => t.id === id), fed = r.techniques.filter((t) => t.rules_with_data).length;
  const cell = (t) => h("li", {}, h("a", { href: "#/coverage/" + t.id, class: t.alerts ? "seen" : t.rules_with_data ? "" : "partial", "aria-current": t.id === id && "true" }, h("span", {}, t.name.replace(/^.*: /, "")), t.alerts > 0 ? h("b", { title: count(t.alerts, "alert") + " in the last 30 days" }, num(t.alerts)) : soft(t.id)));
  return [
    heading("ATT&CK coverage", `${count(r.techniques.length, "technique")} of ATT&CK have at least one rule. For ${num(fed)} of them, events of the right kind have arrived since the start. A rule does not mean that every variant of a technique is seen. The names follow ATT&CK ${r.attack_version}.`),
    h("ul", { class: "legend top" }, h("li", {}, h("i", { class: "key seen" }), "Alerts in the last 30 days"), h("li", {}, h("i", { class: "key" }), "Watched"), h("li", {}, h("i", { class: "key partial" }), "Rule without data")),
    sel && panel(`${sel.id} ${sel.name}`, { tools: button("Close", () => ctx.go("coverage"), "tool") }, h("div", { class: "body" }, h("p", {}, sel.tactics.map(words).join(", "), ". ", h("a", { href: "https://attack.mitre.org/techniques/" + sel.id.replace(".", "/") + "/", rel: "noreferrer", target: "_blank" }, "Description at MITRE")), h("ul", { class: "plain" }, sel.rules.map((x) => h("li", {}, link("rules/" + encodeURIComponent(x), x)))))),
    h("div", { class: "matrix" }, r.tactics.map((t) => { const l = r.techniques.filter((x) => x.tactics.includes(t)); return h("section", {}, h("h2", {}, words(t)), h("p", { class: "soft" }, l.length ? count(l.length, "technique") : "no rule"), h("ul", {}, l.map(cell))); })),
  ];
}

// --- threat intelligence

const EVERY = { 900: "15 minutes", 3600: "hour", 21600: "6 hours", 86400: "day" };
// What the server takes of a feed; it refuses what it does not know.
const feedOf = (x, changes) => ({ id: x.id, name: x.name, kind: x.kind, url: x.url, enabled: x.enabled, every_seconds: x.every_seconds, confidence: x.confidence, lifetime_seconds: x.lifetime_seconds, revision: x.revision, ...changes });
export async function intelligence(ctx) {
  const q = ctx.q, [f, ind] = await Promise.all([api("/feeds"), api("/indicators" + query({ q: q.get("q"), kind: q.get("kind"), feed: q.get("feed"), limit: PAGE, offset: q.get("offset") }))]);
  const kind = Object.fromEntries(f.kinds.map((k) => [k.id, k]));
  const settings = (k, x) => ctx.ask(x ? "Change the feed" : k.name, { about: k.about, fields: [{ name: "name", label: "Name", value: x?.name || k.name, required: true }, { name: "url", label: "Address", value: x?.url || k.url, required: true, placeholder: "https://" }, { name: "secret", label: k.secret, type: "password", autocomplete: "off", hint: x?.has_secret ? "Empty keeps the present one. It is needed again when the server in the address changes." : "Stored encrypted." }, { name: "every", label: "Fetch every", options: { ...EVERY, ...(x && !EVERY[x.every_seconds] && { [x.every_seconds]: length(x.every_seconds) }) }, value: String(x?.every_seconds || 3600) }, { name: "confidence", label: "How far do you trust it, in percent", type: "number", min: 1, max: 100, value: x?.confidence || 70 }, { name: "days", label: "Forget an indicator after so many days without news", type: "number", min: 1, max: 365, value: Math.round((x?.lifetime_seconds || 7 * 86400) / 86400) }] },
    (v) => api("/feeds", "POST", feedOf(x || { kind: k.id, enabled: true }, { name: v.name, url: v.url, secret: v.secret, every_seconds: Number(v.every), confidence: v.confidence, lifetime_seconds: v.days * 86400 })), "The feed was saved and is being fetched.");
  const add = () => ctx.ask("Add a feed", { go: "Continue", fields: [{ name: "kind", label: "Kind", options: Object.fromEntries(f.kinds.map((k) => [k.id, k.name])) }] }, (v) => { setTimeout(() => settings(kind[v.kind]), 0); });
  const state = (x) => (!x.enabled ? lamp("off", "Off") : x.error ? lamp("bad", x.error) : x.last_ok ? [lamp("good", "Fetched ", ago(x.last_ok)), x.note && h("p", { class: "soft" }, cap(x.note), ".")] : lamp("wait", "Not fetched yet"));
  return [
    heading("Threat intelligence", "Known bad addresses, domains and files. A match raises the risk and is shown as a hint; it never blocks anybody alone.", may("admin") && button("Add a feed", add, "do")),
    panel(count(f.items.length, "feed"), { note: count(f.indicators, "indicator") }, f.items.length ? table(["Feed", "Kind", "State", "#Indicators", "#Trust", "Every", ""], f.items.map((x) => [x.name, kind[x.kind]?.name || x.kind, state(x), num(x.count), x.confidence + "%", EVERY[x.every_seconds] || length(x.every_seconds), h("span", { class: "buttons" },
      may("analyst") && x.enabled && button("Fetch now", () => ctx.act(() => api(`/feeds/${x.id}/sync`, "POST"), (r) => `${count(r.indicators, "indicator")} fetched.`), "link"),
      may("admin") && [button("Change", () => settings(kind[x.kind], x), "link"), button(x.enabled ? "Switch off" : "Switch on", () => ctx.act(() => api("/feeds", "POST", feedOf(x, { enabled: !x.enabled })), "Saved."), "link"), button("Remove", () => ctx.ask("Remove the feed?", { about: `${x.name} and its ${count(x.count, "indicator")}.`, go: "Remove", danger: true }, () => api("/feeds/" + x.id, "DELETE"), "The feed was removed."), "link")])]))
      : empty("No feed is set up, so events are compared with nothing. ", may("admin") ? "URLhaus and ThreatFox need a free key; a public blocklist as a list of lines needs none." : "An administrator can add one.")),
    h("div", { class: "below" }, filters(ctx, [{ name: "q", label: "Indicator", hint: "address, domain or checksum" }, { name: "kind", label: "Kind", options: { "": "Any", ip: "Address", network: "Network", domain: "Domain", url: "URL", hash: "Checksum" } }, { name: "feed", label: "Feed", options: { "": "Any", ...Object.fromEntries(f.items.map((x) => [x.id, x.name])) } }])),
    panel(count(ind.total, "indicator"), {}, ind.items.length ? table(["Value", "Kind", "Feed", "#Confidence", "About", "Last seen", "Expires"], ind.items.map((i) => [link("reputation/" + encodeURIComponent(i.value), mono(i.value)), words(i.type), i.feed, i.confidence + "%", soft(i.about || ""), ago(i.last_seen), ago(i.expires)])) : empty(f.indicators ? "No indicator fits." : "Indicators appear here after a feed was fetched."), pager(ctx, ind.total)),
    h("div", { class: "below" }, panel("Reputation services", { note: "asked about one value at a time, never for private addresses" }, table(["Service", "Tells", "Limit", "State"], f.providers.map((p) => [p.name, p.about, `${p.per_minute} a minute, ${num(p.per_day)} a day`, f.providers_ready.includes(p.id) ? lamp("good", "Ready") : lamp("off", "No key")])), h("p", { class: "body soft" }, "Keys are set on the server with TAMENG_CROWDSEC_KEY, TAMENG_ABUSEIPDB_KEY and TAMENG_VIRUSTOTAL_KEY."))),
  ];
}
