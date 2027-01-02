// The Maze page: whether it runs, who is in it, which rules lead there, what it
// is made of. Every figure comes from /api/maze; visitors wrote the paths, so
// everything is shown as text.
import { h, svg, api, num, count, ago, clock, hour, panel, table, mono, soft, sure } from "./lib.js";

const KIND = { "probable-ai-agent": "Probably an AI-assisted agent", "link-following-program": "Program that follows what it reads", "automated-scanner": "Automated scanner", "manual-probing": "Probing by hand", unclear: "Suspicious, kind unclear" };
const ACTION = { maze: "Lead into the maze", spare: "Keep out", watch: "Only note" };

const link = (label, click, cls = "link") => h("button", { type: "button", class: cls, click }, label);
const empty = (...t) => h("p", { class: "empty" }, ...t);
const lamp = (state, text) => h("span", { class: "lamp " + state }, text);
const options = (list, cur) => list.map(([v, t]) => h("option", { value: v, selected: v === cur }, t));
const words = (t) => t.split(/[\s,]+/).filter(Boolean);
const lines = (t) => t.split("\n").map((x) => x.trim()).filter(Boolean);
const never = (t) => !t || t.startsWith("0001");

export const saved = (r, done) => done + (r.saved === "data" ? " Saved in the data directory, because the configuration cannot be written." : r.saved === "memory" ? " This lasts until the next restart: neither the configuration nor the data directory can be written." : "");

// The switch of the maze, also for the Protection page.
export function mazeSwitch(ctx, on, small) {
  const save = (patch, done) => ctx.act(() => api("/api/maze", "PATCH", patch), (r) => saved(r, done));
  const flip = () => {
    const run = () => save({ enabled: !on }, on ? "The maze is off." : "The maze is on.");
    if (on) run();
    else sure("Switch the maze on?", "Visitors that fit a rule get invented pages instead of a refusal. Who is taken for an attacker by mistake is a person who sees invented data, so watch the first days.", "Switch on", false, run);
  };
  return h("button", { type: "button", class: small ? "switch small" : "switch", role: "switch", "aria-checked": String(on), "aria-label": "Maze", click: flip }, small ? (on ? "ON" : "OFF") : on ? "Maze ON" : "Maze OFF");
}

// What was typed into the test of a rule, and what it answered.
let trial = { path: "/wp-login.php", method: "GET", user_agent: "", detected: "", score: "0", confidence: "", requests: "0", honeytoken: false, decoy_path: false, refused: false }, answer = null;

export async function maze(ctx, id) {
  const [v, one] = await Promise.all([api("/api/maze"), id ? api("/api/maze/sessions/" + encodeURIComponent(id)).catch(() => null) : null]);
  const s = v.settings, totals = v.totals;
  const save = (patch, done, keep) => ctx.act(() => api("/api/maze", "PATCH", patch), (r) => saved(r, done), keep);
  const release = (client) => link("Let out", () => ctx.act(() => api(`/api/maze/sessions/${encodeURIComponent(client)}/release`, "POST"), "Let out, and kept out for a day."));

  const stat = (label, value, detail, cls = "") => h("div", { class: "stat " + cls }, h("p", { class: "soft" }, label), h("p", { class: "figure" }, value), h("p", { class: "soft" }, detail));

  return [
    h("div", { class: "heading" }, h("div", {}, h("h1", {}, "Maze"), h("p", { class: "soft" }, "A visitor that gives itself away gets an invented company instead of a refusal. Nothing in it comes from your application, and no request in it reaches your application.")),
      h("div", { class: "right" }, mazeSwitch(ctx, s.enabled))),
    !s.enabled && h("p", { class: "note" }, "The maze is off: nobody is led in, and it costs nothing."),
    s.enabled && !v.enforce && h("p", { class: "note warn" }, "Tameng only observes. The rules are tried and logged, but nobody is led in until you start blocking."),
    v.beside && h("p", { class: "note" }, "These settings were saved by the dashboard beside the configuration, and apply instead of it. ", link("Use the configuration again", () => sure("Use the configuration again?", "What was set on this page is dropped.", "Drop it", true, () => ctx.act(() => api("/api/maze/override", "DELETE"), "The settings of the configuration apply.")))),
    h("div", { class: "stats" },
      stat("In the maze", num(v.inside), "right now", v.inside ? "warm" : ""),
      stat("Caught", num(v.caught), "since the start"),
      stat("Pages given", num(v.pages), "since the start"),
      stat("Credentials used", num(totals.tokens_used), num(totals.tokens_given) + " shown to visitors", totals.tokens_used ? "warm" : ""),
      stat("Passed on", num(totals.tokens_shared), "used by another visitor", totals.tokens_shared ? "hot" : ""),
      stat("Slowed down", num(totals.rate_limited), "asked too fast")),
    h("div", { class: "grid" },
      one && visitor(one, v, ctx, release),
      id && !one && panel("Visitor", {}, empty("This visitor is no longer remembered. ", link("Back", () => ctx.go("maze")))),
      panel("Visitors", { note: "in the maze first, then the latest", cls: "full" }, v.sessions.length ? h("div", { class: "long" }, table(["Visitor", "State", "Looks like", "#Threat", "Confidence", "#Depth", "#Pages", "Last seen", ""], v.sessions.map((x) => [
        mono(x.client), x.inside ? lamp("bad", "In the maze") : never(x.caught) ? lamp("wait", "Watched") : lamp("off", "Left"), KIND[x.threat.verdict] || x.threat.verdict,
        num(x.threat.score), x.threat.confidence, num(x.depth), num(x.requests), ago(x.last), x.inside && release(x.client)]), (i) => ctx.go("maze/" + v.sessions[i].client))) : empty("Nobody suspicious yet. Visitors appear here as soon as a request of theirs is doubtful and the maze is on.")),
      rulesPanel(v, ctx, save),
      testPanel(v, ctx),
      panel("Environment", { note: "each part names the next one", cls: "full" },
        serviceMap(v.services, new Set(s.disabled_services), totals.services || {}),
        h("div", { class: "checks" }, v.services.map((x) => h("label", { title: x.about }, h("input", { type: "checkbox", checked: !(s.disabled_services || []).includes(x.id), change: (e) => {
          const off = new Set(s.disabled_services || []);
          if (e.target.checked) off.delete(x.id); else off.add(x.id);
          e.target.blur();
          save({ disabled_services: [...off] }, x.name + (e.target.checked ? " is in the maze." : " is left out."));
        } }), x.name, x.gated && soft(" locked"))))),
      settingsPanel(v, ctx, save),
      panel("Rule log", { note: "every time that a rule fitted", cls: "full" }, v.hits.length ? h("div", { class: "long" }, table(["Time", "Visitor", "Rule", "What came of it", "Path", "#Score", "#Times", "Because"], v.hits.map((x) => [
        hour(x.at, true), h("a", { href: "#/maze/" + x.client }, mono(x.client)), mono(x.rule), x.outcome, mono(x.path), num(x.score), num(x.count), (x.reasons || []).join(", ")]))) : empty("No rule has fitted yet.")),
      panel("Events", { note: "catches, credentials, releases", cls: "full" }, v.events.length ? h("div", { class: "long" }, table(["Time", "Event", "Visitor", "Part", "Detail"], v.events.map((x) => [
        hour(x.at, true), x.kind, h("a", { href: "#/maze/" + x.client }, mono(x.client)), x.service || "", h("span", {}, x.path && mono(x.path), x.note && " " + x.note)]))) : empty("Nothing has happened yet."))),
  ].filter(Boolean); // the view would print "false" for a note that does not apply
}

// --- one visitor

function visitor(x, v, ctx, release) {
  const seen = x.services || {};
  const fact = (name, value) => value && h("div", {}, h("dt", {}, name), h("dd", {}, value));
  return panel("Visitor " + x.client, { note: KIND[x.threat.verdict], cls: "full", tools: link("Close", () => ctx.go("maze"), "tool") },
    h("dl", { class: "facts" },
      fact("Threat score", `${num(x.threat.score)} of 100, ${x.threat.confidence} confidence`),
      fact("Why it is in the maze", x.why), fact("Calls itself", x.program), fact("Profile", x.profile),
      fact("First seen", clock(x.first)), fact("Caught", !never(x.caught) && clock(x.caught)),
      fact("Deepest point", x.depth ? "system " + x.depth + " of " + v.settings.depth : ""),
      fact("Credentials shown", (x.given || []).join(", ")), fact("Credentials used", (x.used || []).join(", ")),
      fact("Linked visitors", x.linked?.length > 0 && x.linked.map((c) => [h("a", { href: "#/maze/" + c }, mono(c)), " "]))),
    x.inside && h("p", {}, release(x.client)),
    serviceMap(v.services, new Set(v.settings.disabled_services), seen, true),
    x.threat.factors?.length ? table(["What the score is made of", "#Points"], x.threat.factors.map((f) => [f.name, num(f.points)])) : empty("Nothing counts against this visitor any more."),
    x.trail?.length ? h("div", { class: "long" }, table(["Time", "Method", "Path", "Part", "#Depth", "#Status", "Tests for"], [...x.trail].reverse().map((t) => [
      hour(t.at, true), t.method, mono(t.path), t.service, t.depth ? num(t.depth) : "", num(t.status), (t.tried || []).join(", ")]))) : empty("It has not asked for a page of the maze."));
}

// --- the map

// serviceMap draws the parts of the environment in the order in which one leads
// to the next, with the pages that each has given.
function serviceMap(services, off, counts, walked) {
  const width = 116, x = (i) => width / 2 + i * width;
  const on = services.map((s, i) => [s, i]).filter(([s]) => !off.has(s.id));
  const edge = (d, cls) => svg("path", { class: "edge " + cls, d, "marker-end": "url(#arrow)" });
  const edges = on.slice(1).map(([s, i], k) => edge(`M ${x(on[k][1]) + 48} 36 L ${x(i) - 50} 36`, walked && counts[s.id] && counts[on[k][0].id] ? "walked" : ""));
  if (on.length > 1) {
    const first = x(on[0][1]), last = x(on[on.length - 1][1]);
    edges.push(edge(`M ${last} 82 C ${last} 124, ${first} 124, ${first} 84`, ""), svg("text", { x: (first + last) / 2, y: 128, class: "soft" }, "the next system"));
  }
  return h("div", { class: "scroll", tabindex: "0" }, svg("svg", { viewBox: `0 0 ${services.length * width} 136`, class: "map", role: "img", "aria-label": "Parts of the maze and the pages that each has given" },
    svg("defs", {}, svg("marker", { id: "arrow", viewBox: "0 0 8 8", refX: "7", refY: "4", markerWidth: "7", markerHeight: "7", orient: "auto" }, svg("path", { d: "M0 0 8 4 0 8z", class: "head" }))),
    edges,
    services.map((s, i) => {
      const state = off.has(s.id) ? "off" : counts[s.id] ? "seen" : "";
      return svg("g", {}, svg("title", {}, s.about), svg("rect", { x: x(i) - 48, y: 18, width: 96, height: 36, rx: 3, class: "node " + state }),
        svg("text", { x: x(i), y: 40, class: state }, s.name), svg("text", { x: x(i), y: 72, class: "soft" }, off.has(s.id) ? "off" : count(counts[s.id] || 0, "page")));
    })));
}

// --- rules

function when(m) {
  const list = (l) => (l.length > 3 ? `one of ${l.length}` : l.join(" or "));
  return [m.honeytoken && "a decoy credential is used", m.decoy_path && "a decoy address is opened", m.refused && "the request is refused",
    m.detected?.length && "detected as " + list(m.detected), m.signals?.length && "found by " + list(m.signals), m.paths?.length && "path " + list(m.paths),
    m.methods?.length && m.methods.join(" or "), m.user_agents?.length && "User-Agent begins " + list(m.user_agents), m.over_threshold && "the threat score reaches the threshold",
    m.min_score && "threat score " + m.min_score + " or more", m.min_request_score && "request score " + m.min_request_score + " or more",
    m.min_confidence && "confidence " + m.min_confidence + " or more", m.min_requests && m.min_requests + " suspicious requests or more"].filter(Boolean).join(", and ");
}

function rulesPanel(v, ctx, save) {
  const rules = v.settings.rules || [], fitted = v.totals.rules || {};
  const put = (next, done) => save({ rules: next }, done);
  const tools = h("span", { class: "tools" }, link("Add a rule", () => ruleDialog(v, ctx, null), "tool link"),
    !v.builtin_rules && link("Built-in rules", () => sure("Use the built-in rules?", "Your rules are dropped.", "Drop my rules", true, () => save({ rules: null }, "The built-in rules apply.")), "tool"));
  return panel("Rules", { note: "asked from the highest priority down; the first that leads in or keeps out decides", cls: "full", tools },
    rules.length ? table(["On", "#Priority", "Rule", "When", "Then", "#Fitted", ""], [...rules].sort((a, b) => b.priority - a.priority).map((r) => [
      h("input", { type: "checkbox", class: "box", "aria-label": "Rule " + r.id, checked: r.enabled, change: (e) => { e.target.blur(); put(rules.map((x) => (x.id === r.id ? { ...x, enabled: e.target.checked } : x)), `Rule ${r.id} is ${e.target.checked ? "on" : "off"}.`); } }),
      num(r.priority), h("span", {}, mono(r.id), r.note && [h("br"), soft(r.note)]), when(r.when), h("span", {}, ACTION[r.action], r.profile && [h("br"), soft("profile " + r.profile)]), num(fitted[r.id] || 0),
      h("span", { class: "acts" }, link("Change", () => ruleDialog(v, ctx, r)), link("Delete", () => sure("Delete rule " + r.id + "?", "It no longer applies.", "Delete", true, () => put(rules.filter((x) => x.id !== r.id), "Rule deleted.")))),
    ])) : empty("There are no rules, so nobody is led in."),
    h("p", { class: "soft" }, "No rule can override what protects your users: a session, an address that regular users share, a page of another site, verified search engines, allowed networks and declared assessments always stay out."));
}

function ruleDialog(v, ctx, rule) {
  const r = rule || { id: "", enabled: true, priority: 30, action: "maze", note: "", when: {} }, m = r.when;
  const field = (label, el, cls = "") => h("label", { class: cls }, label, el);
  const input = (name, value, props = {}) => h("input", { name, value: value ?? "", autocomplete: "off", spellcheck: "false", ...props });
  const area = (name, value) => h("textarea", { name, rows: "3", spellcheck: "false", value: (value || []).join("\n") });
  const tick = (name, label, on) => h("label", {}, h("input", { type: "checkbox", name, checked: !!on }), label);
  const problem = h("p", { class: "problem", role: "alert" });
  const d = h("dialog", { class: "dialog large", close: () => d.remove(), "aria-label": rule ? "Change a rule" : "Add a rule" });
  const submit = async (e) => {
    e.preventDefault();
    const f = e.target.elements, when = {};
    const put = (key, value) => { if (Array.isArray(value) ? value.length : value) when[key] = value; };
    put("paths", lines(f.paths.value));
    put("methods", words(f.methods.value.toUpperCase()));
    put("detected", words(f.detected.value));
    put("signals", words(f.signals.value));
    put("user_agents", lines(f.user_agents.value));
    for (const k of ["honeytoken", "decoy_path", "refused", "over_threshold"]) put(k, f[k].checked);
    for (const k of ["min_score", "min_request_score", "min_requests"]) put(k, Number(f[k].value));
    put("min_confidence", f.min_confidence.value);
    const next = { id: rule ? rule.id : f.id.value.trim(), enabled: f.enabled.checked, priority: Number(f.priority.value), action: f.action.value, when };
    if (f.note.value.trim()) next.note = f.note.value.trim();
    if (f.profile.value) next.profile = f.profile.value;
    const others = (v.settings.rules || []).filter((x) => !rule || x.id !== rule.id);
    try {
      const done = await api("/api/maze", "PATCH", { rules: [...others, next] });
      d.close();
      ctx.say(saved(done, "Rule saved."));
      ctx.refresh();
    } catch (err) { problem.textContent = err.message; }
  };
  d.append(h("h2", {}, rule ? "Change rule " + rule.id : "Add a rule"), h("p", { class: "soft" }, "Every condition that you fill in must hold. Within a list, one entry is enough."),
    h("form", { submit },
      h("div", { class: "rule-form" },
        field("Name (small letters, digits, hyphens)", input("id", r.id, { required: true, disabled: !!rule, maxlength: "40" })),
        field("Priority, 0 to 1000", input("priority", r.priority, { type: "number", min: "0", max: "1000", required: true })),
        field("Then", h("select", { name: "action" }, options(Object.entries(ACTION), r.action))),
        field("Profile of the environment", h("select", { name: "profile" }, options([["", "the one of the maze"], ...v.profiles.map((p) => [p.name, p.name])], r.profile || ""))),
        field("Note", input("note", r.note, { maxlength: "200" }), "whole"),
        field("Paths, one per line, * stands for anything", area("paths", m.paths), "whole"),
        field("HTTP methods", input("methods", (m.methods || []).join(" "))),
        field("Detected as (see the attack map)", input("detected", (m.detected || []).join(" "), { placeholder: "content-discovery payload-probing" })),
        field("Found by rule, * allowed", input("signals", (m.signals || []).join(" "), { placeholder: "scan.* decoy.path" })),
        field("User-Agent begins with, one per line", area("user_agents", m.user_agents)),
        field("Threat score at least", input("min_score", m.min_score, { type: "number", min: "0", max: "100" })),
        field("Request score at least, 0 to 1", input("min_request_score", m.min_request_score, { type: "number", min: "0", max: "1", step: "0.05" })),
        field("Confidence at least", h("select", { name: "min_confidence" }, options([["", "any"], ["low", "low"], ["medium", "medium"], ["high", "high"]], m.min_confidence || ""))),
        field("Suspicious requests at least", input("min_requests", m.min_requests, { type: "number", min: "0" })),
        h("div", { class: "checks whole" }, tick("honeytoken", "A decoy credential is used", m.honeytoken), tick("decoy_path", "A decoy address is opened", m.decoy_path), tick("refused", "The request is refused", m.refused),
          tick("over_threshold", "Threat score over the threshold", m.over_threshold), tick("enabled", "Rule is on", r.enabled))),
      problem,
      h("div", { class: "end" }, h("button", { class: "do" }, "Save rule"), h("button", { type: "button", class: "do quiet", click: () => d.close() }, "Cancel"))));
  document.body.append(d);
  d.showModal();
}

function testPanel(v, ctx) {
  const text = (label, name, props = {}) => h("label", {}, label, h("input", { name, value: trial[name], autocomplete: "off", spellcheck: "false", ...props }));
  const tick = (name, label) => h("label", {}, h("input", { type: "checkbox", name, checked: trial[name] }), label);
  const form = h("form", { class: "form", input: () => form.setAttribute("data-still", ""), submit: async (e) => {
    e.preventDefault();
    const f = e.target.elements;
    for (const k of Object.keys(trial)) trial[k] = f[k].type === "checkbox" ? f[k].checked : f[k].value;
    form.removeAttribute("data-still");
    document.activeElement?.blur();
    try {
      answer = await api("/api/maze/test", "POST", { ...trial, detected: trial.detected.trim(), score: Number(trial.score), requests: Number(trial.requests) });
    } catch (err) { answer = null; ctx.say(err.message, true); }
    ctx.refresh();
  } },
    text("Path", "path", { required: true }), text("Method", "method"), text("User-Agent", "user_agent"), text("Detected as", "detected"),
    text("Threat score", "score", { type: "number", min: "0", max: "100" }), text("Suspicious requests", "requests", { type: "number", min: "0" }),
    h("label", {}, "Confidence", h("select", { name: "confidence" }, options([["", "none"], ["low", "low"], ["medium", "medium"], ["high", "high"]], trial.confidence))),
    h("div", { class: "checks" }, tick("refused", "Refused"), tick("honeytoken", "Decoy credential"), tick("decoy_path", "Decoy address")),
    h("button", { class: "do quiet" }, "Test"));
  return panel("Try the rules", { note: "against a request that you describe; nothing is sent or counted", cls: "full" }, form,
    answer && h("p", { role: "status" }, answer.rule ? [h("b", {}, ACTION[answer.action]), " by rule ", mono(answer.rule), ", because " + answer.reasons.join(", ") + "."] : h("b", {}, "No rule fits."),
      answer.watched.length > 0 && " Also noted by: " + answer.watched.join(", ") + ".", " ", soft("Threshold " + answer.threshold + ". Sessions and shared addresses are not part of the test: they always keep a visitor out.")));
}

// --- settings

function settingsPanel(v, ctx, save) {
  const s = v.settings;
  const own = (s.profiles || []).map((p) => `${p.name} | ${p.title} | ${p.systems.join(" ")}`).join("\n");
  const FIELDS = [
    ["sensitivity", "Sensitivity", { low: "Low: from a threat score of 70", balanced: "Balanced: from 50", high: "High: from 35" }, "From which score the rule on the threat score fits."],
    ["score_threshold", "A threshold of your own", "number", "10 to 100. 0 uses the one of the sensitivity."],
    ["adaptive", "Adaptive mode", "switch", "Leans toward what a visitor is after: a lead appears for somebody who looks for something and does not find it, or stops getting deeper. Programs that fire without reading wait longer."],
    ["profile", "Profile of the invented company", Object.fromEntries(v.profiles.map((p) => [p.name, `${p.name}: ${p.title} (${p.systems.slice(0, 3).join(", ")} …)`])), ""],
    ["profiles", "Profiles of your own", "profiles", "One per line: name | title | systems separated by spaces (at least three)."],
    ["depth", "Depth", "number", "How many systems one leads to the next, 1 to 12."],
    ["hold_minutes", "Let out after this many quiet minutes", "number", ""],
    ["delay_ms", "Pause before each page, in milliseconds", "number", ""],
    ["max_delay_seconds", "Longest wait of a time-based hole, in seconds", "number", ""],
    ["requests_per_second", "Requests per second of one visitor", "number", "Above it the visitor is told to wait."],
    ["spare_agents", "Assessments that you ordered", "list", "Beginnings of their User-Agent, one per line. They never enter the maze."],
  ];
  const inputs = FIELDS.map(([name, label, kind, help]) => {
    const id = "m-" + name, value = s[name];
    const el = typeof kind === "object" ? h("select", { id }, options(Object.entries(kind), value))
      : kind === "switch" ? h("input", { type: "checkbox", id, checked: value })
        : kind === "number" ? h("input", { type: "number", id, min: "0", value })
          : h("textarea", { id, rows: "3", spellcheck: "false", value: kind === "profiles" ? own : (value || []).join("\n") });
    const now = () => (typeof kind === "object" ? el.value : kind === "switch" ? el.checked : kind === "number" ? Number(el.value)
      : kind === "list" ? lines(el.value) : lines(el.value).map((l) => { const [n, title, systems] = l.split("|").map((x) => x.trim()); return { name: n, title: title || "", systems: words(systems || "") }; }));
    const first = JSON.stringify(now());
    return { name, now, changed: () => JSON.stringify(now()) !== first, node: h("div", { class: "setting" + (kind === "switch" ? " tick" : "") }, h("label", { for: id }, label), el, help && h("p", { class: "soft" }, help)) };
  });
  const form = h("form", { class: "settings", input: () => form.setAttribute("data-still", ""), submit: (e) => {
    e.preventDefault();
    const patch = Object.fromEntries(inputs.filter((f) => f.changed()).map((f) => [f.name, f.now()]));
    if (!Object.keys(patch).length) return ctx.say("Nothing was changed.");
    form.removeAttribute("data-still");
    document.activeElement?.blur();
    save(patch, "Saved. The new settings are in force.", true).then((ok) => ok || form.setAttribute("data-still", ""));
  } }, inputs.map((f) => f.node), h("p", { class: "end" }, h("button", { class: "do" }, "Save changes"), link("Discard", () => { form.removeAttribute("data-still"); document.activeElement?.blur(); ctx.refresh(); })));
  return panel("Settings", { note: "the page stops updating while you type", cls: "full" }, form);
}
