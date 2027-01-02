// One function per page. Each returns the nodes to show; ctx offers the
// catalogue, the route and a way to run an action and refresh.
import { h, api, num, count, pct, share, ms, compact, ago, clock, hour, outcome, OUTCOME, swatch, panel, table, mono, soft, level } from "./lib.js";
import { chartPanel, timeChart, trail, bars, LIMITS } from "./charts.js";

export { maze } from "./maze.js";
export { protection } from "./protection.js";

const STATUS = { open: "Open", confirmed: "Confirmed as an attack", false_positive: "False positive", auto_released: "Released by the AI panel", closed: "Closed, no activity for a day" };
const VERDICT = { malicious: "Attack", benign: "Harmless", uncertain: "Not sure" };
const PANEL = { agreed_malicious: "Both models agree that this is an attack.", agreed_benign: "Both models agree that this is harmless.", split: "The models disagree or are not sure enough. The decision is yours." };
const STAGE = { recon: ["Reconnaissance", "finds out what is there"], probe: ["Probing", "tests for weak points"], exploit: ["Exploitation", "uses a flaw"], impact: ["Impact", "takes data or does damage"] };
const PATCH = { shadow: "Observing", canary: "Trial on 25%", enforced: "Active", rolled_back: "Undone", expired: "Expired" };
const URGENCY = { P1: "Handle now", P2: "Handle today", P3: "Review this week", P4: "Good to know" };
const RANGES = { "15m": "15 minutes", "1h": "1 hour", "6h": "6 hours", "24h": "24 hours" };

const heading = (title, lead, ...right) => h("div", { class: "heading" }, h("div", {}, h("h1", {}, title), lead && h("p", { class: "soft" }, lead)), ...right);
const link = (label, click, cls = "link") => h("button", { type: "button", class: cls, click }, label);
const empty = (...t) => h("p", { class: "empty" }, ...t);
const lamp = (state, text) => h("span", { class: "lamp " + state }, text);
const choice = (options, current, pick, label) => h("div", { class: "choice", role: "group", "aria-label": label }, Object.entries(options).map(([k, v]) => h("button", { type: "button", "aria-pressed": String(k === current), click: () => pick(k) }, v)));

// --- overview

let range = "15m";
export async function overview(ctx) {
  const [s, events, incidents] = await Promise.all([api("/api/series?range=" + range), api("/api/events"), api("/api/incidents?status=open")]);
  const o = ctx.overview, t = s.total, stopped = t.refused + t.blocked, every = s.step_seconds < 60 ? s.step_seconds + " seconds" : count(Math.round(s.step_seconds / 60), "minute");
  const per = s.step_seconds < 60 ? every : every.replace(/^1 /, "");
  const stat = (label, value, detail, cls = "") => h("div", { class: "stat " + cls }, h("p", { class: "soft" }, label), h("p", { class: "figure" }, value), h("p", { class: "soft" }, detail));
  const top = Object.entries(s.methods).map(([id, value]) => ({ id, value, name: ctx.method(id).name })).sort((a, b) => b.value - a.value);
  const urgent = o.levels.P1;
  return [
    heading("Overview", "", h("div", { class: "right" }, choice(RANGES, range, (k) => { range = k; ctx.refresh(); }, "Time range"))),
    h("div", { class: "stats" },
      stat("Open incidents", num(o.open), urgent ? num(urgent) + " urgent" : "none is urgent", urgent ? "hot" : ""),
      stat("Requests", compact(t.requests), `${(t.requests / Math.max(1, t.seconds)).toFixed(1)} per second`),
      stat(o.enforce ? "Refused or blocked" : "Would be stopped", compact(stopped), share(stopped, t.requests) + " of all"),
      stat(o.enforce ? "Blocked right now" : "Would be blocked now", num(o.blocks), o.blocks ? "each for a limited time" : "nobody"),
      stat("Time added", t.p95_ms ? ms(t.p95_ms) : "–", "or less, for 95%"),
      stat("Application errors", compact(t.errors), "5xx or no answer", t.errors ? "warm" : "")),
    h("div", { class: "grid" },
      panel("Most urgent", { note: "open incidents", tools: link("All incidents", () => ctx.go("incidents"), "tool"), cls: "third" },
        incidents.length ? h("ul", { class: "list" }, incidents.slice(0, 7).map((i) => h("li", {}, h("a", { href: "#/incidents/" + i.id }, level(i), h("span", {}, ctx.method(i.method).name, h("br"), soft(i.succeeded ? "Got through, " : "", count(i.requests, "request"), ", ", ago(i.last))))))) : empty("Nothing to decide.")),
      panel("Latest decisions", { note: "newest first", cls: "wide" }, events.length ? table(["Time", "Result", "Method", "Route", "#Score", "Visitor"], events.slice(0, 12).map((e) => { const r = outcome(e); return [hour(e.time, true), h("span", { class: "result" }, swatch(r.cls), r.name), ctx.method(e.method).name, mono(e.route), pct(e.score), mono(e.client)]; }), (i) => ctx.go("incidents/" + events[i].incident)) : empty("Suspicious requests appear here within seconds.")),
      chartPanel("Requests", "per second", timeChart(s.points, [{ name: "Requests per second", cls: "o1", value: (p) => (p.seconds > 0 ? p.requests / p.seconds : 0) }], { format: (v, tick) => (v >= 100 ? num(Math.round(v)) : tick ? String(+v.toFixed(2)) : v.toFixed(1)) }), "half"),
      chartPanel("Suspicious requests", "per " + per, timeChart(s.points, Object.values(OUTCOME).map((x) => ({ name: x.name, cls: x.cls, value: (p) => p[x.key] })), { stacked: true, whole: true }), "half"),
      panel("What visitors tried", { note: "suspicious requests by method", cls: "third" }, top.length ? bars(top.slice(0, 8), (i) => ctx.go("map/" + i.id)) : empty("Nothing suspicious in this period.")),
      chartPanel("Time added by the inspection", "milliseconds", timeChart(s.points, [{ name: "95% of requests", cls: "o3", value: (p) => (p.requests ? p.p95_ms : null) }, { name: "Half of requests", cls: "o1", value: (p) => (p.requests ? p.p50_ms : null) }], { format: (v, tick) => (tick ? String(+v.toFixed(3)) : ms(v)), height: 176 }), "third"),
      panel("Health", { cls: "third" }, health(o))),
  ];
}

function health(o) {
  const ai = o.ai || {}, row = (name, state, text) => [h("dt", {}, name), h("dd", {}, lamp(state, text))];
  return h("dl", { class: "health" },
    o.through && row("Application", o.upstream === "closed" ? "good" : "bad", o.upstream === "closed" ? "Answering" : "Not answering: " + (o.upstream_error || "waiting")),
    row("Normal traffic", o.mature ? "good" : "wait", `${num(o.mature)} of ${count(o.routes, "route")} learned`),
    row("AI panel", ai.state === "closed" ? "good" : ai.state === "off" ? "off" : "bad", ai.state === "off" ? "Off, the rules work without it" : ai.state === "closed" ? `On, $${(ai.spent_usd_today || 0).toFixed(3)} of $${ai.budget_usd} today` : ai.last_error || "Waiting"),
    row("Log", o.journal_dropped ? "bad" : "good", o.journal_dropped ? count(o.journal_dropped, "entry", "entries") + " lost" : "Complete"),
    row("Inspection", o.failures ? "bad" : "good", o.failures ? count(o.failures, "failure") + ", requests forwarded" : "No failures"),
    o.witnessed > 0 && row("Read from logs", "none", count(o.witnessed, "event")),
    o.challenged > 0 && row("Browser puzzles", "none", num(o.challenged) + " sent"),
    row("Visitors in memory", "none", num(o.actors)),
    row("Running since", "none", clock(o.started)));
}

// --- incidents

let shown = "open", search = "";
export async function incidents(ctx, id) {
  const [all, groups] = await Promise.all([api("/api/incidents" + (shown === "open" ? "?status=open" : "")), api("/api/campaigns")]);
  const text = (i) => [i.id, i.client, i.session, i.address, i.wave, i.level, ctx.method(i.method).name, ...Object.keys(i.routes), ...i.refs].join(" ").toLowerCase();
  const cur = all.find((i) => i.id === id) || (id && !all.length ? null : all[0]);
  const queue = h("div", { class: "queue" });
  const field = h("input", { type: "search", placeholder: "Route, visitor, reference", "aria-label": "Search incidents", value: search, input: (e) => { search = e.target.value; list(); } });
  const rows = h("div", { class: "rows" });
  function list() {
    const hit = all.filter((i) => search.toLowerCase().split(/\s+/).every((w) => text(i).includes(w)));
    const groups = [...Object.entries(URGENCY).map(([k, v]) => [v, hit.filter((i) => i.status === "open" && i.level === k)]), ["Resolved", hit.filter((i) => i.status !== "open")]].filter(([, l]) => l.length);
    rows.replaceChildren(...(groups.length ? groups.flatMap(([name, l]) => [h("h2", {}, name, soft(" " + l.length)), h("ul", { class: "list" }, l.map((i) => h("li", {}, h("a", { href: "#/incidents/" + i.id, "aria-current": cur && i.id === cur.id && "true" }, level(i), h("span", {}, ctx.method(i.method).name, h("br"), soft(i.succeeded ? "Got through, " : "", count(i.requests, "request"), ", ", ago(i.last)))))))]) : [empty(search ? "No incident matches." : shown === "open" ? "Nothing to decide." : "No incidents yet.")]));
  }
  list();
  queue.append(h("div", { class: "filter" }, field, choice({ open: "Open", all: "All" }, shown, (k) => { shown = k; ctx.refresh(); }, "Which incidents")), rows);
  return [h("div", { class: "split" }, queue, cur ? incident(cur, ctx, groups.some((c) => c.id === cur.campaign)) : h("div", { class: "case" }, empty("Incidents appear here as soon as a request looks suspicious, the most urgent one on top.")))];
}

function story(i) {
  const routes = Object.keys(i.routes), who = i.session ? "A signed-in visitor" : "A visitor who is not signed in";
  return [`${who} sent ${count(i.requests, "suspicious request")} to `, routes.length === 1 ? mono(routes[0]) : count(routes.length, "different route"), ". ",
    i.refused === 0 ? "None was refused." : i.refused < i.requests ? `${num(i.refused)} ${i.refused === 1 ? "was" : "were"} refused.` : i.requests === 1 ? "It was refused." : "All were refused."];
}
// The scale shows the confidence of a rule against the four limits.
function gauge(v) {
  const fill = h("i", {});
  fill.style.width = v * 100 + "%";
  return h("div", { class: "gauge", title: pct(v) }, fill, LIMITS.map(([x]) => { const m = h("s", {}); m.style.left = x * 100 + "%"; return m; }));
}

// The requests of an incident. A button adds what the gateway kept of each one,
// the address, the device and the request, to the rows. That is fetched, and
// logged, only when somebody asks, and the page does not redraw while it shows.
const ABOUT = (k) => k === "address" || k === "connected from" || k === "x-forwarded-for" || k.startsWith("device") || k === "request";
function trailTable(id, steps) {
  const box = h("div", { class: "captures" });
  let kept = null, note = "";
  const field = (c, name) => (c.fields.find(([k]) => k === name) || [])[1];
  const rest = (c) => c.fields.filter(([k]) => !ABOUT(k));
  function draw() {
    const row = (s) => {
      const r = outcome(s), c = kept && kept.get(s.ref), peer = c && field(c, "connected from"), via = c && field(c, "x-forwarded-for"), dev = c ? c.fields.filter(([k]) => k.startsWith("device")) : [];
      return [hour(s.time, true),
        ...(kept ? [c ? [mono(field(c, "address") || "–"), peer && !peer.startsWith(field(c, "address") + ":") && [h("br"), soft("connected from "), mono(peer)], via && [h("br"), soft("X-Forwarded-For "), mono(via)]] : soft("–")] : []),
        [mono(s.route), c && field(c, "request") && [h("br"), mono(field(c, "request"))], dev.map(([k, v]) => [h("br"), soft(k.replace("device", "Device") + " "), mono(v)])],
        mono(s.rule || "–"), pct(s.score), h("span", { class: "result" }, swatch(r.cls), r.name), mono(s.ref),
        ...(kept ? [c && rest(c).length ? h("details", {}, h("summary", {}, "Browser, headers, body"), h("dl", { class: "about" }, rest(c).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, mono(v))]))) : soft("–")] : [])];
    };
    const head = ["Time", ...(kept ? ["Address"] : []), "Request", "Strongest evidence", "#Score", "Result", "Reference", ...(kept ? ["Detail"] : [])];
    box.replaceChildren(
      h("p", { class: "soft" }, note, kept
        ? h("button", { type: "button", class: "do quiet", click: hide }, "Hide address and device")
        : h("button", { type: "button", class: "do quiet", click: show }, "Show address, device and request")),
      table(head, steps.map(row)));
  }
  function hide() { delete box.dataset.still; kept = null; note = ""; draw(); }
  async function show() {
    try {
      const r = await api(`/api/incidents/${encodeURIComponent(id)}/capture`);
      kept = new Map(r.items.map((it) => [it.ref, it]));
      note = (r.items.length ? "Opening this was written to the log. The page does not update while it is open. " : r.enabled ? "Nothing was captured for this incident. It may have started before capture was switched on. " : 'Capture is off. Set "capture": {"enabled": true} where Tameng is configured and restart it. ');
      box.dataset.still = "";
    } catch (e) { note = e.message + " "; }
    draw();
  }
  draw();
  return box;
}

function incident(i, ctx, grouped) {
  const m = ctx.method(i.method), steps = i.trail || [], bola = i.methods.bola && i.session;
  const resolve = (attack, msg) => () => ctx.act(() => api(`/api/incidents/${i.id}/resolve`, "POST", { attack }), msg);
  const voice = (o, who) => o && h("div", { class: "voice" }, h("p", {}, h("b", {}, `${who}: ${VERDICT[o.verdict].toLowerCase()}`), ` (${pct(o.confidence)})`), h("p", {}, o.reason), o.next && h("p", {}, o.next), h("p", { class: "soft" }, o.model));
  const fact = (k, v) => h("div", {}, h("dt", {}, k), h("dd", {}, v));
  const before = i.requests - steps.length;
  // The same fact seen on several routes is one line.
  const facts = Object.values(i.findings.reduce((all, f) => { const k = [f.rule, f.where, f.evidence].join("|"), x = all[k]; all[k] = x ? { ...x, count: x.count + f.count, confidence: Math.max(x.confidence, f.confidence), decisive: x.decisive || f.decisive } : f; return all; }, {}));
  return h("article", { class: "case" },
    h("div", { class: "title" }, h("span", { class: "rank " + i.level }, i.priority), h("div", {}, h("h1", {}, m.name), h("p", {}, story(i)))),
    i.succeeded && h("p", { class: "breach" }, "The application's answer shows that this attack worked. Tameng withheld the answer if it was blocking; repair the application now."),
    i.status !== "open" ? h("p", { class: "verdict" }, `${STATUS[i.status]}${i.resolved_by === "operator" ? ", decided by an operator" : i.resolved_by === "AI panel" && i.status === "confirmed" ? " by the rules and both AI models" : ""}.`) : h("div", { class: "verdict" },
      h("p", {}, h("b", {}, "Is this an attack?"), " ", bola ? "If not, the block is lifted and this account may open other accounts' records for 30 days." : "If not, the block is lifted and the rules that were wrong count for less."),
      h("button", { type: "button", class: "do", click: resolve(true, "Recorded as an attack. Its rules now count for more.") }, "Attack"),
      h("button", { type: "button", class: "do quiet", click: resolve(false, "Recorded as a false positive. The block is lifted and its rules count for less." + (bola ? " You can withdraw this account's permission under Blocks." : "")) }, "False positive")),
    h("dl", { class: "facts" }, fact("First seen", clock(i.first)), fact("Last seen", ago(i.last)), fact("Suspicious requests", num(i.requests)), fact("Refused", num(i.refused)), i.reached > 0 && fact("Answered by the application", num(i.reached)), fact("Visitor", mono(i.client)), i.session && fact("Session", mono(i.session)), i.wave && fact("Same attack as", mono(i.wave)), grouped && fact("Part of", h("a", { href: "#/campaigns/" + i.campaign }, i.campaign)), fact("Incident", mono(i.id))),
    h("div", { class: "grid" },
      steps.length > 0 && panel("How it was detected", { note: steps.length > 1 ? "score of each request" : "", cls: "full" },
        steps.length > 1 && trail(steps),
        before > 0 && h("p", { class: "soft" }, `${count(before, "request")} in between ${before === 1 ? "is" : "are"} not shown.`),
        trailTable(i.id, steps)),
      panel("Evidence", { note: "a visitor is blocked after two kinds of evidence, one decisive proof or repeated refusals", cls: "full" },
        table(["What was seen", "Where", "Rule", "#Times", "#Confidence", ""], facts.map((f) => [mono(f.evidence || "(empty)"), f.where, h("span", {}, mono(f.rule), f.decisive && [h("br"), soft("decisive")]), num(f.count), pct(f.confidence), gauge(f.confidence)]))),
      (i.triage || i.skeptic) && panel("Second opinion", { note: "two AI models from different vendors", cls: "full" }, i.panel && h("p", { class: "body" }, PANEL[i.panel]), h("div", { class: "voices" }, voice(i.triage, "Analyst"), voice(i.skeptic, "Skeptic"))),
      panel(`Why the priority is ${i.priority}`, { cls: "half" }, h("ul", { class: "body plain" }, i.why.map((w) => h("li", {}, w)))),
      panel("Repair the application", { cls: "half" }, h("p", { class: "body" }, m.fix || "No advice for this method yet."), i.patch && h("p", { class: "body" }, "Until then, virtual patch ", h("a", { href: "#/patches" }, i.patch), " covers it."), h("p", { class: "body" }, h("a", { href: "#/map/" + i.method }, "More about this method")))));
}

// --- campaigns: one attacker behind many visitors

const PHASES = ["recon", "probe", "exploit", "impact"];
export async function campaigns(ctx, id) {
  const all = await api("/api/campaigns"), list = id ? all.filter((c) => c.id === id) : all;
  const some = (l, n = 6) => [...l.slice(0, n).map((x) => mono(x)), l.length > n && soft(`and ${num(l.length - n)} more`)];
  const one = (c) => h("section", { class: "panel campaign" }, h("header", {}, h("h2", {}, c.id), h("p", { class: "soft" }, `${clock(c.first)} to ${clock(c.last)}`), id && h("a", { href: "#/campaigns" }, "All campaigns")),
    c.worked && h("p", { class: "breach" }, "At least one of its attacks worked. Open the incidents below and repair the application."),
    h("ol", { class: "stages" }, PHASES.map((p) => { const s = c.stages[p]; return h("li", { class: s ? (p === "impact" && c.reached ? "on hit" : "on") : "" }, h("b", {}, STAGE[p][0]), h("br"), h("span", { class: "soft" }, s ? count(s.count, "request") + ": " + s.methods.map((m) => ctx.method(m).name).join(", ") : "not seen")); })),
    h("dl", { class: "facts" }, [["Suspicious requests", num(c.requests)], ["Refused", num(c.refused)], ["Answered by the application", num(c.reached)], ["Visitors", num(c.clients.length)], ["Addresses", num(c.addresses.length)], c.accounts?.length && ["Accounts", num(c.accounts.length)], c.programs?.length && ["Calls itself", c.programs.join(", ")]].filter(Boolean).map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))),
    h("dl", { class: "health" },
      h("dt", {}, "Why it is one attacker"), h("dd", {}, c.links?.length ? h("ul", { class: "plain" }, c.links.map((l) => h("li", {}, l))) : "Only one visitor so far."),
      h("dt", {}, "Incidents"), h("dd", {}, h("span", { class: "links" }, c.incidents.map((i) => h("a", { href: "#/incidents/" + i }, i)))),
      h("dt", {}, "Visitors"), h("dd", {}, h("span", { class: "links" }, some(c.clients)))));
  return [heading("Campaigns", "Visitors that belong together although they change their browser, account or address. What one of them did counts against the others."),
    ...(list.length ? list.map(one) : [empty(id ? "This campaign is over and was forgotten." : "No campaign at the moment. One appears here when suspicious visitors share something that others do not have.")])];
}

// --- what the site itself gives away, and what waits for those who take it

let planted = null;
export async function site(ctx) {
  const l = await api("/api/exposures");
  const make = (e) => {
    e.preventDefault();
    const place = new FormData(e.target).get("place").trim();
    document.activeElement?.blur();
    ctx.act(async () => { planted = { place, ...await api("/api/decoys", "POST", { place }) }; });
  };
  const copy = h("button", { type: "button", class: "do quiet", click: async () => { try { await navigator.clipboard.writeText(planted.credential); copy.textContent = "Copied"; } catch { copy.textContent = "Select it by hand"; } } }, "Copy");
  return [heading("Your site", "Attackers read what a site hands to everybody before they send anything unusual. This is what they find."),
    h("div", { class: "grid" },
      panel("What the site reveals", { note: l.length ? "repair these in the application" : "" }, l.length ? table(["What", "Where", "First seen", "Last seen"], l.map((x) => [x.text, mono(x.where), clock(x.first), ago(x.last)])) : empty("Nothing so far. Tameng reads each version of your scripts once, and notices functions that answer without a login.")),
      panel("Plant a decoy", { note: "a credential that nobody may ever use", cls: "half" },
        h("p", { class: "body" }, "Put it where a real key would be, for example in your app. Whoever sends it to your site has taken the app apart, and is refused from then on. The same name always gives the same credential."),
        h("form", { class: "form", submit: make }, h("label", {}, "Where you will put it", h("input", { name: "place", required: true, minlength: "2", maxlength: "40", pattern: "[a-z0-9][a-z0-9\\-]*", title: "Small letters, digits and dashes", placeholder: "android-app", autocomplete: "off", spellcheck: "false" })), h("button", { class: "do quiet" }, "Make a decoy")),
        planted && [h("p", { class: "soft" }, `For ${planted.place}:`), h("div", { class: "key" }, h("pre", { tabindex: "0" }, planted.credential), copy)]))];
}

// --- blocks

export async function blocks(ctx) {
  const [l, staff] = await Promise.all([api("/api/blocks"), api("/api/staff")]);
  // One person usually has a client and a session entry; show them as one row.
  const groups = Object.values(l.reduce((m, b) => { (m[b.incident || b.key] ??= []).push(b); return m; }, {}));
  const scope = { client: "browser", session: "login session", address: "whole address", account: "account" }, permits = Object.entries(staff);
  const form = (fields, label, send) => h("form", { class: "form", submit: (e) => { e.preventDefault(); const v = Object.fromEntries(new FormData(e.target)); document.activeElement?.blur(); send(v); } }, fields, h("button", { class: "do quiet" }, label));
  const field = (label, name, props = {}) => h("label", {}, label, h(props.options ? "select" : "input", { name, required: true, ...props, options: null }, props.options && Object.entries(props.options).map(([v, t]) => h("option", { value: v }, t))));
  return [heading("Blocks", "Every automatic block ends by itself after 24 hours at most."),
    h("div", { class: "grid" },
      panel(ctx.overview.enforce ? "Blocked now" : "Would be blocked now", { note: groups.length ? count(groups.length, "visitor") : "", cls: "full" }, groups.length ? table(["Reason", "Who", "Ends", "#Refused since", "Code they see", "", ""], groups.map((g) => [
        h("span", {}, h("b", {}, g[0].manual ? "Blocked by hand" : ctx.method(g[0].method).name), h("br"), soft(g[0].reason)),
        h("span", {}, g.map((b, n) => [n > 0 && h("br"), mono(b.key), soft(" " + scope[b.scope])])),
        clock(g[0].until), num(g.reduce((n, b) => n + b.refused, 0)), mono(g[0].ref || "–"),
        g[0].incident && h("a", { href: "#/incidents/" + g[0].incident }, "Evidence"),
        link("Lift", () => ctx.act(() => Promise.all(g.map((b) => api("/api/blocks/" + encodeURIComponent(b.key), "DELETE"))), "Block lifted."))])) : empty("Nobody is blocked.")),
      panel("Block somebody", { note: "for example after a report from your fraud team", cls: "half" }, form([
        field("Block an", "kind", { options: { address: "address", account: "account" } }), field("Address or account id", "who", { autocomplete: "off" }),
        field("For", "minutes", { options: { 60: "1 hour", 1440: "1 day", 10080: "7 days", 43200: "30 days" } }), field("Reason", "reason", { maxlength: "120" })],
        "Block", (v) => ctx.act(() => api("/api/blocks", "POST", { [v.kind]: v.who.trim(), minutes: Number(v.minutes), reason: v.reason }), "Blocked."))),
      panel("Allow access to other accounts", { note: "for support staff and administrators", cls: "half" }, form([
        field("Account id", "account", { autocomplete: "off" }), field("For", "days", { options: { 1: "1 day", 30: "30 days", 90: "90 days", 365: "1 year" } })],
        "Allow", (v) => ctx.act(() => api("/api/staff", "POST", { account: v.account.trim(), days: Number(v.days) }), "Allowed.")),
        permits.length > 0 && table(["Account", "Until", ""], permits.map(([k, until]) => [mono(k), clock(until), link("Withdraw", () => ctx.act(() => api("/api/staff/" + encodeURIComponent(k), "DELETE"), "Permission withdrawn."))]))))];
}

// --- patches and rules

export async function patches(ctx) {
  const l = await api("/api/patches");
  return [heading("Virtual patches", "They close a hole at the gateway until the code is repaired. A patch is observed first, then tried on 25% of visitors, then active. Hitting one established user is enough to undo it."),
    panel("Patches", { cls: "full" }, l.length ? table(["Place", "Accepts", "State", "#Checked", "#Hits", "Origin", ""], l.map((p) => [
      h("span", {}, mono(p.route), h("br"), mono(p.field)), p.kind === "type" ? h("span", {}, "only ", mono(p.type)) : h("span", {}, "anything except ", mono(p.pattern)),
      h("span", {}, h("b", {}, PATCH[p.state]), p.note && [h("br"), soft(p.note)]), num(p.seen), num(p.hits), h("span", {}, p.origin === "ai" ? "Proposed by the AI" : "Learned from traffic", h("br"), h("a", { href: "#/incidents/" + p.incident }, p.incident)),
      !["rolled_back", "expired"].includes(p.state) && link("Cancel", () => ctx.act(() => api(`/api/patches/${p.id}/reject`, "POST"), "Patch cancelled."))])) : empty("No patches yet. One is made by itself after an attack on a field whose normal content is already known."))];
}

export async function rules(ctx) {
  const [l, known] = await Promise.all([api("/api/rules"), api("/api/known")]), own = known.rules.length - known.built_in;
  const state = (x) => x.problem ? h("span", {}, h("b", {}, "Problem"), h("br"), soft(x.problem)) : "In use";
  const FEED = { rules: "Your own rules", addresses: "Suspicious addresses", log: "A log that Tameng reads", "block list": "Blocked addresses, written by Tameng" };
  return [heading("Rules", "Each decision you make changes how much a rule counts. A rule that suddenly hits many established users is limited: it still counts, but it cannot refuse on its own."),
    panel("Rules with feedback", { note: "every other rule still has its starting weight", cls: "full" }, l.length ? table(["Rule", "State", "#Right", "#Wrong", "#Precision", "", ""], l.map((r) => [mono(r.rule), r.limited ? h("span", {}, h("b", {}, "Limited"), h("br"), soft(r.reason)) : "Normal", num(r.hits), num(r.misses), pct(r.precision), gauge(r.precision),
      r.limited && link("Restore", () => ctx.act(() => api(`/api/rules/${encodeURIComponent(r.rule)}/restore`, "POST"), "Rule restored."))])) : empty("No feedback yet. Mark an incident as an attack or a false positive, and its rules appear here.")),
    known.files.length > 0 && panel("Files", { note: "read or written while Tameng runs", cls: "full" }, table(["File", "Contains", "#Entries", "Changed", "State"], known.files.map((f) => [mono(f.file), FEED[f.kind], num(f.entries), f.changed.startsWith("0001") ? "–" : ago(f.changed), state(f)]))),
    known.peers.length > 0 && panel("Other instances", { note: "blocks are shared with them", cls: "full" }, table(["Instance", "Last exchange", "#Blocks received", "State"], known.peers.map((p) => [mono(p.peer), p.last.startsWith("0001") ? "never" : ago(p.last), num(p.received), state(p)]))),
    panel("Published vulnerabilities and your own rules", { note: `${count(known.built_in, "rule")} built in${own > 0 ? `, ${num(own)} of yours` : ""}`, cls: "full", tools: link("Switch rules on or off", () => ctx.go("protection/known"), "tool link") },
      h("div", { class: "long", tabindex: "0", role: "region", "aria-label": "Published vulnerabilities" }, table(["Rule", "What it stops", "A request that fits"], known.rules.map((r) => [mono(r.id), h("span", {}, r.title, h("br"), soft(ctx.method(r.method).name)), !r.on ? h("b", {}, "is let through, the rule is off") : r.confidence >= .9 ? "is refused, the visitor is blocked" : r.confidence >= .75 ? "is refused" : "is recorded"]))))];
}

// --- attack map

const COVER = { covered: "Detected", partial: "Partly detected", outside: "Out of a gateway's reach" };
export async function map(ctx, id) {
  const { methods, seen } = await api("/api/catalog"), n = (s) => methods.filter((m) => m.status === s).length;
  const cur = methods.find((m) => m.id === id) || methods.filter((m) => seen[m.id]).sort((a, b) => seen[b.id] - seen[a.id])[0] || methods[0];
  return [heading("Attack map", `${methods.length} methods of attackers and their tools: ${n("covered")} detected, ${n("partial")} partly, ${n("outside")} that a gateway cannot see.`),
    h("div", { class: "grid" },
      h("div", { class: "matrix wide" }, Object.entries(STAGE).map(([k, [name, what]]) => h("section", { class: k }, h("h2", {}, name), h("p", { class: "soft" }, what), h("ul", {}, methods.filter((m) => m.stage === k).map((m) => h("li", {},
        h("a", { href: "#/map/" + m.id, class: m.status + (seen[m.id] ? " seen" : ""), "aria-current": m.id === cur.id && "true" }, h("span", {}, m.name, m.status !== "covered" && [h("br"), soft(COVER[m.status])]), seen[m.id] > 0 && h("b", { title: count(seen[m.id], "time") + " seen" }, compact(seen[m.id]))))))))),
      panel(cur.name, { cls: "third stick" }, h("dl", { class: "about" }, [["What the attacker does", cur.attacker], ["How Tameng notices", cur.defence], ["Permanent repair in the application", cur.fix], ["Status", COVER[cur.status]], ["Severity", `${cur.severity} of 10`], ["Seen here", count(seen[cur.id] || 0, "time")], ["References", [...(cur.cwe || []), ...(cur.attack || []), ...(cur.wstg || [])].join(", ")]].map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]))))];
}

// --- connect an application

let shownCode = { proxy: 0, account: 0, ask: 0 }, snippets;
export async function connect(ctx) {
  const s = await api("/api/setup");
  snippets ??= await (await fetch("connect.json")).json();
  const fill = (t) => t.replaceAll("{listen}", (s.listen || "127.0.0.1:8080").replace(/^(0\.0\.0\.0|\[::\])?:/, "127.0.0.1:")).replaceAll("{upstream}", s.upstream || "http://127.0.0.1:3000").replaceAll("{asks}", s.asks || "127.0.0.1:9799");
  const code = (kind) => {
    const list = snippets[kind], cur = list[shownCode[kind]];
    const copy = h("button", { type: "button", class: "tool", click: async () => { try { await navigator.clipboard.writeText(fill(cur.code)); copy.textContent = "Copied"; } catch { copy.textContent = "Select it by hand"; } setTimeout(() => { copy.textContent = "Copy"; }, 2000); } }, "Copy");
    return h("div", { class: "code" }, h("div", { class: "tabs", role: "group", "aria-label": "Technology" }, list.map((x, i) => h("button", { type: "button", "aria-pressed": String(i === shownCode[kind]), click: () => { shownCode[kind] = i; ctx.refresh(); } }, x.name)), copy), h("pre", { tabindex: "0" }, fill(cur.code)), cur.note && h("p", { class: "soft" }, fill(cur.note)));
  };
  const known = s.sessions ? s.identified / s.sessions : 0;
  const step = (done, title, state, ...body) => h("li", { class: done === true ? "done" : done === null ? "wait" : "todo" }, h("div", {}, h("h2", {}, title), h("p", { class: "status" }, state)), h("div", { class: "how" }, ...body));
  const ways = h("li", { class: "wait other" }, h("div", {}, h("h2", {}, "Or leave the route as it is"), h("p", { class: "status" }, s.asks ? `Your web server can ask at ${s.asks}.` : "Optional. Set auth_listen or logs.files in the configuration.")),
    h("div", { class: "how" }, h("p", {}, "Your web server can ask Tameng about each request, or Tameng only reads the logs. Both see less than the full route: no request bodies when asked, nothing but the first line in a log."), code("ask")));
  const steps = [
    step(s.requests > 0 && s.upstream_state === "closed", "Send the traffic through Tameng", s.upstream_state !== "closed" ? `The application at ${s.upstream} does not answer: ${s.upstream_error || "waiting"}.` : s.requests ? `${count(s.requests, "request")} arrived so far.` : "No request has arrived yet.",
      h("p", {}, "Tameng listens on ", mono(s.listen || "–"), " and forwards to ", mono(s.upstream || "–"), ". Change one line in front of it. The application itself stays as it is."), code("proxy")),
    step(s.unlisted_proxy ? false : s.requests > 0, "Tell visitors apart", s.unlisted_proxy ? `A proxy at ${s.unlisted_proxy} forwards visitors but is not trusted, so all of them look like one.` : s.requests ? "No unlisted proxy was seen." : "Waiting for the first request.",
      h("p", {}, "If a load balancer, CDN or proxy stands in front of Tameng, list its address under ", h("a", { href: "#/settings" }, "Settings"), ". Only then does Tameng believe the visitor's address that it reports.")),
    step(known > .5, "Say whose session it is", !s.sessions ? "No signed-in visitor yet. If there should be one, check the names of the session cookies under Settings." : `The account is known for ${pct(known)} of ${count(s.sessions, "request")} with a login.`,
      h("p", {}, "Tameng then notices when an account opens records of another, even if the application forgets to check. The application adds one header to its answers. Tameng removes it before the visitor sees it."), code("account")),
    step(s.mature > 0 && s.requests > 1000 ? s.enforce || null : false, "Watch for a week or two", `${num(s.mature)} of ${count(s.routes, "route")} learned${s.logins ? `, ${count(s.logins, "login attempt")} seen` : ", no login attempt recognised yet"}.`,
      h("p", {}, "While observing, nothing is refused. Go through the ", h("a", { href: "#/incidents" }, "incidents"), " and mark the false positives. Allow support staff who need other accounts' records under ", h("a", { href: "#/blocks" }, "Blocks"), ".")),
    step(s.enforce, "Start blocking", s.enforce ? "Dangerous requests are refused." : "Nothing is refused yet.", h("p", {}, "Use the button at the top right. The same button takes you back at once if something goes wrong.")),
    step(s.webhook || null, "Get told about incidents", s.webhook ? "A webhook is set." : "Optional. No webhook is set.", h("p", {}, "Set ", mono("TAMENG_WEBHOOK_URL"), " to a Slack channel or your own service, and run ", mono("tameng check-webhook"), ". Prometheus can read ", mono("/metrics"), " on the dashboard's port.")),
    step(s.ai || null, "Add the AI panel", s.ai ? "The AI panel is on." : "Optional. The AI panel is off.", h("p", {}, "Set ", mono("OPENROUTER_API_KEY"), " and run ", mono("tameng check-ai"), ". It receives masked fragments, never raw traffic."))];
  return [heading("Connect an application", "The state of each step comes from the traffic that Tameng sees."), h("ol", { class: "steps" }, steps, ways)];
}

// --- settings

const FIELDS = [
  ["app.own_hosts", "Your own domains", "list", "Redirects and WebSockets to other domains are suspicious. One per line, *.example.com is allowed."],
  ["trusted_proxies", "Trusted proxies", "list", "Addresses or networks of your load balancer, CDN or proxy, such as Kong or an AWS or Google Cloud load balancer. One per line."],
  ["app.proxy_headers", "Headers that your proxy really sets", "list", "For example X-Original-URL, or X-Forwarded-User behind a login proxy such as oauth2-proxy, an AWS load balancer with OIDC or Google IAP. Without this Tameng removes them or warns, because most proxies hand on what a visitor sends. List only what the proxy overwrites."],
  ["session_cookies", "Session cookies", "list", "Names of the cookies that hold a login."],
  ["app.webhook_hosts", "Domains visitors may register as webhooks", "list", "Empty means any public address."],
  ["app.jwt_algorithms", "Algorithms of your login tokens", "list", "For example RS256, which is what Keycloak uses by default. Empty means any except none."],
  ["allow_networks", "Networks exempt from behaviour checks", "networks", "For example your office: 203.0.113.0/24 support team. Attack patterns are still checked."],
  ["app.exceptions", "Exceptions", "exceptions", "Pages that are meant to receive what looks like an attack: path, field or *, methods, reason. For example: /cms content xss Editors write HTML"],
  ["exclude.hosts", "Subdomains without protection", "list", "Tameng forwards them without checking, blocking or counting them. One per line, such as static.example.com or *.dev.example.com. A visitor chooses the name it asks for, so list only names that your application or web server keeps apart."],
  ["exclude.paths", "Paths without protection", "list", "And everything below them, on every domain. One per line, such as /public. An address that is written in a roundabout way stays protected."],
  ["app.anonymous_paths", "Addresses that answer without a login on purpose", "list", "And everything below them. Tameng points out an address that calls itself internal, such as /admin/, when it answers a visitor without credentials. List here what is meant to be public."],
  ["app.strict_paths", "Parts of the site with strict checks", "list", "And everything below them. Even a fragment of an attack is refused there. For pages of administrators and APIs with fixed values, not for free text: more harmless texts are refused too."],
  ["challenge", "Puzzle for browsers", { off: "Never", suspicious: "Visitors who may be a program", always: "Everybody, for example during a flood" }, "The browser solves it by itself in about a second, once in 12 hours. Data requests, forms and verified search engines never get one."],
  ["pii_limit", "Personal data in one answer", "number", "More different email addresses, phone or identity numbers than this are flagged. 0 turns it off."],
  ["max_body_bytes", "Largest request, in bytes", "number", "Larger ones are refused."],
  ["inspect_bytes", "Inspected before a request is forwarded, in bytes", "number", ""],
  ["decoys", "Answer probes for secret files with an invented file", "switch", "The keys in it are useless, and give away whoever uses them later."],
  ["decoy_paths", "Addresses that only a thief would open", "list", "Addresses that your application does not have, such as /internal/export-v2. Hide them in an app or a script. Whoever opens one has taken it apart."],
  ["app.graphql_max_depth", "GraphQL: deepest query", "number", "Levels. 0 uses the built-in limit of 20."],
  ["app.graphql_max_alias", "GraphQL: names for one field", "number", "0 uses the built-in limits: 30 in a mutation and 150 in a query."],
  ["app.graphql_max_batch", "GraphQL: operations in one request", "number", "0 uses the built-in limit of 20."],
];
export async function settings(ctx) {
  const [c, s] = await Promise.all([api("/api/config"), api("/api/setup")]);
  const read = (path) => path.split(".").reduce((o, k) => o?.[k], c);
  const inputs = FIELDS.map(([path, label, kind, help]) => {
    const v = read(path), id = "f-" + path.replace(".", "-");
    const text = kind === "networks" ? (v || []).map((n) => `${n.cidr} ${n.reason}`).join("\n") : kind === "exceptions" ? (v || []).map((x) => `${x.path} ${x.field || "*"} ${x.methods.join(",")} ${x.reason}`).join("\n") : kind === "list" ? (v || []).join("\n") : "";
    const el = typeof kind === "object" ? h("select", { id }, Object.entries(kind).map(([k, name]) => h("option", { value: k, selected: k === v }, name))) : kind === "switch" ? h("input", { type: "checkbox", id, checked: v }) : kind === "number" ? h("input", { type: "number", id, min: "0", value: v }) : h("textarea", { id, rows: String(Math.max(2, text.split("\n").length)), spellcheck: "false", value: text });
    const now = () => (typeof kind === "object" ? el.value : kind === "switch" ? el.checked : kind === "number" ? Number(el.value) : el.value.split("\n").map((x) => x.trim()).filter(Boolean).map((x) => {
      const w = x.split(/\s+/);
      if (kind === "networks") return { cidr: w[0], reason: w.slice(1).join(" ") };
      if (kind === "exceptions") return { path: w[0], field: w[1] === "*" ? "" : w[1] || "", methods: (w[2] || "").split(",").filter(Boolean), reason: w.slice(3).join(" ") };
      return x;
    }));
    const first = JSON.stringify(now());
    return { path, el, now, changed: () => JSON.stringify(now()) !== first, node: h("div", { class: "setting" + (kind === "switch" ? " tick" : "") }, h("label", { for: id }, label), el, help && h("p", { class: "soft" }, help)) };
  });
  const save = (e) => {
    e.preventDefault();
    const patch = {};
    for (const f of inputs.filter((x) => x.changed())) {
      const [a, b] = f.path.split(".");
      if (b) (patch[a] ??= {})[b] = f.now(); else patch[a] = f.now();
    }
    document.activeElement?.blur();
    if (!Object.keys(patch).length) return ctx.say("Nothing was changed.");
    ctx.act(() => api("/api/config", "PATCH", patch), "Saved. The new settings are in force.", true);
  };
  return [heading("Settings", "Changes take effect at once and are written to the configuration file. Everything else is set in the file or the environment, see docs/configuration.md."),
    h("form", { class: "settings", submit: save }, inputs.map((f) => f.node), h("p", { class: "end" }, h("button", { class: "do" }, "Save changes"), soft(`Tameng ${s.version || ""}`)))];
}
