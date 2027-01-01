// Three views of the same events: who logs in, what goes over the network,
// and what the agents on the machines report.
import { h, api, query, num, count, compact, bytes, length, ago, when, lamp, mono, soft, empty, link, button, heading, facts, pairs, panel, table, filters, range, words, may, ask, once } from "./lib.js";
import { chartPanel, timeChart, merge, bars } from "./charts.js";
import { alertTable, eventTable } from "./watch.js";
import { propose } from "./respond.js";

// The rules that belong to each view.
const LOGIN = "ssh-*,login-*,web-login-*,intel-login,aws-root-login,chain-scan-logins", NETWORK = "network-*,intel-attacker,intel-outbound", MACHINE = "linux-*,windows-*,crypto-*,docker-*,falco-*,privileged-*,malware-*,kernel-*,intel-file";

const top = (r, to, none) => (r.items.length ? bars(r.items.map((x) => ({ name: x.value, value: x.n, to: to(encodeURIComponent(x.value)) }))) : empty(none));
const sum = (points, key) => points.reduce((n, p) => n + (p[key] || 0), 0);

export async function logins(ctx) {
  const r = ctx.q.get("range") || "24h", base = { range: r, category: "authentication" };
  const [s, users, from, hosts, ways, bad, last] = await Promise.all([
    api("/series" + query({ name: "login", range: r })),
    api("/events/top" + query({ ...base, field: "user.name", outcome: "failure", limit: 8 })),
    api("/events/top" + query({ ...base, field: "source.ip", outcome: "failure", limit: 8 })),
    api("/events/top" + query({ ...base, field: "host", outcome: "failure", limit: 8 })),
    api("/events/top" + query({ ...base, field: "event.auth_method", limit: 8 })),
    api("/alerts" + query({ range: r, rule: LOGIN, limit: 10 })),
    api("/events" + query({ ...base, outcome: "success", limit: 15 }))]);
  const points = merge(s), yes = sum(points, "success"), no = sum(points, "failure"), to = "events?range=" + r + "&category=authentication&outcome=failure";
  return [
    heading("Logins", "Over SSH, on machines, in applications, databases and clouds.", range(ctx)),
    h("div", { class: "stats four" },
      stat("Successful", compact(yes)), stat("Failed", compact(no), "", no > yes && no > 20 ? "warm" : ""),
      stat("Users with failures", users.items.length < 8 ? num(users.items.length) : "8 or more"), stat("Addresses with failures", from.items.length < 8 ? num(from.items.length) : "8 or more")),
    h("div", { class: "grid" },
      chartPanel("Logins", "by result", timeChart(points, [{ key: "success", name: "Successful", cls: "o1" }, { key: "failure", name: "Failed", cls: "o3" }], { format: compact })),
      panel("Whose logins fail", { cls: "third" }, top(users, (v) => `${to}&user=${v}`, "No login has failed.")),
      panel("Where they come from", { cls: "third" }, top(from, (v) => "reputation/" + v, "No login has failed.")),
      panel("On which machines", { cls: "third" }, top(hosts, (v) => `${to}&host=${v}`, "No login has failed.")),
      panel("Alerts about logins", { tools: link(`alerts?range=${r}&rule=${LOGIN}`, "All") }, bad.items.length ? alertTable(bad.items) : empty("No rule has found anything about logins.")),
      panel("Latest successful logins", { cls: "wide", tools: link(`events?range=${r}&category=authentication&outcome=success`, "All") }, last.items.length ? eventTable(last.items) : empty("Nobody has logged in in this period.")),
      panel("How people log in", { cls: "third" }, top(ways, (v) => `events?range=${r}&field.event.auth_method=${v}`, "The logs do not say."))),
  ];
}
const stat = (label, value, detail, cls = "") => h("div", { class: "stat " + cls }, h("p", { class: "soft" }, label), h("p", { class: "figure" }, value), detail && h("p", { class: "soft" }, detail));

export async function network(ctx) {
  const r = ctx.q.get("range") || "24h", base = { range: r, category: "network" };
  const [s, from, to, ports, blocked, lands, bad, last] = await Promise.all([
    api("/series" + query({ name: "network", range: r })),
    api("/events/top" + query({ ...base, field: "source.ip", limit: 8 })),
    api("/events/top" + query({ ...base, field: "destination.ip", limit: 8 })),
    api("/events/top" + query({ ...base, field: "destination.port", limit: 8 })),
    api("/events/top" + query({ ...base, field: "source.ip", outcome: "failure", limit: 8 })),
    api("/sums" + query({ name: "country", range: r, limit: 8 })),
    api("/alerts" + query({ range: r, rule: NETWORK, limit: 10 })),
    api("/events" + query({ ...base, limit: 15 }))]);
  const points = merge(s), ev = "events?range=" + r + "&category=network";
  return [
    heading("Network", "From firewalls, network sensors such as Suricata and Zeek, and the connections that agents see.", range(ctx)),
    h("div", { class: "grid" },
      chartPanel("Connections", "by result", timeChart(points, [{ key: "success", name: "Allowed", cls: "o1" }, { key: "failure", name: "Refused", cls: "o3" }, { key: "unknown", name: "Not known", cls: "o0" }].filter((x) => x.key !== "unknown" || sum(points, "unknown")), { format: compact })),
      panel("Most active sources", { cls: "third" }, top(from, (v) => "reputation/" + v, "No connections in this period.")),
      panel("Most refused sources", { cls: "third" }, top(blocked, (v) => "reputation/" + v, "Nothing was refused.")),
      panel("Destinations", { cls: "third" }, top(to, (v) => `${ev}&dst=${v}`, "No connections in this period.")),
      panel("Destination ports", { cls: "third" }, top(ports, (v) => `${ev}&field.destination.port=${v}`, "The logs do not name ports.")),
      panel("Countries of sources", { cls: "wide" }, top(lands, (v) => `events?range=${r}&field.source.geo.country_iso_code=${v}`, "Countries need a table of networks: set geo_csv in the configuration of the server.")),
      panel("Alerts about the network", { tools: link(`alerts?range=${r}&rule=${NETWORK}`, "All") }, bad.items.length ? alertTable(bad.items) : empty("No rule has found anything about the network.")),
      panel("Latest records", { tools: link(ev, "All") }, last.items.length ? eventTable(last.items) : empty("Send firewall or sensor logs to see connections here."))),
  ];
}

// --- machines with an agent

const CAN = { block_ip: "block addresses", kill_process: "stop processes", lock_user: "lock users", isolate_host: "isolate itself", quarantine_file: "put files into quarantine" };
export async function endpoints(ctx, id) {
  const { items } = await api("/agents");
  if (id) return endpoint(ctx, items.find((a) => a.id === id));
  const [tokens, assets] = await Promise.all([may("admin") ? api("/enrollments") : { items: [] }, api("/assets?limit=200")]);
  const bare = assets.items.filter((a) => a.kind === "host" && !a.agent), gone = items.filter((a) => !a.online && !a.disabled).length;
  const r = { range: ctx.q.get("range") || "24h" };
  const [exe, files, act] = await Promise.all([
    api("/events/top" + query({ ...r, category: "process", field: "process.executable", limit: 8 })),
    api("/events" + query({ ...r, category: "file", limit: 10 })),
    api("/alerts" + query({ ...r, rule: MACHINE, limit: 10 }))]);
  return [
    heading("Endpoints", "Machines on which the Tameng agent runs. It reads logs, watches files, processes and connections, and carries out measures.", range(ctx), may("admin") && button("Add a machine", () => enroll(ctx), "do")),
    panel(count(items.length, "agent"), { note: gone ? count(gone, "agent") + " silent" : "" }, items.length ? table(["Machine", "State", "System", "Address", "May", "Waiting", "Version", "Last seen"], items.map((a) => [a.name, state(a), a.os, mono(a.ip), a.capabilities.length ? a.capabilities.map((c) => CAN[c] || words(c)).join(", ") : soft("only watch"), a.status?.waiting_bytes ? bytes(a.status.waiting_bytes) : soft("nothing"), soft(a.version), ago(a.last_seen)]), (n) => "endpoints/" + items[n].id)
      : empty("No agent has joined yet. ", may("admin") ? "Add a machine to get the command with which its agent joins." : "An administrator can add machines.")),
    h("div", { class: "grid below" },
      panel("Programs that were started", { cls: "third" }, top(exe, (v) => `events?range=${r.range}&category=process&field.process.executable=${v}`, "No process events in this period.")),
      panel("Changed files", { cls: "wide", tools: link(`events?range=${r.range}&category=file`, "All") }, files.items.length ? eventTable(files.items) : empty("No watched file has changed in this period.")),
      panel("Alerts about processes and files", { tools: link(`alerts?range=${r.range}&rule=${MACHINE}`, "All") }, act.items.length ? alertTable(act.items) : empty("No rule has found anything on the machines.")),
      bare.length > 0 && panel("Machines without an agent", { note: "known from logs only", cls: "half" }, h("p", { class: "body tags" }, bare.slice(0, 40).map((a) => link("assets/" + a.id, a.name)))),
      tokens.items.length > 0 && panel("Tokens for new machines", { cls: "half" }, table(["Name", "Uses left", "Ends", "Created by", ""], tokens.items.map((t) => [t.name, num(t.uses_left), ago(t.expires), t.created_by, button("Remove", () => ctx.act(() => api("/enrollments/" + t.id, "DELETE"), "The token was removed."), "link")])))),
  ];
}
const state = (a) => (a.disabled ? lamp("off", "Refused") : a.status?.isolated ? lamp("wait", "Isolated") : !a.online ? lamp("bad", "Silent") : Object.keys(a.status?.problems || {}).length ? lamp("wait", "Has a problem") : lamp("good", "Working"));

function enroll(ctx) {
  ask("Add a machine", { about: "This makes a token with which agents can join. It is shown only once.", go: "Make a token", fields: [{ name: "name", label: "What it is for", required: true, placeholder: "web servers" }, { name: "uses", label: "How many machines", type: "number", min: 1, max: 10000, value: 1 }, { name: "hours", label: "Valid for", options: { 1: "1 hour", 24: "1 day", 168: "7 days", 720: "30 days" }, value: "24" }] }, async (v) => {
    const [t, c] = await Promise.all([api("/enrollments", "POST", { name: v.name, uses: v.uses, hours: Number(v.hours) }), api("/system/config")]);
    const url = c.file.public_url || location.origin;
    const to = `-server ${url}${c.fingerprint ? " -fingerprint " + c.fingerprint : ""}`; // "run" needs it as well as "join"
    once("Add a machine", "Copy the tameng program to the machine, then run these commands there as root.",
      `tameng agent join ${to} ${t.token}`, `tameng agent run ${to}`,
      h("p", { class: "soft" }, "The agent only watches until its own configuration allows measures. The folder deploy/systemd has a unit that starts it with the machine."));
    ctx.refresh();
  });
}

async function endpoint(ctx, a) {
  if (!a) throw Object.assign(new Error("There is no such agent."), { code: "not_found" });
  const s = a.status || {}, [ev, al, acts] = await Promise.all([api("/events" + query({ agent: a.id, range: "24h", limit: 15 })), api("/alerts" + query({ host: a.name, range: "7d", limit: 15 })), api("/actions" + query({ q: a.name, limit: 10 }))]);
  const problems = Object.entries(s.problems || {});
  return [
    heading(a.name, a.os, may("analyst") && a.capabilities.includes("isolate_host") && button("Isolate", () => propose(ctx, { kind: "isolate_host", target: a.name, agent: a.id, name: "Isolate a machine" })),
      may("admin") && button(a.disabled ? "Accept again" : "Refuse this agent", () => ctx.act(() => api(`/agents/${a.id}/enabled`, "PUT", { on: a.disabled }), a.disabled ? "The agent is accepted again." : "The agent is refused from now on.")),
      may("admin") && a.disabled && button("Remove", () => ctx.ask("Remove the agent?", { about: `${a.name} can only join again with a new token. What it has delivered stays.`, go: "Remove", danger: true }, async () => { await api("/agents/" + a.id, "DELETE"); ctx.go("endpoints"); }, "The agent was removed."))),
    facts(["State", state(a)], ["Last seen", ago(a.last_seen)], ["Address", mono(a.ip)], ["Version", a.version], ["Joined", when(a.enrolled)], ["Running since", s.started ? when(s.started) : "–"], ["May", a.capabilities.length ? a.capabilities.map((c) => CAN[c] || words(c)).join(", ") : "only watch"]),
    h("div", { class: "grid" },
      panel("What it does", { cls: "third" }, pairs(["Sent", count(s.sent || 0, "event")], ["Waiting", s.waiting_bytes ? bytes(s.waiting_bytes) : "nothing"], ["Lost", lamp(s.lost ? "bad" : "good", s.lost ? num(s.lost) : "nothing")], ["Memory", bytes(s.memory_bytes)], ["Processor time", length(s.cpu_seconds)], ["Blocked here", count(s.blocked || 0, "address", "addresses")], ...Object.entries(s.counts || {}).map(([k, v]) => [words(k), num(v)]))),
      panel("Problems", { cls: "third" }, problems.length ? pairs(...problems.map(([k, v]) => [words(k), lamp("wait", v)])) : empty("The agent reports none.")),
      panel("Files it reads", { cls: "third" }, s.files?.length ? h("ul", { class: "body plain" }, s.files.map((f) => h("li", {}, mono(f.path), soft(f.problem ? ", " + f.problem : `, ${num(f.lines)} lines`)))) : empty("None.")),
      panel("Alerts", { note: "last 7 days" }, al.items.length ? alertTable(al.items) : empty("None about this machine.")),
      acts.items.length > 0 && panel("Measures", {}, table(["Requested", "Measure", "State", "Result"], acts.items.map((x) => [when(x.requested), [words(x.kind), " ", mono(x.target)], words(x.status), x.result]))),
      panel("Latest records", { note: "last 24 hours", tools: link("events?agent=" + a.id, "All") }, ev.items.length ? eventTable(ev.items) : empty("Nothing in the last 24 hours."))),
  ];
}
