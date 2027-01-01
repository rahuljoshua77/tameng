// Holes of installed packages: what to close first, and on which machines.
import { h, api, query, num, count, ago, clock, lamp, mono, soft, empty, link, button, heading, pairs, panel, table, filters, pager, PAGE, may, swatch } from "./lib.js";

const PRIORITY = { now: ["s4", "Act now"], soon: ["s3", "Soon"], planned: ["s2", "Planned"], low: ["s1", "Low"] };
const IMPORTANCE_OF = { 1: "low", 2: "normal", 3: "high", 4: "vital" };
const priority = (p) => h("span", { class: "sev" }, swatch(PRIORITY[p]?.[0] || "s0"), PRIORITY[p]?.[1] || "?");
const chance = (v) => (v.epss ? (v.epss * 100).toFixed(v.epss < 0.1 ? 1 : 0) + "%" : soft("–"));

export async function vulnerabilities(ctx) {
  const q = ctx.q;
  const filter = { q: q.get("q"), host: q.get("host"), priority: q.get("priority"), status: q.get("status") };
  const [s, r] = await Promise.all([api("/vulnerabilities/summary"), api("/vulnerabilities" + query({ ...filter, limit: PAGE, offset: q.get("offset") }))]);
  const lists = s.lists;

  const accept = (v) => ctx.ask("Accept the risk of " + v.cve, {
    about: `${v.package} on ${v.host} leaves the list of open holes until the time runs out. It is written into the audit log.`,
    fields: [{ name: "reason", label: "Why", type: "textarea", required: true }, { name: "days", label: "For how many days", type: "number", value: 30, min: 1, max: 365, required: true }],
    go: "Accept the risk",
  }, (x) => api(`/vulnerabilities/${v.id}/accept`, "POST", { reason: x.reason, days: x.days }), "The risk is accepted.");

  const action = (v) => {
    if (!may("analyst") || v.resolved) return "";
    if (v.accepted_until && new Date(v.accepted_until) > new Date()) {
      return button("Take back", () => ctx.act(() => api(`/vulnerabilities/${v.id}/accept`, "DELETE"), "The hole is open again."));
    }
    return button("Accept risk", () => accept(v));
  };

  return [
    heading("Vulnerabilities", "Holes of installed packages that an update closes. Exploited ones first, then by the chance of an attack and by severity.",
      h("a", { class: "do quiet", href: "/api/v1/vulnerabilities/export" + query(filter), download: "vulnerabilities.csv" }, "Export CSV")),
    panel("Where it stands", {}, pairs(
      ["Act now", num(s.now)], ["Soon", num(s.soon)], ["Planned", num(s.planned)], ["Low", num(s.low)],
      ["Exploited in the wild", s.exploited ? lamp("bad", num(s.exploited)) : "0"],
      ["Machines with open holes", num(s.hosts)], ["Accepted for a while", num(s.accepted)],
      ["List of exploited holes", lists.exploited_listed ? `${num(lists.exploited_listed)} holes, ${lists.exploited_date || "date unknown"}` : lamp("wait", "not loaded")],
      ["Scores of exploitation", lists.scored ? `${num(lists.scored)} holes, ${lists.scored_date || "date unknown"}` : lamp("wait", "not loaded")]),
      (!lists.exploited_listed || !lists.scored) && h("p", { class: "body soft" }, "Without these lists holes are ranked by severity only. Set vulnerabilities.kev_url and vulnerabilities.epss_url in the configuration of the server, or copy the files into data_dir/vuln.")),
    s.top.length > 0 && panel("Machines to look at first", {}, table(["Machine", "Importance", "#Act now", "#Soon", "#All open"],
      s.top.map((m) => [m.host, IMPORTANCE_OF[m.criticality] || "normal", num(m.now), num(m.soon), num(m.total)]), (n) => "vulnerabilities" + query({ host: s.top[n].host }))),
    filters(ctx, [
      { name: "q", label: "Text", hint: "CVE, package or machine" },
      { name: "priority", label: "Priority", options: { "": "All", now: "Act now", soon: "Soon", planned: "Planned", low: "Low" } },
      { name: "status", label: "State", options: { "": "Open", accepted: "Accepted", resolved: "Closed by an update", all: "All" } },
      q.get("host") && { name: "host", label: "Machine", hint: "name" },
    ]),
    panel(count(r.total, "hole"), {}, r.items.length
      ? table(["Priority", "Identifier", "Package", "Installed", "Fixed in", "Machine", "#Chance in 30 days", "#CVSS", "Found", ""], r.items.map((v) => [
        priority(v.priority),
        h("span", {}, mono(v.cve), v.exploited && lamp("bad", v.ransomware ? "exploited, ransomware" : "exploited")),
        v.package, mono(v.version), mono(v.fixed_version), link("vulnerabilities" + query({ host: v.host }), v.host), chance(v), v.score ? v.score.toFixed(1) : soft("–"),
        h("span", { title: clock(v.first_seen) }, ago(v.first_seen)),
        v.accepted_reason ? h("span", { title: v.accepted_reason }, action(v)) : action(v),
      ]))
      : empty(s.hosts || q.size ? "Nothing fits." : "No agent has reported a hole. Set packages.watch and packages.vulnerabilities in the configuration of an agent."), pager(ctx, r.total)),
  ];
}
