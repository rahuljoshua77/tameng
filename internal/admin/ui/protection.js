// The Protection page: a switch for the maze, one for each part of the protection
// and one for each rule in it. Everything is on until somebody switches it off.
import { h, api, num, count, panel, table, mono, soft, sure } from "./lib.js";
import { mazeSwitch, saved } from "./maze.js";

const link = (label, click, cls = "link") => h("button", { type: "button", class: cls, click }, label);
const offIn = (m) => m.rules.filter((r) => !r.on).length;

export async function protection(ctx, id) {
  const v = await api("/api/protection"), one = v.modules.find((m) => m.id === id);
  const save = (patch, done) => ctx.act(() => api("/api/protection", "PATCH", patch), (r) => saved(r, done));
  // Off is asked about, because nobody notices what is no longer stopped.
  const flip = (m) => {
    const run = () => save({ modules: { [m.id]: !m.on } }, `${m.name}: ${m.on ? "off" : "on"}.`);
    if (m.on) sure(`Switch off "${m.name}"?`, `${m.risk} Blocks that exist already stay until they end or you lift them.`, "Switch off", true, run);
    else run();
  };
  const toggle = (m) => h("button", { type: "button", class: "switch small", role: "switch", "aria-checked": String(m.on), "aria-label": m.name, click: () => flip(m) }, m.on ? "ON" : "OFF");
  const notes = [
    !v.enforce && h("p", { class: "note warn" }, "Tameng only observes: whatever is on here is recorded, and nothing is refused until you start blocking."),
    v.beside && h("p", { class: "note" }, "These switches were saved by the dashboard beside the configuration, and apply instead of it. ", link("Use the configuration again", () => sure("Use the configuration again?", "What was switched on this page is dropped.", "Drop it", true, () => ctx.act(() => api("/api/protection/override", "DELETE"), "The switches of the configuration apply.")))),
  ];
  return (one ? module(ctx, one, save, toggle, notes) : all(ctx, v, toggle, notes)).filter(Boolean);
}

function all(ctx, v, toggle, notes) {
  const off = v.modules.filter((m) => !m.on).length, rules = v.modules.reduce((n, m) => n + offIn(m), 0);
  const inside = (m) => (m.rules.length ? h("a", { href: "#/protection/" + m.id }, count(m.rules.length, "rule"), offIn(m) > 0 && `, ${num(offIn(m))} off`) : h("a", { href: "#/patches" }, "See the patches"));
  const rows = [
    [mazeSwitch(ctx, v.maze, true), h("span", {}, h("b", {}, "Maze"), h("br"), soft("Leads automated attackers into an invented company instead of refusing them.")), h("a", { href: "#/maze" }, "Its rules and settings")],
    ...v.modules.map((m) => [toggle(m), h("span", {}, h("b", {}, m.name), h("br"), soft(m.about)), inside(m)]),
  ];
  const to = ["maze", ...v.modules.map((m) => (m.rules.length ? "protection/" + m.id : "patches"))];
  return [
    h("div", { class: "heading" }, h("div", {}, h("h1", {}, "Protection"), h("p", { class: "soft" }, "Every part has a switch, and so has every rule in it. All of them are on until you switch them off. For a single page that gets what looks like an attack, an exception under Settings is the smaller step."))),
    ...notes,
    h("div", { class: "grid" }, panel("Modules", { note: off || rules ? `${count(off, "module")} and ${count(rules, "rule")} off` : "all on", cls: "full" }, table(["Switch", "Module", "Rules"], rows, (i) => ctx.go(to[i])))),
  ];
}

function module(ctx, m, save, toggle, notes) {
  const off = m.rules.filter((r) => !r.on);
  const tools = h("span", { class: "tools" }, off.length > 0 && link("Switch all on", () => save({ rules: Object.fromEntries(off.map((r) => [r.id, true])) }, `All rules of "${m.name}" are on.`), "tool link"), link("All modules", () => ctx.go("protection"), "tool"));
  return [
    h("div", { class: "heading" }, h("div", {}, h("h1", {}, m.name), h("p", { class: "soft" }, m.about)), h("div", { class: "right" }, toggle(m))),
    ...notes,
    !m.on && h("p", { class: "note warn" }, "This module is off, so none of its rules counts. " + m.risk),
    h("div", { class: "grid" }, panel("Rules", { note: off.length ? `${num(off.length)} of ${num(m.rules.length)} off` : "all on", cls: "full", tools },
      table(["On", "Rule", "Detects"], m.rules.map((r) => [
        h("input", { type: "checkbox", class: "box", "aria-label": "Rule " + r.id, checked: r.on, change: (e) => { e.target.blur(); save({ rules: { [r.id]: e.target.checked } }, `Rule ${r.id} is ${e.target.checked ? "on" : "off"}.`); } }),
        h("span", {}, mono(r.id), r.title && [h("br"), soft(r.title)]), r.method ? ctx.method(r.method).name : ""])))),
  ];
}
