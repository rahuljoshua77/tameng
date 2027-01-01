// Charts drawn as SVG. All time charts on a page share one crosshair, so that
// a spike in one can be compared with the others at the same moment.
import { h, svg, swatch, num, pct, hour, outcome, OUTCOME } from "./lib.js";

const PAD = { left: 46, right: 12, top: 10, bottom: 22 };
const live = new Set();
let at = null; // time under the pointer

function nice(max) {
  if (max <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(max));
  return [1, 2, 4, 5, 10].map((m) => m * p).find((m) => m >= max);
}
function move(t) {
  at = t;
  for (const c of live) c.isConnected ? c.point() : live.delete(c);
}
const asTable = new Set(); // charts shown as a table, by title

export function chartPanel(title, note, chart, cls = "") {
  const body = h("div", {}), tool = h("button", { type: "button", class: "tool", click: () => { asTable.has(title) ? asTable.delete(title) : asTable.add(title); draw(); } });
  function draw() {
    const t = asTable.has(title);
    tool.textContent = t ? "Chart" : "Table";
    body.replaceChildren(t ? chart.table() : chart.figure());
  }
  draw();
  return h("section", { class: "panel " + cls }, h("header", {}, h("h2", {}, title), h("p", { class: "soft" }, note), tool), body);
}

// series: [{ name, cls, value(point) -> number }]; stacked draws columns.
export function timeChart(points, series, { stacked, format = num, height = 188, whole }) {
  const seconds = points.length > 1 && new Date(points[1].time) - new Date(points[0].time) < 60000;
  const off = (p) => p.seconds <= 0;
  const top = Math.max(whole ? 1 : 0, ...points.map((p) => (off(p) ? 0 : stacked ? series.reduce((n, s) => n + s.value(p), 0) : Math.max(...series.map((s) => s.value(p))))));
  const max = nice(top);
  const say = (s, p) => (s.value(p) == null ? "–" : format(s.value(p))); // null: nothing to measure
  const legend = series.length > 1 && h("ul", { class: "legend" }, series.map((s) => h("li", {}, swatch(s.cls + (stacked ? "" : " line")), s.name)));

  function figure() {
    const tip = h("div", { class: "tip", hidden: true });
    const box = svg("svg", { role: "img", tabindex: "0", height, "aria-label": `${series.map((s) => s.name).join(", ")} over time. Use the arrow keys to read values, or switch to the table.` });
    const fig = h("figure", {}, box, tip, legend);
    let w = 0, cursor = null;
    const slot = () => (w - PAD.left - PAD.right) / points.length;
    const x = (i) => PAD.left + (i + .5) * slot(), y = (v) => height - PAD.bottom - (v / max) * (height - PAD.top - PAD.bottom);
    fig.point = () => {
      const i = at == null ? -1 : points.findIndex((p) => p.time === at);
      tip.hidden = true;
      if (!cursor) return;
      cursor.setAttribute("visibility", i < 0 ? "hidden" : "visible");
      if (i < 0) return;
      cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i));
      if (!fig.matches(":hover") && document.activeElement !== box) return;
      const p = points[i];
      tip.replaceChildren(h("p", { class: "soft" }, hour(p.time, seconds)), off(p) ? h("p", {}, "Not running yet") : h("ul", {}, series.map((s) => h("li", {}, swatch(s.cls + " line"), h("b", {}, say(s, p)), " ", h("span", { class: "soft" }, s.name)))));
      tip.hidden = false;
      const left = x(i) + 14 + tip.offsetWidth > w ? x(i) - 14 - tip.offsetWidth : x(i) + 14;
      tip.style.left = Math.max(0, left) + "px";
    };
    const nearest = (e) => Math.max(0, Math.min(points.length - 1, Math.floor((e.clientX - box.getBoundingClientRect().left - PAD.left) / slot())));
    box.addEventListener("pointermove", (e) => move(points[nearest(e)].time));
    box.addEventListener("pointerleave", () => move(null));
    box.addEventListener("blur", () => move(null));
    box.addEventListener("keydown", (e) => {
      const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
      if (!d) return;
      e.preventDefault();
      const i = points.findIndex((p) => p.time === at);
      move(points[i < 0 ? points.length - 1 : Math.max(0, Math.min(points.length - 1, i + d))].time);
    });
    function draw() {
      box.setAttribute("viewBox", `0 0 ${w} ${height}`);
      const kids = [];
      for (let k = 0; k <= 4; k++) {
        const v = max * k / 4;
        if (whole && v % 1) continue;
        kids.push(svg("line", { class: k ? "grid" : "axis", x1: PAD.left, x2: w - PAD.right, y1: y(v), y2: y(v) }), svg("text", { class: "tick end", x: PAD.left - 8, y: y(v) + 4 }, format(v, true)));
      }
      const every = Math.max(1, Math.round(points.length / Math.max(2, Math.floor(w / 110))));
      points.forEach((p, i) => { if (i % every === Math.floor(every / 2)) kids.push(svg("text", { class: "tick mid", x: x(i), y: height - 5 }, hour(p.time))); });
      const first = points.findIndex((p) => !off(p));
      if (first > 0 && x(first) - PAD.left > 130) kids.push(svg("text", { class: "tick mid faint", x: (PAD.left + x(first)) / 2, y: height / 2 }, "Not running yet"));
      if (stacked) {
        const width = Math.max(1.5, Math.min(24, slot() - 2));
        points.forEach((p, i) => {
          let base = height - PAD.bottom;
          for (const s of series) {
            const v = off(p) ? 0 : s.value(p);
            if (!v) continue;
            const tall = Math.max(3, (v / max) * (height - PAD.top - PAD.bottom));
            kids.push(svg("rect", { class: s.cls, x: x(i) - width / 2, y: base - tall, width, height: Math.max(2, tall - (tall > 8 ? 2 : 1)) }));
            base -= tall;
          }
        });
      } else for (const s of series) {
        let line = "", area = "", from = null, last = 0;
        const close = () => { if (from != null) area += `L${last} ${y(0)}L${from} ${y(0)}Z`; from = null; };
        points.forEach((p, i) => {
          if (off(p) || s.value(p) == null) return close();
          const c = `${x(i).toFixed(1)} ${y(s.value(p)).toFixed(1)}`;
          line += (from == null ? "M" : "L") + c; area += (from == null ? "M" : "L") + c;
          from ??= x(i); last = x(i);
        });
        close();
        if (series.length === 1) kids.push(svg("path", { class: s.cls + " wash", d: area }));
        kids.push(svg("path", { class: s.cls + " stroke", d: line }));
      }
      cursor = svg("line", { class: "cursor", y1: PAD.top, y2: height - PAD.bottom, visibility: "hidden" });
      box.replaceChildren(...kids, cursor);
      fig.point();
    }
    new ResizeObserver(() => {
      if (!fig.clientWidth) return;
      // The page draws new charts every few seconds; those that are gone must not
      // stay in the set, or they are never freed.
      if (!live.has(fig)) {
        for (const c of live) if (!c.isConnected) live.delete(c);
        live.add(fig);
      }
      if (fig.clientWidth !== w) { w = fig.clientWidth; draw(); }
    }).observe(fig);
    return fig;
  }
  const table = () => h("div", { class: "scroll short", tabindex: "0" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Time"), series.map((s) => h("th", { scope: "col", class: "num" }, s.name)))),
    h("tbody", {}, points.filter((p) => !off(p)).reverse().map((p) => h("tr", {}, h("td", {}, hour(p.time, seconds)), series.map((s) => h("td", { class: "num" }, say(s, p))))))));
  return { figure, table };
}

// The lines at which the gateway changes what it does.
export const LIMITS = [[.35, "recorded"], [.6, "delayed"], [.75, "refused"], [.9, "blocked"]];

// One dot per request: how the score rose until the visitor was stopped.
export function trail(steps) {
  const height = 210, left = 12, right = 116, y = (v) => 14 + (1 - v) * (height - 40);
  const tip = h("div", { class: "tip", hidden: true }), box = svg("svg", { height, role: "group", "aria-label": "Score of each recorded request" });
  const kinds = Object.values(OUTCOME).filter((o) => steps.some((s) => outcome(s).cls === o.cls));
  const fig = h("figure", {}, box, tip, h("ul", { class: "legend" }, kinds.map((o) => h("li", {}, swatch(o.cls), o.name))));
  let w = 0;
  function draw() {
    const x = (i) => (steps.length === 1 ? (left + w - right) / 2 : left + 14 + i * (w - left - right - 28) / (steps.length - 1));
    const show = (s, i) => {
      tip.replaceChildren(h("p", { class: "soft" }, hour(s.time, true)), h("p", {}, h("b", {}, pct(s.score)), " " + outcome(s).name), h("p", { class: "mono" }, s.route), h("p", { class: "soft" }, s.rule));
      tip.hidden = false;
      tip.style.left = Math.max(0, x(i) + 14 + tip.offsetWidth > w ? x(i) - 14 - tip.offsetWidth : x(i) + 14) + "px";
    };
    const hide = () => { tip.hidden = true; };
    box.setAttribute("viewBox", `0 0 ${w} ${height}`);
    box.replaceChildren(...[
      svg("line", { class: "axis", x1: left, x2: w - right, y1: y(0), y2: y(0) }),
      ...LIMITS.flatMap(([v, name]) => [svg("line", { class: "limit", x1: left, x2: w - right, y1: y(v), y2: y(v) }), svg("text", { class: "tick", x: w - right + 8, y: y(v) + 4 }, `${pct(v)} ${name}`)]),
      svg("path", { class: "thread", d: steps.map((s, i) => `${i ? "L" : "M"}${x(i)} ${y(s.score)}`).join("") }),
      svg("text", { class: "tick", x: left, y: height - 6 }, hour(steps[0].time, true)),
      steps.length > 1 && svg("text", { class: "tick end", x: w - right, y: height - 6 }, hour(steps[steps.length - 1].time, true)),
      ...steps.map((s, i) => svg("g", { tabindex: "0", role: "img", "aria-label": `${hour(s.time, true)} ${s.route}: ${pct(s.score)}, ${outcome(s).name}`, pointerenter: () => show(s, i), pointerleave: hide, focus: () => show(s, i), blur: hide },
        svg("rect", { class: "hit", x: x(i) - 12, y: y(s.score) - 12, width: 24, height: 24 }), svg("circle", { class: "dot " + outcome(s).cls, cx: x(i), cy: y(s.score), r: 5.5 })))].filter(Boolean));
  }
  new ResizeObserver(() => { if (fig.clientWidth && fig.clientWidth !== w) { w = fig.clientWidth; draw(); } }).observe(fig);
  return fig;
}

export function bars(items, go) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return h("ol", { class: "bars" }, items.map((i) => {
    const fill = h("i", {});
    fill.style.width = Math.max(1, i.value * 100 / max) + "%";
    return h("li", {}, h("button", { type: "button", click: () => go(i) }, h("span", {}, i.name), h("span", { class: "bar" }, fill), h("b", {}, num(i.value))));
  }));
}
