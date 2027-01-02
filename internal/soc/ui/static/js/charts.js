// Charts drawn as SVG. All time charts on a page share one crosshair, so that
// a peak in one can be compared with the others at the same moment.
import { h, svg, swatch, num, hour, severity, clock } from "./lib.js";

const PAD = { left: 46, right: 12, top: 10, bottom: 22 };
const live = new Set(), asTable = new Set();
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
const day = (t) => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short" });

// The server sends { label: [{ time, n }] }. The chart wants one row per time.
export function merge(lines) {
  const by = new Map();
  for (const [name, points] of Object.entries(lines)) for (const p of points) {
    if (!by.has(p.time)) by.set(p.time, { time: p.time });
    by.get(p.time)[name] = p.n;
  }
  return [...by.values()].sort((a, b) => new Date(a.time) - new Date(b.time));
}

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

// series: [{ key, name, cls }]; stacked draws columns.
export function timeChart(points, series, { stacked, height = 188, format = num, pick } = {}) {
  const val = (s, p) => p[s.key] || 0;
  const step = points.length > 1 ? new Date(points[1].time) - new Date(points[0].time) : 60000;
  const wideRange = points.length * step > 36 * 3600e3;
  const label = (t) => (wideRange ? day(t) + (step < 86400e3 ? ", " + hour(t) : "") : hour(t));
  const max = Math.max(1, nice(Math.max(0, ...points.map((p) => (stacked ? series.reduce((n, s) => n + val(s, p), 0) : Math.max(...series.map((s) => val(s, p))))))));
  const legend = series.length > 1 && h("ul", { class: "legend" }, series.map((s) => h("li", {}, swatch(s.cls + (stacked ? "" : " line")), s.name)));

  function figure() {
    const tip = h("div", { class: "tip", hidden: true });
    const box = svg("svg", { role: "img", tabindex: "0", height, "aria-label": `${series.map((s) => s.name).join(", ")} over time. Use the arrow keys to read values, or switch to the table.` });
    const fig = h("figure", {}, box, tip, legend);
    let w = 0, cursor = null;
    const slot = () => (w - PAD.left - PAD.right) / Math.max(1, points.length);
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
      tip.replaceChildren(h("p", { class: "soft" }, label(p.time)), h("ul", {}, series.map((s) => h("li", {}, swatch(s.cls + " line"), h("b", {}, format(val(s, p))), " ", h("span", { class: "soft" }, s.name)))));
      tip.hidden = false;
      const left = x(i) + 14 + tip.offsetWidth > w ? x(i) - 14 - tip.offsetWidth : x(i) + 14;
      tip.style.left = Math.max(0, left) + "px";
    };
    const nearest = (e) => Math.max(0, Math.min(points.length - 1, Math.floor((e.clientX - box.getBoundingClientRect().left - PAD.left) / slot())));
    box.addEventListener("pointermove", (e) => points.length && move(points[nearest(e)].time));
    box.addEventListener("pointerleave", () => move(null));
    box.addEventListener("blur", () => move(null));
    const open = (i) => pick && points[i] && pick(new Date(points[i].time), new Date(+new Date(points[i].time) + step));
    if (pick) { box.classList.add("pick"); box.addEventListener("click", (e) => open(nearest(e))); }
    box.addEventListener("keydown", (e) => {
      const i = points.findIndex((p) => p.time === at);
      if (e.key === "Enter" && i >= 0) return open(i);
      const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
      if (!d || !points.length) return;
      e.preventDefault();
      move(points[i < 0 ? points.length - 1 : Math.max(0, Math.min(points.length - 1, i + d))].time);
    });
    function draw() {
      box.setAttribute("viewBox", `0 0 ${w} ${height}`);
      const kids = [];
      for (let k = 0; k <= 4; k++) {
        const v = max * k / 4;
        if (v % 1) continue;
        kids.push(svg("line", { class: k ? "grid" : "axis", x1: PAD.left, x2: w - PAD.right, y1: y(v), y2: y(v) }), svg("text", { class: "tick end", x: PAD.left - 8, y: y(v) + 4 }, format(v, true)));
      }
      const every = Math.max(1, Math.round(points.length / Math.max(2, Math.floor(w / (wideRange ? 130 : 110)))));
      points.forEach((p, i) => { if (i % every === Math.floor(every / 2)) kids.push(svg("text", { class: "tick mid", x: x(i), y: height - 5 }, label(p.time))); });
      if (stacked) {
        const width = Math.max(1.5, Math.min(24, slot() - 2));
        points.forEach((p, i) => {
          let base = height - PAD.bottom;
          for (const s of series) {
            const v = val(s, p);
            if (!v) continue;
            const tall = Math.max(3, (v / max) * (height - PAD.top - PAD.bottom));
            kids.push(svg("rect", { class: s.cls, x: x(i) - width / 2, y: base - tall, width, height: Math.max(2, tall - (tall > 8 ? 2 : 1)) }));
            base -= tall;
          }
        });
      } else for (const s of series) {
        const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(val(s, p)).toFixed(1)}`).join("");
        if (series.length === 1 && points.length) kids.push(svg("path", { class: s.cls + " wash", d: `${line}L${x(points.length - 1)} ${y(0)}L${x(0)} ${y(0)}Z` }));
        kids.push(svg("path", { class: s.cls + " stroke", d: line }));
      }
      cursor = svg("line", { class: "cursor", y1: PAD.top, y2: height - PAD.bottom, visibility: "hidden" });
      box.replaceChildren(...kids, cursor);
      fig.point();
    }
    new ResizeObserver(() => { if (fig.clientWidth && fig.clientWidth !== w) { w = fig.clientWidth; fig.drawn = true; draw(); } }).observe(fig);
    // Those of rounds that are gone. Without this they stay for as long as the
    // pointer rests, as on a screen on the wall.
    for (const c of live) if (c.drawn && !c.isConnected) live.delete(c);
    live.add(fig);
    return fig;
  }
  const table = () => h("div", { class: "scroll short", tabindex: "0" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Time"), series.map((s) => h("th", { scope: "col", class: "num" }, s.name)))),
    h("tbody", {}, [...points].reverse().map((p) => h("tr", {}, h("td", {}, label(p.time)), series.map((s) => h("td", { class: "num" }, format(val(s, p)))))))));
  return { figure, table };
}

export const SEVERITIES = [["informational", "s0"], ["low", "s1"], ["medium", "s2"], ["high", "s3"], ["critical", "s4"]].map(([key, cls]) => ({ key, cls, name: key[0].toUpperCase() + key.slice(1) }));

// items: [{ name, value, to }]
export function bars(items) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return h("ol", { class: "bars" }, items.map((i) => {
    const fill = h("i", {});
    fill.style.width = Math.max(1, i.value * 100 / max) + "%";
    return h("li", {}, h("a", { href: "#/" + i.to }, h("span", { title: i.name }, i.name), h("b", {}, num(i.value)), h("span", { class: "bar" }, fill)));
  }));
}

// Full times between a and b, not more than most.
function fullTimes(a, b, most) {
  const m = 60e3, step = [1, 5, 10, 30, 60, 5 * 60, 10 * 60, 15 * 60, 30 * 60, 3600, 2 * 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 2 * 86400, 7 * 86400].map((x) => x * 1e3).find((x) => (b - a) / x <= most) || 30 * 86400e3;
  const zone = new Date(a).getTimezoneOffset() * m, list = [];
  for (let t = Math.ceil((a - zone) / step) * step + zone; t <= b; t += step) list.push(t);
  return [list, step];
}

// Alerts on lanes: when did what happen, and what came after what. Alerts that
// would lie on top of each other become one point with their number and the
// colour of the most severe one.
// lanes: [{ name, to, marks: [{ time, level, title, detail, to }] }]
export function lanes(rows, from, to, { note } = {}) {
  const row = 30, top = 8, height = top + rows.length * row + 26, a = +new Date(from), b = Math.max(+new Date(to), a + 1000);
  const tip = h("div", { class: "tip", hidden: true }), box = svg("svg", { height, role: "group", "aria-label": note || "Alerts over time" });
  const used = SEVERITIES.filter((s, i) => rows.some((r) => r.marks.some((m) => m.level === i)));
  const fig = h("figure", { class: "lanes" }, box, tip, h("ul", { class: "legend" }, used.map((s) => h("li", {}, swatch(s.cls), s.name))));
  let w = 0;
  function draw() {
    const left = Math.min(250, Math.max(110, w * .24)), right = 16, x = (t) => left + (w - left - right) * Math.max(0, Math.min(1, (+new Date(t) - a) / (b - a)));
    const kids = [], [times, step] = fullTimes(a, b, Math.max(2, Math.floor((w - left) / 80)));
    for (const t of times) {
      const text = step >= 86400e3 ? day(t) : b - a > 20 * 3600e3 ? day(t) + ", " + hour(t) : hour(t, step < 60e3);
      kids.push(svg("line", { class: "grid", x1: x(t), x2: x(t), y1: top, y2: height - 26 }), svg("text", { class: "tick" + (x(t) > w - 50 ? " end" : " mid"), x: x(t), y: height - 8 }, text));
    }
    rows.forEach((r, i) => {
      const y = top + i * row + row / 2, room = Math.floor((left - 26) / 6.9), text = r.name.length > room ? r.name.slice(0, room - 1) + "…" : r.name;
      const name = svg("text", { class: "lane" + (r.to ? " go" : ""), x: left - 14, y: y + 4 }, svg("title", {}, r.name), text);
      kids.push(svg("line", { class: "axis", x1: left, x2: w - right, y1: y, y2: y }), r.to ? svg("a", { href: "#/" + r.to }, name) : name);
      const groups = [];
      for (const m of [...r.marks].sort((p, q) => new Date(p.time) - new Date(q.time))) {
        const g = groups[groups.length - 1];
        g && x(m.time) - g.x < 18 ? g.marks.push(m) : groups.push({ x: x(m.time), marks: [m] });
      }
      if (groups.length > 1) kids.push(svg("line", { class: "thread", x1: groups[0].x, x2: groups[groups.length - 1].x, y1: y, y2: y }));
      for (const g of groups) {
        const n = g.marks.length, worst = g.marks.reduce((p, q) => (q.level > p.level ? q : p)), first = g.marks[0], last = g.marks[n - 1], size = n > 1 ? 9 : 6;
        const show = () => {
          tip.replaceChildren(h("p", { class: "soft" }, clock(first.time), n > 1 && clock(last.time) !== clock(first.time) && " to " + clock(last.time)),
            ...(n === 1 ? [h("p", {}, h("b", {}, first.title)), h("p", {}, severity(first.level)), first.detail && h("p", { class: "soft" }, first.detail)]
              : [h("ul", {}, [...g.marks].sort((p, q) => q.level - p.level).slice(0, 6).map((m) => h("li", {}, swatch("s" + m.level), m.title))), n > 6 && h("p", { class: "soft" }, `and ${num(n - 6)} more`)]).filter(Boolean));
          tip.hidden = false;
          tip.style.top = Math.min(y + 14, Math.max(0, height - tip.offsetHeight)) + "px";
          tip.style.left = Math.max(0, g.x + 14 + tip.offsetWidth > w ? g.x - 14 - tip.offsetWidth : g.x + 14) + "px";
        }, hide = () => { tip.hidden = true; };
        kids.push(svg("a", { href: "#/" + worst.to, "aria-label": `${clock(first.time)}: ${n > 1 ? n + " alerts, the most severe is " : ""}${worst.title}`, pointerenter: show, pointerleave: hide, focus: show, blur: hide },
          svg("rect", { class: "hit", x: g.x - 12, y: y - 13, width: 24, height: 26 }), svg("circle", { class: "dot s" + worst.level, cx: g.x, cy: y, r: size }), n > 1 && svg("text", { class: "many", x: g.x, y: y + 3.5 }, n > 99 ? "99" : n)));
      }
    });
    box.setAttribute("viewBox", `0 0 ${w} ${height}`);
    box.replaceChildren(...kids);
  }
  new ResizeObserver(() => { if (fig.clientWidth && fig.clientWidth !== w) { w = fig.clientWidth; draw(); } }).observe(fig);
  return fig;
}
