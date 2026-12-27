// The tape in the header: one column for each stretch of time, as high as
// there were events, and lit in the colour of the worst thing that happened in
// it. It is on every page, so a silence or an attack is seen from anywhere.
// The gateway and the platform use the same file.
import { h, svg, hour } from "./lib.js";

const HEIGHT = 42, FOOT = HEIGHT - 1, TOP = 17;
const MINUTE = 60e3, STEPS = [5, 10, 15, 30, 60, 180, 360, 720].map((m) => m * MINUTE);

// box is an element of the page; pick(point) is called for a chosen column.
// The answer is a function that draws points: [{ time, n, cls, lines }].
export function tape(box, name, pick) {
  const pane = svg("svg", { role: "img", tabindex: "0", height: HEIGHT }), tip = h("div", { class: "tip", hidden: true });
  let points = [], w = 0, at = -1;
  box.replaceChildren(pane, tip);
  const slot = () => w / Math.max(1, points.length);
  const near = (e) => Math.max(0, Math.min(points.length - 1, Math.floor((e.clientX - pane.getBoundingClientRect().left) / slot())));

  function point(i) {
    at = i;
    pane.querySelector(".cursor")?.setAttribute("visibility", i < 0 ? "hidden" : "visible");
    tip.hidden = i < 0 || !points[i];
    if (tip.hidden) return;
    const p = points[i], x = i * slot(), next = +new Date(p.time) + step();
    pane.querySelector(".cursor").setAttribute("x", x);
    tip.replaceChildren(h("p", { class: "soft" }, `${hour(p.time, step() < MINUTE)} to ${hour(next, step() < MINUTE)}`), ...p.lines.map((l) => h("p", {}, l)));
    tip.style.left = Math.max(0, Math.min(w - tip.offsetWidth, x + slot() / 2 - tip.offsetWidth / 2)) + "px";
  }
  const step = () => (points.length > 1 ? new Date(points[1].time) - new Date(points[0].time) : MINUTE);
  function draw() {
    if (!w || !points.length) return;
    const s = slot(), most = Math.max(1, ...points.map((p) => p.n)), wide = Math.max(1, s - (s > 5 ? 2 : 1)), kids = [];
    // Times stand at full hours of the clock on the wall, about 90 px apart.
    const a = +new Date(points[0].time), b = a + points.length * step(), gap = STEPS.find((x) => (b - a) / x <= w / 90) || STEPS[STEPS.length - 1], zone = new Date(a).getTimezoneOffset() * MINUTE;
    for (let t = Math.ceil((a - zone) / gap) * gap + zone; t < b; t += gap) {
      const x = (t - a) / (b - a) * w;
      if (x < w - 36) kids.push(svg("line", { class: "hour", x1: x + .5, x2: x + .5, y1: 3, y2: FOOT }), svg("text", { class: "tick", x: x + 5, y: 12 }, hour(t)));
    }
    points.forEach((p, i) => {
      // The root keeps a quiet hour visible next to a flood.
      const tall = p.n > 0 || p.cls ? Math.max(p.cls ? 6 : 2, Math.sqrt(p.n / most) * (FOOT - TOP)) : 0;
      if (tall) kids.push(svg("rect", { class: p.cls || "calm", x: i * s, y: FOOT - tall, width: wide, height: tall }));
    });
    pane.setAttribute("viewBox", `0 0 ${w} ${HEIGHT}`);
    pane.replaceChildren(svg("rect", { class: "cursor", y: TOP, width: wide, height: FOOT - TOP, visibility: "hidden" }), ...kids);
    point(Math.min(at, points.length - 1));
  }
  pane.addEventListener("pointermove", (e) => points.length && point(near(e)));
  pane.addEventListener("pointerleave", () => point(-1));
  pane.addEventListener("blur", () => point(-1));
  pane.addEventListener("click", (e) => points.length && pick(points[near(e)], step()));
  pane.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && points[at]) return pick(points[at], step());
    const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!d || !points.length) return;
    e.preventDefault();
    point(at < 0 ? points.length - 1 : Math.max(0, Math.min(points.length - 1, at + d)));
  });
  new ResizeObserver(() => { if (box.clientWidth && box.clientWidth !== w) { w = box.clientWidth; draw(); } }).observe(box);
  return (now) => {
    points = now;
    const lit = points.filter((p) => p.cls).length;
    pane.setAttribute("aria-label", `${name}. ${lit ? `Something was noticed in ${lit} of ${points.length} parts.` : "Nothing was noticed."} Use the arrow keys to read them and Enter to open one.`);
    draw();
  };
}
