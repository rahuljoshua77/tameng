import { $, h, api, SignedOut, sure, count, OUTCOME } from "./lib.js";
import { tape } from "./tape.js";
import * as pages from "./pages.js";

const NAV = [["overview", "Overview"], ["incidents", "Incidents"], ["campaigns", "Campaigns"], ["blocks", "Blocks"], ["patches", "Virtual patches"], ["rules", "Rules"], ["protection", "Protection"], ["maze", "Maze"], ["map", "Attack map"], null, ["site", "Your site"], ["connect", "Connect"], ["settings", "Settings"]];
let methods = {}, busy = false, seq = 0, drawn = "";

const here = () => { const [page, id] = location.hash.replace(/^#\/?/, "").split("/"); return pages[page] ? [page, id && decodeURIComponent(id)] : ["overview"]; };
const ctx = {
  overview: null, refresh, say,
  method: (id) => methods[id] || { name: id || "Several small signs" },
  go: (to) => { location.hash = "#/" + to; },
  // Runs one change, tells how it ended and shows the new state. With keep, a
  // refused change leaves the page as it is, so that nothing typed is lost.
  async act(fn, done, keep) {
    if (busy) return false;
    busy = true;
    let ok = true;
    try { const r = await fn(); say(typeof done === "function" ? done(r) : done || ""); } catch (e) { ok = false; say(e.message, true); } finally { busy = false; }
    if (ok || !keep) refresh();
    return ok;
  },
};
// The last hour on every page: how much came in, and the most serious thing
// that was done about it.
const strip = tape($("tape"), "Requests of the last hour", () => ctx.go("incidents"));
const worst = Object.values(OUTCOME).reverse();
function hourOf(s) {
  strip(s.points.map((p) => {
    const o = worst.find((x) => p[x.key] > 0);
    return { time: p.time, n: p.requests, cls: o ? o.cls : "", lines: p.seconds <= 0 ? ["Not running yet"] : [count(p.requests, "request"), ...worst.filter((x) => p[x.key] > 0).map((x) => `${p[x.key]} ${x.name.toLowerCase()}`)] };
  }));
}
function show(inside) { $("app").hidden = !inside; $("login").hidden = inside; if (!inside) $("token").focus(); }
// The message stands at the top, and the button that was pressed may be far below.
function say(text, bad) { $("notice").textContent = text; $("notice").className = bad ? "bad" : ""; if (text) $("notice").scrollIntoView({ block: "center" }); }

function frame(o, page) {
  $("bar").className = o.enforce ? "" : "watching";
  $("state").replaceChildren(h("b", {}, o.enforce ? "Blocking attacks" : "Observing only"), h("span", {}, o.enforce ? "Dangerous requests are refused." : "Everything is forwarded, nothing is refused."));
  $("switch").textContent = o.enforce ? "Observe only" : "Start blocking";
  $("switch").onclick = () => {
    const run = () => ctx.act(() => api("/api/mode", "POST", { enforce: !o.enforce }), (r) => (r.saved ? "" : "This lasts until the next restart. To make it permanent, set the mode where Tameng is configured."));
    if (o.enforce) sure("Stop blocking attacks?", "Every request will be forwarded and only recorded, until you start blocking again.", "Observe only", true, run);
    else sure("Start blocking attacks?", "Dangerous requests will be refused, and visitors who repeat them are blocked for a while.", "Start blocking", false, run);
  };
  const badge = { incidents: o.open, campaigns: o.campaigns, blocks: o.blocks, site: o.exposures, maze: o.maze, protection: o.modules_off };
  $("rail").replaceChildren(...NAV.map((n) => (n ? h("a", { href: "#/" + n[0], "aria-current": n[0] === page && "page" }, n[1], badge[n[0]] > 0 && h("b", { class: n[0] === "incidents" && o.levels.P1 ? "hot" : n[0] === "site" || n[0] === "protection" ? "wait" : "" }, badge[n[0]])) : h("hr"))));
}

async function refresh() {
  const mine = ++seq, [page, id] = here(), place = page + "/" + (id || "");
  try {
    const [o, last] = await Promise.all([api("/api/overview"), api("/api/series?range=1h"), Object.keys(methods).length ? 0 : api("/api/catalog").then((c) => { methods = Object.fromEntries(c.methods.map((m) => [m.id, m])); })]);
    ctx.overview = o;
    const nodes = await pages[page](ctx, id);
    if (mine !== seq) return; // a newer refresh already won
    show(true); frame(o, page); hourOf(last);
    const queue = document.querySelector(".rows")?.scrollTop;
    $("view").dataset.page = page;
    $("view").replaceChildren(...nodes.filter(Boolean)); // a part that does not apply is false, and would be printed
    if (queue && document.querySelector(".rows")) document.querySelector(".rows").scrollTop = queue;
    if (drawn && drawn !== place && page !== "map") scrollTo(0, 0);
    // On a narrow screen the sections are one row; the present one is in sight.
    if (drawn !== place) $("rail").scrollLeft = ($("rail").querySelector("[aria-current]")?.offsetLeft || 0) - innerWidth / 3;
    if (drawn !== place && page === "incidents" && id && innerWidth <= 900) document.querySelector(".case")?.scrollIntoView();
    drawn = place;
  } catch (e) {
    if (e instanceof SignedOut) show(false); else if (mine === seq && !$("app").hidden) say(e.message, true);
  }
}
addEventListener("hashchange", () => { say(""); refresh(); });
$("login").addEventListener("submit", async (e) => {
  e.preventDefault();
  try { await api("/api/login", "POST", { token: $("token").value }); $("token").value = ""; $("login-error").textContent = ""; refresh(); }
  catch (err) { $("login-error").textContent = err.message; }
});
$("leave").addEventListener("click", async () => {
  try { await api("/api/logout", "POST"); } catch { /* the session has ended already */ }
  seq++; drawn = ""; say("");
  $("view").replaceChildren(); // nothing of the site stays behind in the page
  show(false);
});
// Do not redraw under someone who is typing, reading a selection or using the
// keyboard inside the page. Settings are a form and never change by themselves.
setInterval(() => {
  if (!$("app").hidden && !busy && !document.hidden && !document.querySelector("dialog, [data-still]") && getSelection().isCollapsed && !$("view").querySelector(":focus-visible") && here()[0] !== "settings") refresh();
}, 5000);
refresh();
