// Opens the Protection page of the dashboard in a real browser, presses every
// kind of switch and checks what the gateway does with the next request.
//
//   node scripts/browser-test.mjs [folder for pictures]
//
// It needs Node 20 or newer, bin/tameng and Playwright with Chromium. PLAYWRIGHT
// names the folder in which Playwright is installed (default: this one), TAMENG
// another program than bin/tameng. Gateway, dashboard and the application behind
// them listen on free ports of this machine only, and their data is deleted at
// the end. See docs/server-testing.md.
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const { chromium } = createRequire(path.resolve(process.env.PLAYWRIGHT || ".", "package.json"))("playwright");
const program = path.resolve(process.env.TAMENG || "bin/tameng"), pictures = process.argv[2] && path.resolve(process.argv[2]);
if (pictures) fs.mkdirSync(pictures, { recursive: true });
const freePort = () => new Promise((done) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => done(port)); }); });
const GATE = await freePort(), ADMIN = await freePort(), APP = await freePort();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tameng-browser-")), base = `http://127.0.0.1:${ADMIN}/`, bait = "/backup-2024-old";
let failed = 0, n = 0;
const check = (name, ok, got) => { if (!ok) failed++; console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : "  got: " + JSON.stringify(got)}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const app = http.createServer((q, r) => r.end("real application")).listen(APP, "127.0.0.1");
fs.writeFileSync(dir + "/rules.json", JSON.stringify([{ id: "old-api", title: "No longer used", when: [{ in: "path", match: "^/old-api/" }] }]));
const file = dir + "/tameng.json";
fs.writeFileSync(file, JSON.stringify({ upstream: `http://127.0.0.1:${APP}`, listen: `127.0.0.1:${GATE}`, admin: `127.0.0.1:${ADMIN}`, mode: "enforce", data_dir: dir + "/data", trusted_proxies: ["127.0.0.1"], decoy_paths: [bait], rules_file: dir + "/rules.json" }));
let srv, log = "";
const start = async () => {
  srv = spawn(program, ["serve", "-config", file], { cwd: dir });
  srv.stdout.on("data", (d) => (log += d)); srv.stderr.on("data", (d) => (log += d));
  for (let i = 0; i < 100; i++) { try { if ((await fetch(base + "healthz")).ok) return; } catch {} await sleep(100); }
  throw new Error("tameng did not start: " + log.slice(-800));
};
const stop = () => new Promise((r) => { srv.once("exit", r); srv.kill("SIGTERM"); });
// Every request comes from another visitor.
const ask = (target) => new Promise((res, rej) => { n++; http.get({ host: "127.0.0.1", port: GATE, path: target, headers: { "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", Accept: "application/json", "X-Forwarded-For": `198.51.100.${n}` } }, (r) => { let b = ""; r.on("data", (d) => (b += d)); r.on("end", () => res({ code: r.statusCode, body: b, maze: (r.headers["content-security-policy"] || "").includes("sandbox") })); }).on("error", rej); });
const SQL = "/search?q=1%27%20OR%201%3D1--%20", XSS = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E";
const saved = () => JSON.parse(fs.readFileSync(file)).protection || {};

await start();
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }), errors = [];
const picture = (name, full = false) => pictures && page.screenshot({ path: path.join(pictures, name + ".png"), fullPage: full });
page.on("pageerror", (e) => errors.push(e.message)); page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
page.setDefaultTimeout(5000);
const sw = (name) => page.getByRole("switch", { name, exact: true });
const on = async (name) => (await sw(name).getAttribute("aria-checked")) === "true";
const notice = () => page.textContent("#notice");
const answer = async (label) => { await page.locator("dialog").getByRole("button", { name: label, exact: true }).click(); await page.waitForSelector("dialog", { state: "detached" }); await sleep(500); };
const go = async (hash) => { await page.goto(base + "#/" + hash); await sleep(500); };
try {
  await page.goto(base);
  await page.fill("#token", fs.readFileSync(dir + "/data/admin.token", "utf8").trim());
  await page.click("#login button.do"); await page.waitForSelector("#app:not([hidden])");
  errors.length = 0; // the 401 before signing in is expected
  await page.locator("#rail").getByRole("link", { name: "Protection" }).click(); await page.waitForSelector("main h1:text-is('Protection')");
  const all = await page.getByRole("switch").evaluateAll((l) => l.map((e) => [e.getAttribute("aria-label"), e.getAttribute("aria-checked"), e.textContent]));
  check("18 switches: the maze and 17 modules", all.length === 18 && all[0][0] === "Maze", all.length);
  check("all of them are ON at the start", all.every((x) => x[1] === "true" && x[2] === "ON"), all.filter((x) => x[1] !== "true"));
  await picture("protection"); await picture("protection-full", true);
  check("an attack is refused", (await ask(SQL)).code === 403);
  check("another attack is refused", (await ask(XSS)).code === 403);

  const sql = "SQL and NoSQL injection";
  await sw(sql).click(); const text = await page.textContent("dialog");
  check("switching off asks first and names the risk", /Switch off/.test(text) && /query of your database/.test(text), text);
  await picture("protection-ask");
  await answer("Cancel");
  check("Cancel leaves it on", (await on(sql)) && (await ask(SQL)).code === 403);
  await sw(sql).click(); await answer("Switch off");
  check("the switch says OFF", !(await on(sql)) && (await sw(sql).textContent()) === "OFF");
  check("the page says what happened", /off/.test(await notice()), await notice());
  check("the menu counts one module", (await page.locator('#rail a[href="#/protection"] b').textContent()) === "1");
  check("its attack passes at once", (await ask(SQL)).code === 200);
  check("the other module still refuses", (await ask(XSS)).code === 403);
  check("the configuration file has it", JSON.stringify(saved().disabled_modules) === '["sql-injection"]', saved());

  await go("protection/sql-injection");
  check("the page of the module warns", /This module is off/.test(await page.textContent("main")));
  await sw(sql).click(); await sleep(500);
  check("on again without a question", (await on(sql)) && (await ask(SQL)).code === 403);

  await go("rules"); await page.getByRole("button", { name: "Switch rules on or off" }).click(); await sleep(500);
  check("the Rules page leads to the rules", page.url().endsWith("#/protection/known"), page.url());
  check("an own rule refuses", (await ask("/old-api/x")).code === 403);
  const rule = page.getByRole("checkbox", { name: "Rule known.old-api", exact: true });
  await rule.uncheck(); await sleep(500);
  check("one rule off: it lets through", (await ask("/old-api/x")).code === 200);
  check("one rule off: stored", JSON.stringify(saved().disabled_rules) === '["known.old-api"]', saved());
  await picture("protection-module");
  await go("rules");
  check("the Rules page says so", /let through, the rule is off/.test(await page.textContent("main")));
  await go("protection/known"); await page.getByRole("button", { name: "Switch all on" }).click(); await sleep(500);
  check("Switch all on", (await rule.isChecked()) && (await ask("/old-api/x")).code === 403);

  await go("protection");
  check("a decoy leads into the maze", (await ask(bait)).maze);
  await sw("Maze").click(); await sleep(500);
  const real = await ask(bait);
  check("maze off: nobody is led in", !(await on("Maze")) && !real.maze, real.code);
  await sw("Decoys").click(); await answer("Switch off");
  check("decoys off: the address is an ordinary one", (await ask(bait)).body === "real application");
  await sw("Maze").click(); await answer("Switch on");
  check("maze on, decoys off: still not led in", (await on("Maze")) && !(await ask(bait)).maze);
  await stop(); await start(); await page.goto(base); await sleep(300);
  if (await page.locator("#login").isVisible()) { await page.fill("#token", fs.readFileSync(dir + "/data/admin.token", "utf8").trim()); await page.click("#login button.do"); await page.waitForSelector("#app:not([hidden])"); }
  errors.splice(0, errors.length, ...errors.filter((e) => !/401|ERR_CONNECTION|Failed to fetch/.test(e)));
  await go("protection");
  check("a restart keeps the switches", !(await on("Decoys")) && (await on("Maze")) && (await on(sql)));
  await sw("Decoys").focus(); await page.keyboard.press("Enter"); await sleep(500);
  check("the keyboard works", (await on("Decoys")) && (await ask(bait)).maze);
  await page.setViewportSize({ width: 390, height: 844 }); await sleep(300); await picture("protection-phone");
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  check("a telephone does not scroll sideways", wide <= 0, wide);
  check("no error in the browser", errors.length === 0, errors);
} catch (e) { failed++; console.log("FAIL stopped: " + e.message.split("\n").slice(0, 4).join(" | ")); await picture("protection-failed"); console.log(log.slice(-600)); }
await browser.close(); await stop(); app.close(); fs.rmSync(dir, { recursive: true });
console.log(failed ? `${failed} FAILED` : "all passed"); process.exit(failed ? 1 : 0);
