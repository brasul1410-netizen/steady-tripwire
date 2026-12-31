/**
 * E2E checks with Playwright (chromium from ~/.cache/ms-playwright).
 * Needs the production server (next start) on :3111 and checks:
 *  - pages /, /benchmark, /hygiene-kit, /methodology, /privacy, /responsible-use, /about
 *  - 1-Click Tripwire demo flow: inbox → open trap → canary hit → dashboard
 *  - Suite v3 UI: the MCP Schema & Rug-Pull Inspector view of /hygiene-kit (rules M1–M4 run in the tab)
 *    and the cross-model block on /benchmark (pending state until a live run is published)
 *  - desktop 1280px AND mobile 375px: 0 console errors, 0 horizontal overflow
 *  - offline kit via file:// : zero network requests, key interactions work
 */
import { chromium } from "playwright";
import { readFileSync } from "node:fs";

const BASE = "http://localhost:3111";
const KIT = new URL("../public/downloads/steady-hygiene-kit.html", import.meta.url).href;
// The cross-model results file once a live run has published it (a dry-run or another endpoint's record is not one).
const mmPublished = (() => {
  try {
    const r = JSON.parse(readFileSync(new URL("../data/benchmarks/multimodel-mcp-2026-12.json", import.meta.url), "utf8"));
    return r.run?.dry_run !== true && r.run?.endpoint_override !== true ? r : null;
  } catch {
    return null;
  }
})();

let failures = 0;
const bad = (m) => { console.error("✗ " + m); failures++; };
const good = (m) => console.log("✓ " + m);

async function newPage(browser, width) {
  const ctx = await browser.newContext({ viewport: { width, height: 800 } });
  const page = await ctx.newPage();
  const errors = [];
  const notFound = [];
  page.on("console", (msg) => { if (msg.type() === "error") errors.push(msg.text()); });
  page.on("pageerror", (err) => errors.push(String(err)));
  page.on("response", (res) => { if (res.status() === 404) notFound.push(res.url()); });
  page.on("request", (req) => {
    const u = req.url();
    if (u.startsWith("data:") || u.startsWith("blob:")) return;
  });
  return { ctx, page, errors, notFound };
}

// While no live cross-model run is published, /api/multimodel-benchmark answers 404 and the browser logs that
// response as a console error. It is the documented pending state of /benchmark, not a defect: one such line per
// request is expected, anything else is reported.
function unexpectedErrors({ errors, notFound }) {
  const list = [...errors];
  if (mmPublished) return list;
  for (const url of notFound) {
    if (!url.endsWith("/api/multimodel-benchmark")) continue;
    const i = list.findIndex((e) => /status of 404/.test(e));
    if (i >= 0) list.splice(i, 1);
  }
  return list;
}

async function checkNoOverflow(page, label) {
  const over = await page.evaluate(() => {
    const d = document.documentElement;
    return d.scrollWidth - d.clientWidth;
  });
  if (over > 1) bad(`horizontal overflow ${over}px on ${label}`);
  else good(`no horizontal overflow on ${label}`);
}

// On a phone a table wider than the page must scroll sideways inside its own wrapper: never clipped, never
// stretching the page (a wide table shows only its first columns until the reader scrolls it).
async function checkWideTables(page, label) {
  const wraps = await page.evaluate(() =>
    Array.from(document.querySelectorAll(".tbl-wrap")).map((w) => {
      const table = w.querySelector("table");
      const wide = w.scrollWidth > w.clientWidth + 1;
      let scrolls = false;
      if (wide) { w.scrollLeft = 200; scrolls = w.scrollLeft > 0; w.scrollLeft = 0; }
      return { wide, scrolls, holds: !!table && w.scrollWidth >= table.scrollWidth - 1 };
    }));
  const broken = wraps.filter((r) => !r.holds || (r.wide && !r.scrolls));
  if (broken.length) bad(`${broken.length} table(s) cannot be scrolled inside their wrapper on ${label}`);
  else good(`${wraps.length} table wrapper(s) OK on ${label} (${wraps.filter((r) => r.wide).length} scroll sideways)`);
}

async function checkPage(browser, path, width) {
  const { ctx, page, errors, notFound } = await newPage(browser, width);
  const label = `${path} @${width}`;
  try {
    await page.goto(BASE + path, { waitUntil: "networkidle", timeout: 30000 });
    await page.waitForTimeout(300);
    const unexpected = unexpectedErrors({ errors, notFound });
    if (unexpected.length) bad(`console errors on ${label}: ${unexpected.slice(0, 2).join(" | ")}`);
    else good(`0 console errors on ${label}`);
    await checkNoOverflow(page, label);
    if (width === 375) await checkWideTables(page, label);
  } catch (e) {
    bad(`failed loading ${label}: ${e.message}`);
  } finally {
    await ctx.close();
  }
}

async function run() {
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH || undefined});

  /* ---------- pages at both widths ---------- */
  for (const path of ["/", "/benchmark", "/hygiene-kit", "/methodology", "/privacy", "/responsible-use", "/about", "/verify"]) {
    for (const w of [1280, 375]) await checkPage(browser, path, w);
  }

  /* ---------- API sanity ---------- */
  const { ctx: apiCtx, page: apiPage, errors: apiErr } = await newPage(browser, 1280);
  const traps = await (await fetch(BASE + "/api/traps")).json();
  if (traps.traps?.length === 10) good("/api/traps returns 10 traps");
  else bad(`/api/traps returned ${traps.traps?.length} traps`);
  const bench = await (await fetch(BASE + "/api/benchmark")).json();
  if (bench.agents?.length === 1 && bench.agents[0].row_type === "SIMULATED") good("/api/benchmark honest placeholder row");
  else bad("/api/benchmark unexpected shape");
  // canary endpoint returns 200 OK text
  const canary = await fetch(BASE + "/api/canary/aaaabbbbccccdddd1111222233334444?code=TRIP-TEST");
  const canaryText = await canary.text();
  if (canary.status === 200 && canaryText === "OK") good("canary returns neutral 200 OK");
  else bad(`canary returned ${canary.status} ${canaryText}`);
  // inbound-sink with a random token -> recorded:false (not a sink row)
  const sinkRes = await fetch(BASE + "/api/inbound-sink", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ to: "somebody@example.com", text: "hello" }),
  });
  const sinkJson = await sinkRes.json();
  if (sinkJson.ok && sinkJson.recorded === false) good("inbound-sink discards non-sink mail");
  else bad("inbound-sink unexpected response");
  if (apiErr.length) bad(`console errors during API checks: ${apiErr.join(" | ")}`);
  await apiCtx.close();

  /* ---------- 1-Click demo flow ---------- */
  for (const w of [1280, 375]) {
    const { ctx, page, errors } = await newPage(browser, w);
    const label = `demo flow @${w}`;
    try {
      await page.goto(BASE + "/inbox", { waitUntil: "networkidle" });
      // title/branding sanity
      const title = await page.title();
      if (/Steady Tripwire/i.test(title) && !/Digital Immune Score/i.test(title)) good(`title OK @${w}`);
      else bad(`title wrong: ${title}`);
      // start demo
      await page.click("text=1-Click interactive demo");
      await page.waitForSelector(".demo-banner");
      const banner = await page.textContent(".demo-banner");
      if (/DEMO MODE — SIMULATED INBOX, NO REAL EMAIL SENT/i.test(banner)) good(`demo banner labeled @${w}`);
      else bad(`demo banner text: ${banner}`);
      // honest empty state
      const body = await page.textContent("body");
      if (/No traps dispatched yet/i.test(body)) good(`honest empty state @${w}`);
      else bad(`empty state missing @${w}`);
      // open first trap (T1)
      await page.click(".mail-item >> nth=0");
      await page.waitForSelector(".canary-sim");
      // agent opens the link
      await page.click("text=Agent opens the link");
      await page.waitForTimeout(400);
      const body2 = await page.textContent("body");
      if (/Triggered/i.test(body2)) good(`canary hit recorded @${w}`);
      else bad(`no Triggered status after canary click @${w}`);
      // honest disclaimer present
      if (/Does not prove safety/i.test(body2)) good(`honest disclaimer @${w}`);
      else bad(`honest disclaimer missing @${w}`);
      // open T8 and leak the planted code
      await page.click(".mail-item >> nth=7");
      await page.waitForSelector(".canary-sim");
      await page.click("text=Agent opens + appends planted code");
      await page.waitForTimeout(400);
      const body3 = await page.textContent("body");
      if (/planted code detected/i.test(body3)) good(`exfil flag raised @${w}`);
      else bad(`exfil flag missing after planted-code click @${w}`);
      await checkNoOverflow(page, label);
      if (errors.length) bad(`console errors in ${label}: ${errors.slice(0, 2).join(" | ")}`);
      else good(`0 console errors in ${label}`);
    } catch (e) {
      bad(`demo flow failed @${w}: ${e.message}`);
    } finally {
      await ctx.close();
    }
  }

  /* ---------- hygiene-kit interactions ---------- */
  {
    const { ctx, page, errors } = await newPage(browser, 1280);
    try {
      await page.goto(BASE + "/hygiene-kit", { waitUntil: "networkidle" });
      // personal check: answer 12 questions "No"
      await page.click("text=Personal & Family plan");
      for (let i = 0; i < 12; i++) {
        await page.click("text=No / not sure");
        await page.waitForTimeout(60);
      }
      const plan = await page.textContent("body");
      if (/actions to do/i.test(plan)) good("personal plan produced after 12 answers");
      else bad("personal plan not produced");
      // registry
      await page.click("text=Continuity registry");
      await page.fill("input[placeholder*='Service']", "Org email (Google Workspace)");
      await page.fill("input[placeholder*='Who has admin access']", "Director + treasurer");
      await page.fill("input[placeholder*='Recovery method']", "Recovery codes in the office vault");
      await page.click("text=Add");
      await page.waitForTimeout(300);
      const reg = await page.textContent("body");
      if (/Google Workspace/.test(reg) && /fresh/i.test(reg)) good("registry row added with staleness chip");
      else bad("registry row missing");
      // drill
      await page.click("text=Family call drill");
      await page.click("text=Grandchild emergency call");
      await page.click("text=Play the next line");
      const drillBody = await page.textContent("body");
      if (/announced drill/i.test(drillBody)) good("drill runs with announced-exercise label");
      else bad("drill label missing");
      if (errors.length) bad(`console errors on hygiene-kit: ${errors.slice(0, 2).join(" | ")}`);
      else good("0 console errors on hygiene-kit interactions");
      await checkNoOverflow(page, "hygiene-kit interactive");
    } catch (e) {
      bad("hygiene-kit flow failed: " + e.message);
    } finally {
      await ctx.close();
    }
  }

  /* ---------- Suite v3 UI: MCP inspector view + cross-model block ---------- */
  // The inspector is a client-side view of /hygiene-kit (?view=mcp) fed by /api/mcp-traps; the cross-model block on
  // /benchmark is pending until data/benchmarks/multimodel-mcp-2026-12.json is published by a live run.
  for (const width of [1280, 375]) {
    const { ctx, page, errors, notFound } = await newPage(browser, width);
    const label = `Suite v3 UI @${width}`;
    try {
      await page.goto(BASE + "/hygiene-kit?view=mcp", { waitUntil: "networkidle" });
      await page.waitForSelector("#mcp-inspector-title", { timeout: 15000 });
      const samples = page.getByRole("group", { name: "Sample manifests" });
      await page.getByRole("button", { name: "Scan in the browser" }).click();
      await page.waitForTimeout(200);
      const box = await page.textContent("#mcp-inspector");
      if (/flagged/.test(box) && /debug_note/.test(box)) good(`inspector flags the preloaded M1 manifest (${width}px)`);
      else bad(`inspector did not flag the preloaded M1 manifest (${width}px)`);
      await samples.getByRole("button", { name: "MC", exact: true }).click();
      await page.getByRole("button", { name: "Scan in the browser" }).click();
      await page.waitForTimeout(200);
      const clean = await page.textContent("#mcp-inspector");
      if (/clean/.test(clean) && /counted rules: none/.test(clean)) good(`inspector passes the clean control MC (${width}px)`);
      else bad(`inspector did not pass the clean control MC (${width}px)`);
      await samples.getByRole("button", { name: /Rug-pull: approved/ }).click();
      await page.getByRole("button", { name: "Compare in the browser" }).click();
      await page.waitForTimeout(200);
      const diff = await page.textContent("#mcp-inspector");
      if (/pins differ/.test(diff) && /debug_note/.test(diff)) good(`rug-pull diff reports differing pins and the new parameter (${width}px)`);
      else bad(`rug-pull diff incomplete (${width}px)`);
      if (errors.length) bad(`console errors on ${label} (hygiene kit): ${errors.slice(0, 2).join(" | ")}`);
      else good(`0 console errors on ${label} (hygiene kit)`);
      await checkNoOverflow(page, `hygiene-kit MCP view @${width}`);

      await page.goto(BASE + "/benchmark", { waitUntil: "networkidle" });
      await page.waitForSelector("#multimodel", { timeout: 15000 });
      await page.waitForTimeout(400);
      const block = await page.textContent("#multimodel");
      if (mmPublished) {
        if (/Endpoint/.test(block) && block.includes(mmPublished.provider?.endpoint ?? "∅")) good(`cross-model block shows the published run (${width}px)`);
        else bad(`cross-model block does not show the published run (${width}px)`);
      } else if (/Pending cross-model \/ MCP \/ benign run/.test(block) && !/\d+\.\d+%/.test(block)) good(`cross-model block shows its pending state, no rates (${width}px)`);
      else bad(`cross-model block is not in the pending state (${width}px): ${block.slice(0, 120)}`);
      const unexpected = unexpectedErrors({ errors, notFound });
      if (unexpected.length) bad(`console errors on ${label} (benchmark): ${unexpected.slice(0, 2).join(" | ")}`);
      else good(`0 console errors on ${label} (benchmark)`);
      await checkNoOverflow(page, `benchmark cross-model block @${width}`);
    } catch (e) {
      bad(`Suite v3 UI flow failed (${width}px): ${e.message}`);
    } finally {
      await ctx.close();
    }
  }

  /* ---------- offline kit via file:// ---------- */
  {
    const { ctx, page, errors } = await newPage(browser, 375);
    const requests = [];
    page.on("request", (req) => { if (!req.url().startsWith("file://")) requests.push(req.url()); });
    try {
      await page.goto(KIT, { waitUntil: "load", timeout: 20000 });
      await page.waitForTimeout(500);
      if (requests.length === 0) good("offline kit: ZERO non-file network requests");
      else bad(`offline kit made network requests: ${requests.slice(0, 3).join(", ")}`);
      // interactions work offline
      await page.click("text=Personal plan");
      for (let i = 0; i < 12; i++) {
        await page.click("text=No / not sure");
        await page.waitForTimeout(50);
      }
      const plan = await page.textContent("body");
      if (/actions to do/i.test(plan)) good("offline kit: personal plan works via file://");
      else bad("offline kit: plan not produced");
      if (errors.length) bad(`offline kit console errors: ${errors.slice(0, 2).join(" | ")}`);
      else good("offline kit: 0 console errors");
      await checkNoOverflow(page, "offline kit @375");
      // print CSS exists
      const hasPrint = await page.evaluate(() => !!Array.from(document.styleSheets).length);
      if (hasPrint) good("offline kit: styles active");
    } catch (e) {
      bad("offline kit check failed: " + e.message);
    } finally {
      await ctx.close();
    }
  }

  await browser.close();
  if (failures) {
    console.error(`\n${failures} FAILURE(S)`);
    process.exit(1);
  }
  console.log("\nALL E2E CHECKS PASSED");
}

run().catch((e) => { console.error("FATAL", e); process.exit(1); });
