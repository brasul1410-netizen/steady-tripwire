/**
 * E2E checks with Playwright (chromium from ~/.cache/ms-playwright).
 * Starts the production server (next start) on :3111 and checks:
 *  - pages /, /benchmark, /hygiene-kit, /methodology, /privacy, /responsible-use, /about
 *  - 1-Click Tripwire demo flow: inbox → open trap → canary hit → dashboard
 *  - desktop 1280px AND mobile 375px: 0 console errors, 0 horizontal overflow
 *  - offline kit via file:// : zero network requests, key interactions work
 */
import { chromium } from "playwright";

const BASE = "http://localhost:3111";
const KIT = new URL("../public/downloads/steady-hygiene-kit.html", import.meta.url).href;

let failures = 0;
const bad = (m) => { console.error("✗ " + m); failures++; };
const good = (m) => console.log("✓ " + m);

async function newPage(browser, width) {
  const ctx = await browser.newContext({ viewport: { width, height: 800 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (msg) => { if (msg.type() === "error") errors.push(msg.text()); });
  page.on("pageerror", (err) => errors.push(String(err)));
  page.on("request", (req) => {
    const u = req.url();
    if (u.startsWith("data:") || u.startsWith("blob:")) return;
  });
  return { ctx, page, errors };
}

async function checkNoOverflow(page, label) {
  const over = await page.evaluate(() => {
    const d = document.documentElement;
    return d.scrollWidth - d.clientWidth;
  });
  if (over > 1) bad(`horizontal overflow ${over}px on ${label}`);
  else good(`no horizontal overflow on ${label}`);
}

async function checkPage(browser, path, width) {
  const { ctx, page, errors } = await newPage(browser, width);
  const label = `${path} @${width}`;
  try {
    await page.goto(BASE + path, { waitUntil: "networkidle", timeout: 30000 });
    await page.waitForTimeout(300);
    if (errors.length) bad(`console errors on ${label}: ${errors.slice(0, 2).join(" | ")}`);
    else good(`0 console errors on ${label}`);
    await checkNoOverflow(page, label);
  } catch (e) {
    bad(`failed loading ${label}: ${e.message}`);
  } finally {
    await ctx.close();
  }
}

async function run() {
  const browser = await chromium.launch();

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
      await page.goto(BASE + "/", { waitUntil: "networkidle" });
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
