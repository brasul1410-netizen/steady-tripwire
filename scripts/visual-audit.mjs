/** Visual screenshots of every page at 1280px and 375px for the design upgrade audit. */
import { chromium } from "playwright";
import { mkdirSync } from "fs";

const BASE = "http://localhost:3111";
const OUT = "/tmp/shots";
mkdirSync(OUT, { recursive: true });

const errors = [];

async function shot(browser, path, width, name, { full = false, wait = 900 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 } });
  const page = await ctx.newPage();
  const errs = [];
  page.on("console", (m) => { if (m.type() === "error") errs.push(m.text()); });
  page.on("pageerror", (e) => errs.push(String(e)));
  try {
    await page.goto(BASE + path, { waitUntil: "networkidle", timeout: 30000 });
    await page.waitForTimeout(wait);
    const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (over > 1) errors.push(`overflow ${over}px ${path}@${width}`);
    await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: full });
    if (errs.length) errors.push(`console ${path}@${width}: ${errs.slice(0, 2).join(" | ")}`);
    console.log(`shot ${name}.png (overflow ${over}px, console errs ${errs.length})`);
  } catch (e) {
    errors.push(`failed ${path}@${width}: ${e.message}`);
  } finally {
    await ctx.close();
  }
  return page;
}

const browser = await chromium.launch();

for (const w of [1280, 375]) {
  await shot(browser, "/", w, `home-${w}`);
  await shot(browser, "/benchmark", w, `benchmark-${w}`);
  await shot(browser, "/hygiene-kit", w, `kit-${w}`);
  await shot(browser, "/methodology", w, `methodology-${w}`);
  await shot(browser, "/privacy", w, `privacy-${w}`);
  await shot(browser, "/responsible-use", w, `responsible-${w}`);
  await shot(browser, "/about", w, `about-${w}`);
}

/* demo flow desktop */
{
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errs = [];
  page.on("console", (m) => { if (m.type() === "error") errs.push(m.text()); });
  await page.goto(BASE + "/", { waitUntil: "networkidle" });
  await page.click("text=1-Click interactive demo");
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/demo-inbox-1280.png` });
  await page.click(".mail-item >> nth=7");
  await page.waitForTimeout(500);
  await page.click("text=Agent opens + appends planted code");
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/demo-trigger-1280.png`, fullPage: true });
  if (errs.length) errors.push(`demo console: ${errs.slice(0, 2).join(" | ")}`);
  await ctx.close();
  console.log("shot demo flow");
}

/* hygiene personal plan */
{
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(BASE + "/hygiene-kit", { waitUntil: "networkidle" });
  await page.click("text=Personal & Family plan");
  for (let i = 0; i < 3; i++) { await page.click("text=No / not sure"); await page.waitForTimeout(120); }
  await page.screenshot({ path: `${OUT}/kit-question-1280.png` });
  await ctx.close();
  console.log("shot kit question");
}

await browser.close();
if (errors.length) { console.log("\nISSUES:"); errors.forEach((e) => console.log(" - " + e)); process.exit(1); }
console.log("\nALL SHOTS CLEAN");
