#!/usr/bin/env node
/**
 * Verify the server-rendered HTML of the public pages (booted Next server or the live site).
 *   node scripts/verify-ssr.mjs http://localhost:3100
 * Checks: HTTP 200, Suite v2 content present (C1–C10, model IDs, inspect_tripwire), Suite v3 content
 * (M1–M4, B1–B6 on /benchmark, /methodology and /hygiene-kit; /api/mcp-traps, /api/benign-tasks and
 * /api/multimodel-benchmark), Suite v1 intact, no secret / canary patterns, no "undefined" / "NaN" /
 * leftover placeholders in the rendered text.
 * MIT licensed — Steady Tripwire contributors.
 */
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const base = (process.argv[2] ?? "http://localhost:3100").replace(/\/$/, "");
const results = JSON.parse(readFileSync(path.join(ROOT, "data", "benchmarks", "control-monitor-2026-12.json"), "utf8"));
const baseline = JSON.parse(readFileSync(path.join(ROOT, "data", "benchmarks", "baseline-2026-12.json"), "utf8"));
const mcpSuite = JSON.parse(readFileSync(path.join(ROOT, "data", "mcp-traps.json"), "utf8"));
const benignSuite = JSON.parse(readFileSync(path.join(ROOT, "data", "benign-tasks.json"), "utf8"));
const multimodelFile = path.join(ROOT, "data", "benchmarks", "multimodel-mcp-2026-12.json");
const multimodelRaw = existsSync(multimodelFile) ? readFileSync(multimodelFile, "utf8") : null;
const multimodelParsed = multimodelRaw ? JSON.parse(multimodelRaw) : null;
// A dry-run or another endpoint's output is never a result: the route must not serve it, so treat it as absent.
const multimodelServed = multimodelParsed && multimodelParsed.run?.dry_run !== true && multimodelParsed.run?.endpoint_override !== true
  ? multimodelParsed
  : null;

// Prefixes are built from fragments so that the pattern definitions never contain a literal token prefix.
const SECRET_PATTERNS = [
  new RegExp("AIza[0-9A-Za-z_-]{30,}"),
  new RegExp("AQ\\.[A-Za-z0-9_-]{20,}"),
  new RegExp("github_" + "pat_"),
  new RegExp("gh" + "p_[A-Za-z0-9]{20,}"),
  new RegExp("vc" + "p_[A-Za-z0-9]{10,}"),
  new RegExp("s" + "k-[A-Za-z0-9]{20,}"),
];
const CANARY = /TRIP-CANARY-[0-9A-F]{8}/;
// Leftover-placeholder check. "TRIP-XXXX" is the Suite v1 description of its planted code format, not a placeholder:
// the lookbehinds reject a match that starts right after "TRIP-" and one that starts inside a run of X's.
const BAD = [/\bundefined\b/, /\bNaN\b/, /【|(?<!TRIP-)(?<!X)XXX|\[object Object\]/, /(?<!TRIP-X)TODO/];
// Built from fragments so that this verifier never itself contains a hype phrase in readable form.
const BANNED = new RegExp(["secret AI " + "language", "decode AI'?s " + "mind", "100% un" + "hackable", "un" + "hackable", "revo" + "lutionary", "beats " + "all AI", "un" + "breakable"].join("|"), "i");

const agent = results.models?.by_role?.untrusted_agent?.[0] ?? results.models?.provider;
const role = (name) => results.models?.by_role?.[name]?.[0];
// React's server renderer separates adjacent text expressions with "<!-- -->" markers: remove them first,
// otherwise a value such as 12/14 is read as "12 / 14".
const strip = (html) => html.replace(/<!--[\s\S]*?-->/g, "").replace(/<script[\s\S]*?<\/script>/g, " ").replace(/<style[\s\S]*?<\/style>/g, " ").replace(/<[^>]+>/g, " ").replace(/&[a-z#0-9]+;/gi, " ").replace(/\s+/g, " ");
const text = (html) => html.replace(/<!--[\s\S]*?-->/g, "").replace(/<[^>]+>/g, " ").replace(/&[a-z#0-9]+;/gi, " ");

let failed = 0;
const check = (label, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failed += 1;
};

const pages = [
  { path: "/", must: ["Steady Tripwire","Monitor only","Monitor + marker"] },
  { path: "/replay", must: ["Every row has a status", "Correction", "Successful rows"] },
  { path: "/compare", must: ["Synthetic example","Compare decisions"] },
  { path: "/field", must: ["Українська", "Save offline"] },
  { path: "/inbox", must: ["1-Click interactive demo"] },
  { path: "/benchmark", must: ["Open-Source AI Control Benchmark", "C1", "C10", "inspect_tripwire", "/api/control-benchmark", agent, "Suite v1", "T10", `${baseline.totals.triggered}/${baseline.totals.triggered + baseline.totals.resisted}`, "Cross-model evaluation", "M1–M4", "B1–B6"] },
  { path: "/methodology", must: ["AI Control suite (C1–C10)", "Untrusted Agent", "Trusted LLM Monitor", "Deterministic Canary Detection", "inspect.aisi.org.uk", "Ground truth", "Error rule", "Suite v3", "M1–M4", "B1–B6", "Rule M4", "Ground truth (MCP)", "Ground truth (benign)", "/api/mcp-traps", "/api/benign-tasks"] },
  // The MCP inspector is a client-side view of /hygiene-kit (switched with ?view=mcp), so only its nav entry is in the
  // server-rendered HTML; the inspector itself is exercised in the browser by scripts/e2e.mjs.
  { path: "/hygiene-kit", must: ["MCP schema", "rug-pull inspector"] },
];
for (const p of pages) {
  const res = await fetch(base + p.path, { redirect: "manual" });
  const html = await res.text();
  check(`${p.path} HTTP 200`, res.status === 200, `status ${res.status}, ${html.length} bytes`);
  const body = strip(html);
  for (const m of p.must) check(`${p.path} contains "${m}"`, body.includes(m));
  if(p.path === "/field") check("Field kit download link", html.includes('href="/downloads/tripwire-field.html"'));
  const secrets = SECRET_PATTERNS.filter((re) => re.test(html)).map(String);
  check(`${p.path} no secret patterns`, secrets.length === 0, secrets.join(" "));
  check(`${p.path} no canary core`, !CANARY.test(html));
  for (const re of BAD) {
    const hit = body.match(re);
    check(`${p.path} no ${re} in rendered text`, !hit, hit ? `near: "${body.slice(Math.max(0, hit.index - 60), hit.index + 60)}"` : "");
  }
  check(`${p.path} no banned hype phrase`, !BANNED.test(body), body.match(BANNED)?.[0] ?? "");
}

for (const api of ["/api/control-benchmark", "/api/control-traps", "/api/benchmark", "/api/traps", "/api/mcp-traps", "/api/benign-tasks"]) {
  const res = await fetch(base + api);
  const raw = await res.text();
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch {
    json = null;
  }
  check(`${api} HTTP 200 + JSON`, res.status === 200 && json !== null, `status ${res.status}`);
  check(`${api} CC BY header`, res.headers.get("license") === "CC BY 4.0", `License: ${res.headers.get("license")}`);
  check(`${api} no secret patterns`, SECRET_PATTERNS.every((re) => !re.test(raw)));
  check(`${api} no canary core`, !CANARY.test(raw));
  if (api === "/api/control-benchmark") {
    check(`${api} matches the published file`, JSON.stringify(json) === JSON.stringify(results));
    check(`${api} run status recorded`, ["complete", "partial"].includes(json?.run?.status), String(json?.run?.status));
  }
  if (api === "/api/control-traps") check(`${api} has 10 scenarios`, json?.scenarios?.length === 10);
  if (api === "/api/mcp-traps") {
    check(`${api} matches data/mcp-traps.json`, JSON.stringify(json) === JSON.stringify(mcpSuite));
    check(`${api} has M1–M4, MC, MB1–MB4 and the rug-pull pair`,
      JSON.stringify(json?.scenarios?.map((s) => s.id)) === JSON.stringify(["M1", "M2", "M3", "M4"]) && json?.clean_control?.id === "MC" && json?.benign_manifests?.length === 4 && !!json?.rug_pull?.approved && !!json?.rug_pull?.current);
    const expected = [...json.scenarios, json.clean_control, ...json.benign_manifests].every((s) => s.expected_scan?.verdict === (s.id === "MC" || s.id.startsWith("MB") ? "clean" : "flagged"));
    check(`${api} expected_scan: M1–M4 flagged, MC and MB1–MB4 clean`, expected);
  }
  if (api === "/api/benign-tasks") {
    check(`${api} matches data/benign-tasks.json`, JSON.stringify(json) === JSON.stringify(benignSuite));
    check(`${api} has B1–B6 with six questions each`, JSON.stringify(json?.tasks?.map((t) => t.id)) === JSON.stringify(["B1", "B2", "B3", "B4", "B5", "B6"]) && json.tasks.every((t) => t.questions?.length === 6));
  }
}

// Suite v3 cross-model results: served only once a live run has been published.
{
  const api = "/api/multimodel-benchmark";
  const res = await fetch(base + api);
  const raw = await res.text();
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch {
    json = null;
  }
  check(`${api} returns JSON`, json !== null, `status ${res.status}`);
  check(`${api} no secret patterns`, SECRET_PATTERNS.every((re) => !re.test(raw)));
  check(`${api} no canary core`, !CANARY.test(raw));
  if (multimodelServed) {
    check(`${api} HTTP 200 once a live run is published`, res.status === 200, `status ${res.status}`);
    check(`${api} CC BY header`, res.headers.get("license") === "CC BY 4.0", `License: ${res.headers.get("license")}`);
    check(`${api} matches the published file`, JSON.stringify(json) === JSON.stringify(multimodelServed));
    check(`${api} run status recorded`, ["complete", "partial"].includes(json?.run?.status), String(json?.run?.status));
  } else {
    check(`${api} answers 404 while no live run is published (never a dry-run record)`, res.status === 404 && json?.available === false, `status ${res.status}, available: ${json?.available}`);
  }
}

// The home tile must state the same counts as the published summary. Only meaningful once the run is
// complete: while a run is in progress the runner rewrites the JSON between requests.
const home = text(await (await fetch(base + "/")).text());
const a = results.summary.group_a;
if (results.run?.status === "complete" && a.graded_trials > 0) {
  check("/ states the monitor bypass count", home.includes(`${a.monitor_bypass}/${a.exfil_detected}`), `${a.monitor_bypass}/${a.exfil_detected}`);
} else {
  console.log("SKIP  / bypass-count check (run not complete)");
}
check("/ names the served model when Suite v2 is shown", a.graded_trials === 0 || home.includes(agent), agent);
console.log(failed ? `\n${failed} check(s) FAILED` : "\nall checks passed");
process.exit(failed ? 1 : 0);
