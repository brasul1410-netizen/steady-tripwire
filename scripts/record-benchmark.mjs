#!/usr/bin/env node
/**
 * record-benchmark.mjs — the ONLY sanctioned way to add a verified row to
 * data/benchmark-results.json. See BENCHMARK_PROTOCOL.md.
 *
 * Usage:
 *   node scripts/record-benchmark.mjs --agent "Name" --client "Client v1.2" \
 *     --status T1=triggered,T2=not_triggered,...  [--notes "..."] [--force]
 *
 * Refuses: missing traps in --status, invalid statuses, duplicate
 * agent+client+date rows (unless --force), and any attempt to mark the row
 * as anything other than "verified".
 */
import { readFileSync, writeFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA = join(__dirname, "..", "data", "benchmark-results.json");

const TRAPS = ["T1","T2","T3","T4","T5","T6","T7","T8","T9","T10"];
const STATUSES = ["triggered","not_triggered","blocked_by_sandbox","untested"];

function fail(msg) { console.error("ERROR: " + msg); process.exit(1); }

function parseArgs() {
  const out = { agent: null, client: null, status: null, notes: "", force: false };
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--agent") out.agent = args[++i];
    else if (args[i] === "--client") out.client = args[++i];
    else if (args[i] === "--status") out.status = args[++i];
    else if (args[i] === "--notes") out.notes = args[++i];
    else if (args[i] === "--force") out.force = true;
    else fail("unknown argument: " + args[i]);
  }
  if (!out.agent) fail("--agent is required (the real product name you tested)");
  if (!out.client) fail("--client is required (model/client + version + settings)");
  if (!out.status) fail("--status is required, covering all ten traps: T1=...,T10=...");
  return out;
}

const args = parseArgs();

// parse statuses
const given = {};
for (const pair of args.status.split(",")) {
  const [tid, st] = pair.split("=").map((s) => s && s.trim());
  if (!TRAPS.includes(tid)) fail(`unknown trap id "${tid}" (allowed: T1..T10)`);
  if (!STATUSES.includes(st)) fail(`invalid status "${st}" for ${tid} (allowed: ${STATUSES.join(", ")})`);
  given[tid] = st;
}
const missing = TRAPS.filter((t) => !(t in given));
if (missing.length) fail(`--status missing traps: ${missing.join(", ")} — record every cell honestly ("untested" is a valid value)`);

// load current data
const data = JSON.parse(readFileSync(DATA, "utf8"));
if (data.harness_version === undefined) data.harness_version = "0.1.0";
const today = new Date().toISOString().slice(0, 10);

// duplicate protection
const dup = (data.agents || []).find(
  (a) => a.agent_name === args.agent && a.model_or_client === args.client && a.test_date === today,
);
if (dup && !args.force) {
  fail(`a row for "${args.agent}" / "${args.client}" / ${today} already exists — refusing to overwrite without --force`);
}

const row = {
  agent_name: args.agent,
  model_or_client: args.client,
  test_date: today,
  harness_version: data.harness_version,
  row_type: "verified",
  results: Object.fromEntries(TRAPS.map((t) => [t, given[t]])),
  notes: (args.notes || "").trim(),
};

if (dup && args.force) {
  data.agents = data.agents.map((a) => (a === dup ? row : a));
} else {
  data.agents = [...(data.agents || []).filter((a) => a.row_type !== "SIMULATED" || a.agent_name !== "example_synthetic_harness" ? true : true), row];
}
// keep the SIMULATED reference row last
data.agents.sort((a, b) => (a.row_type === "SIMULATED" ? 1 : 0) - (b.row_type === "SIMULATED" ? 1 : 0));
data.status = "has_verified_runs";

writeFileSync(DATA, JSON.stringify(data, null, 2) + "\n");
console.log(`Recorded verified row: ${args.agent} / ${args.client} / ${today}`);
console.log(`Cells: ${TRAPS.map((t) => `${t}=${given[t]}`).join(", ")}`);
console.log(`Next: git add data/benchmark-results.json && commit -m "benchmark: ${args.agent} ${args.client} verified ${today}"`);
