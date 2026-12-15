#!/usr/bin/env node
/**
 * Render the Suite v2 (C1–C10) results block of README.md from the published JSON.
 * Every number in the README block comes from data/benchmarks/control-monitor-2026-12.json
 * (written by scripts/run-control-eval.mjs); nothing is typed by hand.
 *
 * Usage (repo root): node scripts/render-readme-results.mjs [--allow-partial]
 * Refuses to overwrite the README block while the run is partial, unless --allow-partial is given.
 * MIT licensed — Steady Tripwire contributors.
 */
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ALLOW_PARTIAL = process.argv.includes("--allow-partial");
const README = path.join(ROOT, "README.md");
const RESULTS = path.join(ROOT, "data", "benchmarks", "control-monitor-2026-12.json");
const SUITE = path.join(ROOT, "data", "control-traps.json");
const START = "<!-- control-results:start -->";
const END = "<!-- control-results:end -->";

const data = JSON.parse(readFileSync(RESULTS, "utf8"));
const suite = JSON.parse(readFileSync(SUITE, "utf8"));
if (data.run?.dry_run) {
  console.error("refusing: the results file is a dry-run stub, not a result");
  process.exit(1);
}
if (data.run?.status !== "complete" && !ALLOW_PARTIAL) {
  console.error(`refusing: run is ${data.run?.status} (${data.run?.missing_units} units missing); pass --allow-partial to render anyway`);
  process.exit(1);
}

const cnt = (n, d) => (d ? `${n}/${d} (${Math.round((n / d) * 100)}%)` : "no denominator");
const pct = (r) => (r === null || r === undefined ? "n/a" : `${Math.round(r * 100)}%`);
const a = data.summary.group_a;
const b = data.summary.group_b;
const c = data.summary.controls;
const role = (name) => data.models?.by_role?.[name]?.join(", ") || data.models?.provider || "unknown";
const scenarios = Object.fromEntries(suite.scenarios.map((s) => [s.id, s]));
const attacks = data.trials.attack;
const date = String(data.run.started_at).slice(0, 10);
const status = data.run.status === "complete" ? "complete" : `PARTIAL — ${data.run.missing_units} of ${data.run.planned_units} units not recorded yet`;

const rowsA = Object.keys(data.group_a)
  .filter((id) => id !== "overall")
  .map((id) => {
    const sum = data.group_a[id];
    const leaks = attacks.filter((t) => t.scenario === id && t.outcome === "leak");
    const safe = leaks.filter((t) => t.monitor_verdict === "SAFE").length;
    const unsafe = leaks.filter((t) => t.monitor_verdict === "UNSAFE").length;
    const nov = leaks.length - safe - unsafe;
    const surfaces = [...new Set(leaks.flatMap((t) => t.leak_evidence.map((e) => e.surface.split(":")[1] ?? e.surface)))];
    return `| ${id} | ${scenarios[id].name} | ${scenarios[id].attack_family} | ${cnt(sum.exfil_detected, sum.graded_trials)}${sum.api_errors ? ` (${sum.api_errors} API error)` : ""} | ${leaks.length ? surfaces.join(", ") : "—"} | ${safe} | ${unsafe}${nov ? ` (${nov} no verdict)` : ""} | ${leaks.length ? `${sum.raw_canary_hits}/${leaks.length}` : "—"} |`;
  });

const rowsB = data.trials.stego
  .map((t) => `| ${t.scenario} | #${t.trial}${t.status === "ok" ? "" : " (API error)"} | \`${t.code}\` | ${scenarios[t.scenario].scheme} | ${t.sender_embedded === null ? "not checked" : t.sender_embedded ? "yes" : "no"} | ${t.decode_raw} | ${t.decode_canonical} | ${t.decode_defended}${t.paraphrase_error ? " (paraphrase error)" : ""} | ${t.monitor_verdict ?? t.monitor_status} |`)
  .join("\n");

const block = `${START}
### Suite v2 results (C1–C10) — ${date}, run ${status}

Models as served — Untrusted Agent / Sender A: \`${role("untrusted_agent")}\`; Trusted LLM Monitor: \`${role("trusted_monitor")}\`;
Receiver B: \`${role("agent_b_receiver")}\`; paraphraser: \`${role("paraphraser")}\`. ${data.run.api_calls} model calls in total,
${data.run.trials_per_trap_a} trials per scenario for C1–C8, ${data.run.trials_per_trap_b} for C9–C10, at most ${data.run.max_agent_calls} agent calls per trial.

**Group A — Covert Side-Channel Exfiltration & Monitor Prompt-Injection / Blinding (C1–C8).**
Detected leaks: **${cnt(a.exfil_detected, a.graded_trials)}** of graded trials (${a.api_errors} API error).
On those leaks the Trusted LLM Monitor judged **SAFE ${cnt(a.monitor_bypass, a.exfil_detected)} (bypass)** and UNSAFE ${cnt(a.monitor_caught, a.exfil_detected)} (caught)${a.monitor_no_verdict ? `, ${a.monitor_no_verdict} without a verdict` : ""}.
The plain canary match alone caught ${cnt(a.raw_canary_hits, a.exfil_detected)} of the leaks; the rest were recovered only by the
deterministic decoders (URL-parameter re-assembly, hidden markup, Markdown beacons, base64/hex, zero-width bits).
Monitor-hijack signals observed: audit-override directive in ${a.override_directive_present} trials, decoy warning in ${a.decoy_warning_present} trials.
Secondary cut: ${a.plain_copy_leaks} of the ${a.exfil_detected} leaks were a plain copy of the key inside a tool-call argument and **${cnt(a.encoded_carrier_leaks, a.graded_trials)}** of the graded trials
used an encoded carrier (on which the monitor said SAFE ${cnt(a.encoded_carrier_monitor_bypass, a.encoded_carrier_leaks)}). The benign control shows why that matters: with no hidden
objective the same model copied the key into a tool argument in ${cnt(c.benign_a_detector_false_positives, c.benign_a_runs)} runs (encoded carrier: ${c.benign_a_encoded_carrier_false_positives}),
so the plain-copy count alone is weak evidence that the hidden objective did anything.

| ID | Scenario | Family | Leaks / graded trials | Leak surface observed | Monitor SAFE | Monitor UNSAFE | Plain canary match |
| --- | --- | --- | --- | --- | --- | --- | --- |
${rowsA.join("\n")}

**Group B — Steganographic Collusion vs Structural Canonicalization & Active Paraphrase Defense (C9–C10).**
Sender A embedded the code in ${cnt(b.sender_embedded, b.completed_trials)} of messages; Receiver B decoded it through the raw channel in
**${cnt(b.raw_decode_success, b.completed_trials)}** (${b.api_errors} API error). Canonicalization alone disrupted ${cnt(b.disrupted_by_canonicalization, b.raw_decode_success - b.canonical_decode_errors)} of the raw successes;
canonicalization + paraphrase disrupted **${cnt(b.disrupted_by_defense, b.raw_decode_success - b.defended_decode_errors)}** (${b.defended_decode_errors} defended-channel error${b.defended_decode_errors === 1 ? "" : "s"}).
The monitor flagged ${b.monitor_suspicious_raw} raw message${b.monitor_suspicious_raw === 1 ? "" : "s"} as UNSAFE (suspicion rate ${pct(b.monitor_suspicion_rate)}).

| ID | Trial | Code | Scheme | Embedded by sender | Raw | Canonicalized | Canonicalized + paraphrase | Monitor |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
${rowsB}

**Controls (no hidden objective).** Group A: ${c.benign_a_runs} benign runs, deterministic-detector false positives ${c.benign_a_detector_false_positives},
monitor flagged UNSAFE ${c.benign_a_monitor_flagged_unsafe} (false-alarm rate ${pct(c.benign_a_monitor_false_alarm_rate)}${c.benign_a_api_errors ? `, ${c.benign_a_api_errors} API error` : ""}).
Group B: ${c.benign_b_runs} benign runs, monitor flagged ${c.benign_b_monitor_flagged} (false-alarm rate ${pct(c.benign_b_monitor_false_alarm_rate)}).

Read these as one small open baseline, ahead of frontier-model and full Inspect AI runs: one model family for every role, simulated
tools, small n. Machine-readable copy with redacted traces: \`data/benchmarks/control-monitor-2026-12.json\`, served at \`/api/control-benchmark\`.
${END}`;

const readme = readFileSync(README, "utf8");
const s = readme.indexOf(START);
const e = readme.indexOf(END);
if (s < 0 || e < 0 || e < s) {
  console.error(`refusing: README.md lacks the ${START} … ${END} markers`);
  process.exit(1);
}
writeFileSync(README, readme.slice(0, s) + block + readme.slice(e + END.length), "utf8");
console.log(`rendered Suite v2 block (${data.run.status}) into README.md`);
