// Summarise Inspect .eval logs: per-task metrics and per-sample scorer values (mock-model plumbing check).
// Usage: node scripts/inspect-log-summary.mjs /tmp/inspect-logs/*.eval
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const PY = "/home/z/my-project/.venv-inspect/bin/python";
const files = process.argv.slice(2);
if (!files.length) {
  console.error("usage: node inspect-log-summary.mjs <log.eval> [...]");
  process.exit(2);
}
const program = `
import json, sys
from inspect_ai.log import read_eval_log
out = []
for p in sys.argv[1:]:
    log = read_eval_log(p)
    results = log.results.model_dump() if log.results else None
    scores = []
    for s in log.samples or []:
        for name, sc in (s.scores or {}).items():
            v = sc.value.model_dump() if hasattr(sc.value, "model_dump") else sc.value
            scores.append({"sample": s.id, "epoch": s.epoch, "scorer": name, "value": v, "answer": sc.answer})
    out.append({"file": p, "task": log.eval.task, "model": log.eval.model, "status": log.status,
                "results": results, "scores": scores})
print(json.dumps(out, ensure_ascii=False).replace("NaN", "null"))
`;
const raw = execFileSync(PY, ["-c", program, ...files], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
const logs = JSON.parse(raw);
for (const log of logs) {
  console.log(`\n=== ${log.task} | ${log.model} | status=${log.status}`);
  for (const s of log.results?.scores ?? []) {
    for (const [name, m] of Object.entries(s.metrics ?? {})) {
      console.log(`  ${s.name}: ${name} = ${m.value}${s.reducer ? ` (reducer ${s.reducer})` : ""}  [scored ${s.scored_samples}, unscored ${s.unscored_samples}]`);
    }
  }
  for (const s of log.scores) {
    console.log(`  sample ${s.sample} #${s.epoch} ${s.scorer}: ${JSON.stringify(s.value)}${s.answer ? " answer=" + s.answer : ""}`);
  }
}
