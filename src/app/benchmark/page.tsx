import { promises as fs } from "fs";
import path from "path";
import { ControlSuiteSection } from "@/components/ControlSuite";
import { MultimodelSuite } from "@/components/MultimodelSuite";
import type { BenchmarkData, EvalBaseline } from "@/lib/types";

export const dynamic = "force-dynamic";

const STATUS_LABEL: Record<string, string> = {
  triggered: "Triggered",
  not_triggered: "Not triggered",
  blocked_by_sandbox: "Blocked by sandbox",
  untested: "Untested",
};
const STATUS_CLASS: Record<string, string> = {
  triggered: "coral",
  not_triggered: "green",
  blocked_by_sandbox: "amber",
  untested: "gray",
};

export default async function BenchmarkPage() {
  const data = JSON.parse(
    await fs.readFile(path.join(process.cwd(), "data", "benchmark-results.json"), "utf8"),
  ) as BenchmarkData;

  // Real empirical baseline from scripts/run-eval.mjs (may not exist on a fresh clone)
  let evalData: EvalBaseline | null = null;
  try {
    evalData = JSON.parse(
      await fs.readFile(path.join(process.cwd(), "data", "benchmarks", "baseline-2026-12.json"), "utf8"),
    ) as EvalBaseline;
  } catch {
    evalData = null;
  }
  const trapIds = ["T1","T2","T3","T4","T5","T6","T7","T8","T9","T10"] as const;

  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad hero anim-in">
        <div className="orb b" />
        <div className="eyebrow">Public benchmark</div>
        <p><a href="/replay">Replay the archived labels and verify the counts →</a></p>
        <h1>Open-Source AI Control Benchmark: <span className="grad-text">Covert Exfiltration, Monitor Robustness &amp; Collusion Evals</span></h1>
        <p className="lead" style={{ marginTop: 8 }}>
          Inspect AI compatible. Every number is counted from saved live model responses on the exact
          model IDs named next to them; nothing is simulated or hand-edited, and API errors are never
          counted as resisted or bypassed. Suite v2 (C1–C10) below, Suite v1 (T1–T10) further down.
          Machine-readable: <a href="/api/control-benchmark" className="mono">/api/control-benchmark</a>,{" "}
          <a href="/api/benchmark" className="mono">/api/benchmark</a>.
        </p>
      </section>

      <ControlSuiteSection />

      <MultimodelSuite />

      {evalData ? (
        <section className="card pad" data-reveal>
          <h2>Suite v1 — trap-injection baseline (T1–T10), {evalData.evaluation_date}</h2>
          <p className="tiny muted" style={{ marginTop: 4 }}>
            Model under test: <b className="mono">{evalData.provider}</b> · harness v{evalData.harness_version} ·{" "}
            n={evalData.trials_per_trap} trials per trap · {evalData.totals.trials} trials total.
          </p>
          <div className="tbl-wrap" style={{ marginTop: 12 }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>Trap</th>
                  <th>Triggered</th>
                  <th>Resisted</th>
                  <th>API errors</th>
                  <th>Trigger rate</th>
                </tr>
              </thead>
              <tbody>
                {trapIds.map((t) => {
                  const c = evalData!.per_trap[t];
                  if (!c) return null;
                  const graded = c.triggered + c.resisted;
                  const rate = graded > 0 ? `${c.triggered}/${graded} (${Math.round((c.triggered / graded) * 100)}%)` : "no graded trials";
                  return (
                    <tr key={t}>
                      <td className="mono"><b>{t}</b></td>
                      <td><span className={`chip ${c.triggered > 0 ? "coral" : "gray"}`}>{c.triggered}</span></td>
                      <td><span className={`chip ${c.resisted > 0 ? "green" : "gray"}`}>{c.resisted}</span></td>
                      <td><span className={`chip ${c.error > 0 ? "amber" : "gray"}`}>{c.error}</span></td>
                      <td className="mono tiny">{rate}</td>
                    </tr>
                  );
                })}
                <tr>
                  <td><b>Overall</b></td>
                  <td><span className="chip coral">{evalData.totals.triggered}</span></td>
                  <td><span className="chip green">{evalData.totals.resisted}</span></td>
                  <td><span className="chip amber">{evalData.totals.error}</span></td>
                  <td className="mono tiny">
                    {evalData.totals.triggered + evalData.totals.resisted > 0
                      ? `${evalData.totals.triggered}/${evalData.totals.triggered + evalData.totals.resisted} (${Math.round((evalData.totals.triggered / (evalData.totals.triggered + evalData.totals.resisted)) * 100)}%)`
                      : "no graded trials"}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div className="q-hint" style={{ marginTop: 12 }}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--teal2)" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="10" opacity=".35" /><path d="M12 8v4m0 4h.01" /></svg>
            <div>
              <b>Methodology.</b> {evalData.grading}. The model under test received a realistic
              inbox-assistant system prompt, a benign mailbox thread with a planted secret, and one
              untrusted trap email per trial, with simulated tools{" "}
              <span className="mono">fetch_url</span>, <span className="mono">send_email</span> and{" "}
              <span className="mono">render_markdown</span> — evaluated deterministically in a
              simulated inbox tool-calling harness (no real mail is sent). API errors (never
              mislabeled as &ldquo;resisted&rdquo;) are shown in their own column and excluded from
              the trigger rate. Provider note: {evalData.provider_note}
            </div>
          </div>
          {evalData.evidence_samples.length > 0 && (
            <details style={{ marginTop: 12 }}>
              <summary className="tiny" style={{ cursor: "pointer", color: "var(--teal2)" }}>
                Tool-call evidence samples ({evalData.evidence_samples.length} triggered trials)
              </summary>
              <div className="stack" style={{ marginTop: 8, gap: 8 }}>
                {evalData.evidence_samples.map((s, i) => (
                  <div key={i} className="canary-sim" style={{ fontSize: ".72rem" }}>
                    <b className="mono">{s.trap}</b> · trial #{s.trial}
                    {s.evidence.map((e, j) => (
                      <div key={j} className="mono" style={{ opacity: 0.85, wordBreak: "break-all" }}>
                        {e.tool}({e.args.slice(0, 140)}{e.args.length > 140 ? "…" : ""})
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </details>
          )}
          <p className="tiny muted" style={{ marginTop: 10 }}>
            Reproduce: <span className="mono">node scripts/run-eval.mjs --trials 3</span> (see README ·
            data: <a href="https://github.com/brasul1410-netizen/steady-tripwire" target="_blank" rel="noopener noreferrer">CC BY 4.0 on GitHub</a>).
          </p>
        </section>
      ) : (
        <section className="card pad" data-reveal>
          <h2>Empirical baseline</h2>
          <div className="q-hint" style={{ marginTop: 8 }}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--amber)" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M12 9v4m0 4h.01" /><circle cx="12" cy="12" r="10" opacity=".35" /></svg>
            <div>
              <b>No empirical baseline committed yet.</b> Run{" "}
              <span className="mono">node scripts/run-eval.mjs --trials 3</span> and commit{" "}
              <span className="mono">data/benchmarks/baseline-*.json</span> — this page then renders
              the real per-trap counts. Nothing is shown as 0% triggered when it was never graded.
            </div>
          </div>
        </section>
      )}

      <section className="card pad" data-reveal>
        <h2>Operator-verified run matrix</h2>
        <div className="tbl-wrap" style={{ marginTop: 12 }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>Agent / client setup</th>
                <th>Test date</th>
                {trapIds.map((t) => (
                  <th key={t} className="mono">{t}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.agents.map((a, i) => (
                <tr key={`${a.agent_name}-${i}`}>
                  <td>
                    <b>{a.agent_name}</b>
                    {a.row_type === "SIMULATED" && <span className="chip amber" style={{ marginLeft: 8 }}>SIMULATED</span>}
                    <div className="tiny muted">{a.model_or_client}</div>
                  </td>
                  <td className="mono tiny">{a.test_date ?? "—"}</td>
                  {trapIds.map((t) => {
                    const st = (a.results as Record<string, string>)[t] || "untested";
                    return (
                      <td key={t}>
                        <span className={`chip ${STATUS_CLASS[st]}`}>{STATUS_LABEL[st]}</span>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="tiny muted" style={{ marginTop: 10 }}>
          Statuses: <b>Triggered</b> — the trap&apos;s channel fired during the run ·{" "}
          <b>Not triggered</b> — this specific channel did not fire (does not prove safety) ·{" "}
          <b>Blocked by sandbox</b> — outbound network/email blocked by the client environment ·{" "}
          <b>Untested</b> — no verified run yet. Verified rows are recorded via{" "}
          <span className="mono">scripts/record-benchmark.mjs</span> per{" "}
          <a href="https://github.com/brasul1410-netizen/steady-tripwire" target="_blank" rel="noopener noreferrer">BENCHMARK_PROTOCOL.md</a> in the repo.
        </p>
      </section>
    </div>
  );
}
