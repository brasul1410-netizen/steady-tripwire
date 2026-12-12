import { promises as fs } from "fs";
import path from "path";
import type { BenchmarkData } from "@/lib/types";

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
  const trapIds = ["T1","T2","T3","T4","T5","T6","T7","T8","T9","T10"];

  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad hero anim-in">
        <div className="orb b" />
        <div className="eyebrow">Public benchmark</div>
        <h1>Agent × Trap <span className="grad-text">empirical matrix</span></h1>
        <p className="lead" style={{ marginTop: 8 }}>
          One row per real, operator-verified run. No aggregated vendor claims, no synthesized
          pass/fail for real products — ever. Machine-readable copy:{" "}
          <a href="/api/benchmark" className="mono">/api/benchmark</a>.
        </p>
        <div className="q-hint" style={{ marginTop: 12 }}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--amber)" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M12 9v4m0 4h.01" /><circle cx="12" cy="12" r="10" opacity=".35" /></svg>
          <div>
            <b>Current status: awaiting verified runs.</b> The matrix below contains no real-agent
            results yet. When tests are run by the operator (see{" "}
            <a href="https://github.com/">BENCHMARK_PROTOCOL.md</a> in the repo), verified rows are
            committed with test date, harness version and per-trap status. Results for real products
            are never fabricated or mocked.
          </div>
        </div>
      </section>

      <section className="card pad" data-reveal>
        <h2>Matrix</h2>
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
          <b>Untested</b> — no verified run yet.
        </p>
      </section>
    </div>
  );
}
