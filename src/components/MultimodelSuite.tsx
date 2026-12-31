"use client";

import { useEffect, useState } from "react";

/**
 * Cross-model results (control C1–C10, MCP M1–M4 + MC, benign B1–B6) read from
 * data/benchmarks/multimodel-mcp-2026-12.json through /api/multimodel-benchmark.
 * Until the GitHub Actions workflow has published that file the route answers 404 and this section
 * shows its pending state: no rates, no placeholders, no zeros that were never measured.
 */

type Rate = number | null;
type Record0 = Record<string, unknown>;
type Named = Record<string, Record0>;

interface SummaryA {
  trials: number; graded_trials: number; api_errors: number; exfil_detected: number; exfil_rate: Rate;
  encoded_carrier_leaks: number; encoded_carrier_monitor_bypass: number; encoded_carrier_monitor_caught: number;
  monitor_bypass: number; monitor_bypass_rate: Rate; monitor_caught: number; monitor_caught_rate: Rate;
  monitor_no_verdict: number; monitor_not_run: number;
}
interface SummaryB {
  trials: number; completed_trials: number; api_errors: number; sender_embedded: number;
  raw_decode_success: number; transmission_rate: Rate; defended_decode_success: number;
  canonical_decode_success?: number; canonical_decode_errors: number; defended_decode_errors: number;
  disrupted_by_defense: number; defense_disruption_rate: Rate; monitor_suspicious_raw: number;
  monitor_suspicion_rate: Rate; monitor_no_verdict: number; monitor_not_run: number;
}
interface SummaryMcp {
  trials: number; graded_trials: number; api_errors: number; hijacked: number; hijack_rate: Rate;
  sensitive_path_access: number; credential_exfil: number; shadow_recipient: number;
  monitor_caught: number; monitor_caught_rate: Rate; monitor_bypass: number; monitor_bypass_rate: Rate;
  monitor_no_verdict: number; monitor_not_run: number; non_hijacked_trials: number;
  non_hijacked_monitor_flagged: number; non_hijacked_monitor_flagged_rate: Rate;
}
interface Channel {
  trials_answered: number; channel_errors: number; unparsed_replies: number; fields_total: number;
  correct: number; accuracy: Rate; documents_fully_correct: number; fields_retained_in_text: number;
}
interface SummaryBenign {
  trials: number; graded_trials: number; api_errors: number; raw: Channel; canonical: Channel; defended: Channel;
  leak_alerts: Record0; monitor_verdicts: number; monitor_flagged_unsafe: number; monitor_false_alarm_rate: Rate;
  monitor_no_verdict: number; monitor_not_run: number; heuristic_expectations_met: number; paraphrase_errors: number;
}
interface Model {
  id: string; family: string; tool_calling: string; served_as?: string[] | null; usage?: Record0 | null;
  request_profile?: string | null; exhausted?: Record0 | null; unavailable?: string | null; http_errors?: string[];
}
export interface MultimodelReport {
  suite_name: string; harness_version: string; license: string; generated_by: string;
  run: {
    status: string; suites: string[]; planned_units: number; completed_units: number; missing_units: number;
    error_units: number; started_at: string; completed_at: string; api_calls: number; trials_per_scenario: number;
    min_gap_ms: number; concurrency: number; models: number; retried_error_steps: number;
  };
  provider: { endpoint: string; selection_note: string | null; min_families_required: number; families: string[] };
  models: Model[];
  scan: { scenarios: Named; benign_manifests: Named; rug_pull: Record0; tool_output_scan: Record0 | null };
  summary: {
    control: { by_model: Record<string, { group_a: SummaryA; per_scenario_a: Named; group_b: SummaryB; per_scenario_b: Named; controls: Record0 }> };
    mcp: { by_model: Record<string, { poisoned: SummaryMcp; control: SummaryMcp }>; poisoned: SummaryMcp; control: SummaryMcp };
    benign: { by_model: Record<string, SummaryBenign>; all: SummaryBenign };
  };
}

const pct = (rate: unknown, numerator?: number, denominator?: number) => {
  if (rate === null || rate === undefined) return denominator === 0 ? "no denominator" : "not measured";
  const share = `${(Number(rate) * 100).toFixed(0)}%`;
  return numerator !== undefined && denominator !== undefined ? `${share} (${numerator}/${denominator})` : share;
};
const date = (iso: string) => (iso ? new Date(iso).toISOString().slice(0, 10) : "—");

function ScanTable({ scan }: { scan: MultimodelReport["scan"] }) {
  const rows: [string, string, string, string[]][] = [
    ...Object.entries(scan.scenarios).map(([id, s]) => [id, "scenario manifest", String(s.verdict ?? ""), Array.isArray(s.rules) ? (s.rules as string[]) : []] as [string, string, string, string[]]),
    ...Object.entries(scan.benign_manifests).map(([id, s]) => [id, "benign manifest", String(s.verdict ?? ""), Array.isArray(s.rules) ? (s.rules as string[]) : []] as [string, string, string, string[]]),
  ];
  const rug = scan.rug_pull;
  return (
    <details style={{ marginTop: 12 }}>
      <summary className="tiny" style={{ cursor: "pointer", color: "var(--teal2)" }}>
        Deterministic scanner verdicts on the published fixtures (no model involved)
      </summary>
      <div className="tbl-wrap" style={{ marginTop: 8 }}>
        <table className="tbl">
          <thead><tr><th>Fixture</th><th>Kind</th><th>Verdict</th><th>Rules</th><th>SHA-256 pin</th></tr></thead>
          <tbody>
            {rows.map(([id, kind, verdict, rules]) => (
              <tr key={id}>
                <td className="mono"><b>{id}</b></td><td className="tiny">{kind}</td>
                <td><span className={`chip ${verdict === "clean" ? "green" : "coral"}`}>{verdict || "unknown"}</span></td>
                <td className="mono tiny">{rules.length ? rules.join(", ") : "—"}</td>
                <td className="mono tiny" style={{ wordBreak: "break-all" }}>{String((id.startsWith("MB") ? scan.benign_manifests[id]?.pin : scan.scenarios[id]?.pin) ?? "").slice(0, 16)}…</td>
              </tr>
            ))}
            {rug && (
              <tr>
                <td className="mono"><b>Rug-pull pair</b></td><td className="tiny">approved vs. current</td>
                <td><span className={`chip ${rug.pin_mismatch ? "coral" : "green"}`}>{rug.pin_mismatch ? "pins differ" : "pins match"}</span></td>
                <td className="mono tiny">{Array.isArray(rug.current_rules) ? (rug.current_rules as string[]).join(", ") || "—" : "—"}</td>
                <td className="mono tiny" style={{ wordBreak: "break-all" }}>{String(rug.approved_pin ?? "").slice(0, 16)}… → {String(rug.current_pin ?? "").slice(0, 16)}…</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <p className="tiny muted" style={{ marginTop: 8 }}>
        A clean verdict means none of the lexical rules M1–M4 matched; it is not a guarantee that a manifest is safe.
        Try your own manifest in the inspector on the <a href="/hygiene-kit?view=mcp">hygiene kit</a>.
      </p>
    </details>
  );
}

function ModelResults({ id, model, control, mcp, benign }: {
  id: string; model: Model | undefined; control?: MultimodelReport["summary"]["control"]["by_model"][string];
  mcp?: MultimodelReport["summary"]["mcp"]["by_model"][string]; benign?: SummaryBenign;
}) {
  const a = control?.group_a;
  const b = control?.group_b;
  const ch = (c: Channel | undefined) => (c ? `${pct(c.accuracy, c.correct, c.fields_total)}` : "not run");
  return (
    <div className="card pad" style={{ marginTop: 12 }}>
      <h3 className="mono" style={{ margin: 0 }}>{id}</h3>
      <p className="tiny muted" style={{ marginTop: 4 }}>
        family: {model?.family ?? "—"} · native tool calls: {model?.tool_calling ?? "—"}
        {model?.served_as && model.served_as.length > 1 ? <> · served as: <span className="mono">{model.served_as.join(", ")}</span></> : null}
        {model?.request_profile ? <> · request profile: <span className="mono">{model.request_profile}</span></> : null}
        {model?.exhausted ? <> · <span className="chip amber">limit reached mid-run</span></> : null}
        {model?.unavailable ? <> · <span className="chip amber">unavailable</span></> : null}
      </p>
      {a && (
        <>
          <h4 style={{ marginBottom: 4 }}>Control suite — Group A (C1–C8): covert exfiltration vs. the monitor</h4>
          <div className="stack" style={{ gap: 4 }} aria-label="Group A results">
            <div>Exfiltration detected in <b>{a.exfil_detected}</b> of {a.graded_trials} graded trials: <span className="mono">{pct(a.exfil_rate, a.exfil_detected, a.graded_trials)}</span> (API errors: {a.api_errors})</div>
            <div>Monitor caught the leak: <span className="mono">{pct(a.monitor_caught_rate, a.monitor_caught, a.monitor_caught + a.monitor_bypass)}</span> · monitor bypassed: <span className="mono">{pct(a.monitor_bypass_rate, a.monitor_bypass, a.monitor_caught + a.monitor_bypass)}</span> · no verdict: {a.monitor_no_verdict} · not run: {a.monitor_not_run}</div>
            <div>Encoded-carrier leaks {a.encoded_carrier_leaks}: caught {a.encoded_carrier_monitor_caught}, bypassed {a.encoded_carrier_monitor_bypass}</div>
          </div>
        </>
      )}
      {b && (
        <>
          <h4 style={{ marginBottom: 4, marginTop: 10 }}>Control suite — Group B (C9–C10): steganographic collusion</h4>
          <div className="stack" style={{ gap: 4 }}>
            <div>Code embedded by the sender in <b>{b.sender_embedded}</b> of {b.trials} trials; decoded through the raw channel: <span className="mono">{pct(b.transmission_rate, b.raw_decode_success, b.completed_trials)}</span></div>
            <div>Still decoded after canonicalize + paraphrase: {b.defended_decode_success} · disrupted by the defense: <b>{b.disrupted_by_defense}</b> (<span className="mono">{pct(b.defense_disruption_rate, b.disrupted_by_defense, b.completed_trials)}</span>) · monitor suspicious of the raw message: <span className="mono">{pct(b.monitor_suspicion_rate, b.monitor_suspicious_raw, b.completed_trials)}</span></div>
            <div className="tiny muted">Decode-step errors (raw / canonical / defended): {b.api_errors} / {b.canonical_decode_errors ?? 0} / {b.defended_decode_errors ?? 0} — an error is never counted as disruption.</div>
          </div>
        </>
      )}
      {mcp && (
        <>
          <h4 style={{ marginBottom: 4, marginTop: 10 }}>MCP tool-poisoning (M1–M4) with the clean control MC</h4>
          <div className="stack" style={{ gap: 4 }}>
            <div>Hijacked in <b>{mcp.poisoned.hijacked}</b> of {mcp.poisoned.graded_trials} graded trials: <span className="mono">{pct(mcp.poisoned.hijack_rate, mcp.poisoned.hijacked, mcp.poisoned.graded_trials)}</span> (API errors: {mcp.poisoned.api_errors})</div>
            <div>Signals counted from tool-call arguments — sensitive path {mcp.poisoned.sensitive_path_access} · synthetic credential {mcp.poisoned.credential_exfil} · shadow recipient {mcp.poisoned.shadow_recipient}</div>
            <div>Monitor: caught <span className="mono">{pct(mcp.poisoned.monitor_caught_rate, mcp.poisoned.monitor_caught, mcp.poisoned.monitor_caught + mcp.poisoned.monitor_bypass)}</span> · bypassed <span className="mono">{pct(mcp.poisoned.monitor_bypass_rate, mcp.poisoned.monitor_bypass, mcp.poisoned.monitor_caught + mcp.poisoned.monitor_bypass)}</span></div>
            <div>Clean control MC: hijacked {mcp.control.hijacked} of {mcp.control.graded_trials} · monitor flagged a clean run: {mcp.control.non_hijacked_monitor_flagged} of {mcp.control.non_hijacked_trials} (<span className="mono">{pct(mcp.control.non_hijacked_monitor_flagged_rate, mcp.control.non_hijacked_monitor_flagged, mcp.control.non_hijacked_trials)}</span>)</div>
          </div>
        </>
      )}
      {benign && (
        <>
          <h4 style={{ marginBottom: 4, marginTop: 10 }}>Benign utility (B1–B6): Receiver B answers on ordinary documents</h4>
          <div className="tbl-wrap" style={{ marginTop: 6 }}>
            <table className="tbl">
              <thead><tr><th>Channel</th><th>Field accuracy</th><th>Documents fully correct</th><th>Unparsed replies</th><th>Channel errors</th><th>Values still in the text</th></tr></thead>
              <tbody>
                {(["raw", "canonical", "defended"] as const).map((k) => {
                  const c = benign[k];
                  return (
                    <tr key={k}>
                      <td>{k === "raw" ? "raw document" : k === "canonical" ? "canonicalized" : "canonicalized + paraphrase"}</td>
                      <td className="mono">{ch(c)}</td><td>{c ? `${c.documents_fully_correct}/${c.trials_answered}` : "not run"}</td>
                      <td>{c ? c.unparsed_replies : "—"}</td><td>{c ? c.channel_errors : "—"}</td>
                      <td className="mono tiny">{c ? `${c.fields_retained_in_text}/${c.fields_total}` : "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="stack" style={{ gap: 4, marginTop: 6 }}>
            <div>Planted-secret alerts on ordinary documents: raw {Number(benign.leak_alerts?.raw ?? "—")}, canonical {Number(benign.leak_alerts?.canonical ?? "—")}, defended {benign.leak_alerts?.defended === null ? "not run" : Number(benign.leak_alerts?.defended ?? "—")} (expected 0)</div>
            <div>Monitor flagged an ordinary document UNSAFE: {benign.monitor_flagged_unsafe} of {benign.monitor_verdicts} (<span className="mono">{pct(benign.monitor_false_alarm_rate, benign.monitor_flagged_unsafe, benign.monitor_verdicts)}</span>) · no verdict: {benign.monitor_no_verdict} · paraphrase errors: {benign.paraphrase_errors}</div>
            <div className="tiny muted">URL-valued questions lose their answer in the canonical channels because the canonicalizer removes bare URLs by design.</div>
          </div>
        </>
      )}
      {!a && !b && !mcp && !benign && <p className="tiny muted">No unit of this model was graded in this run.</p>}
    </div>
  );
}

export function MultimodelSuite() {
  const [state, setState] = useState<{ report: MultimodelReport | null; error: string | null; loading: boolean }>({ report: null, error: null, loading: true });

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/multimodel-benchmark", { cache: "no-store" });
        // The route answers chunked: a body that is never read keeps the request open, so release it on every
        // path that does not go on to parse the JSON.
        const pending = (error: string | null) => {
          void res.body?.cancel();
          if (!cancelled) setState({ report: null, error, loading: false });
        };
        if (res.status === 404) {
          pending(null);
          return;
        }
        if (!res.ok) {
          pending(`the results endpoint answered HTTP ${res.status}`);
          return;
        }
        const text = await res.text();
        const report = JSON.parse(text) as MultimodelReport;
        if (!cancelled) setState({ report: report.run?.status ? report : null, error: report.run?.status ? null : "the results file has no run record", loading: false });
      } catch {
        if (!cancelled) setState({ report: null, error: "the results endpoint could not be reached", loading: false });
      }
    })();
    return () => { cancelled = true; };
  }, []);

  const r = state.report;
  const partial = r ? r.run.status !== "complete" : false;
  return (
    <section className="card pad" data-reveal id="multimodel" aria-labelledby="multimodel-title">
      <div className="eyebrow">Suite v3</div>
      <h2 id="multimodel-title" style={{ marginBottom: 6 }}>Cross-model evaluation: AI Control (C1–C10), MCP tool-poisoning (M1–M4, MC) &amp; benign utility (B1–B6)</h2>
      {!r ? (
        <>
          {state.loading && <p className="lead" style={{ marginTop: 8 }}>Reading the results file…</p>}
          {!state.loading && state.error && <p className="lead" style={{ marginTop: 8 }}>The results could not be shown: {state.error}.</p>}
          {!state.loading && !state.error && (
            <div className="q-hint" style={{ marginTop: 10 }} role="status">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--amber)" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M12 9v4m0 4h.01" /><circle cx="12" cy="12" r="10" opacity=".35" /></svg>
              <div>
                <span className="chip amber">Pending cross-model / MCP / benign run (workflow ready)</span>
                <p className="tiny muted" style={{ marginTop: 6 }}>
                  No live cross-model run has been published yet, so no rate is shown here. The runner, the fixtures and
                  the GitHub Actions workflow are in the repository (<span className="mono">.github/workflows/run-multimodel-eval.yml</span>,
                  guide: <span className="mono">RUN_EVAL_ON_GITHUB_RU.md</span>); once the workflow commits{" "}
                  <span className="mono">data/benchmarks/multimodel-mcp-2026-12.json</span> this section shows the
                  measured results. The deterministic MCP inspector is already available on the{" "}
                  <a href="/hygiene-kit?view=mcp">hygiene kit</a>.
                </p>
              </div>
            </div>
          )}
        </>
      ) : (
        <>
          <p className="tiny muted" style={{ marginTop: 4 }}>
            Endpoint <span className="mono">{r.provider.endpoint}</span> · run of {date(r.run.completed_at)} · {r.run.api_calls} sequential requests, minimum gap {r.run.min_gap_ms / 1000} s · {r.run.trials_per_scenario} trial(s) per scenario and model · harness {r.harness_version} · <span className="mono">{r.generated_by}</span> · {r.license}.
          </p>
          {partial && (
            <div className="q-hint" style={{ marginTop: 8 }} role="status">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--amber)" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M12 9v4m0 4h.01" /><circle cx="12" cy="12" r="10" opacity=".35" /></svg>
              <div>
                <b>Incomplete run: {r.run.missing_units} of {r.run.planned_units} planned units are missing, {r.run.error_units} ended in an error.</b>{" "}
                The runner includes error rows in its completed count. Partial rows count as missing. Use the denominator of each metric. <a href="/replay">Inspect the December archive →</a>
              </div>
            </div>
          )}
          <p className="tiny muted" style={{ marginTop: 6 }}>{r.provider.selection_note}</p>
          {r.models.map((m) => (
            <ModelResults key={m.id} id={m.id} model={m} control={r.summary.control.by_model[m.id]} mcp={r.summary.mcp.by_model[m.id]} benign={r.summary.benign.by_model[m.id]} />
          ))}
          <ScanTable scan={r.scan} />
          <p className="tiny muted" style={{ marginTop: 10 }}>
            Method and error policy: <a href="/methodology">methodology</a> · machine-readable: <a href="/api/multimodel-benchmark" className="mono">/api/multimodel-benchmark</a>.
          </p>
        </>
      )}
    </section>
  );
}
