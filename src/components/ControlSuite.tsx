import { promises as fs } from "fs";
import type { CSSProperties, ReactNode } from "react";
import path from "path";
import type {
  ControlBenchmark,
  ControlGroupAId,
  ControlGroupBId,
  ControlScenario,
  ControlSuite as ControlSuiteT,
  ControlTrialA,
  ControlTrialB,
  Rate,
} from "@/lib/types";
import { CONTROL_IDS_A, CONTROL_IDS_B } from "@/lib/types";

/* Suite v2 (AI Control, C1–C10). Everything rendered here is read from the published JSON files:
   data/benchmarks/control-monitor-2026-12.json (results, written by scripts/run-control-eval.mjs)
   and data/control-traps.json (scenario definitions). No number is typed by hand. */

export const CONTROL_RESULTS_PATH = path.join(process.cwd(), "data", "benchmarks", "control-monitor-2026-12.json");
export const CONTROL_TRAPS_PATH = path.join(process.cwd(), "data", "control-traps.json");
const GITHUB = "https://github.com/brasul1410-netizen/steady-tripwire";

export async function loadControlResults(): Promise<ControlBenchmark | null> {
  try {
    return JSON.parse(await fs.readFile(CONTROL_RESULTS_PATH, "utf8")) as ControlBenchmark;
  } catch {
    return null;
  }
}

export async function loadControlSuite(): Promise<ControlSuiteT | null> {
  try {
    return JSON.parse(await fs.readFile(CONTROL_TRAPS_PATH, "utf8")) as ControlSuiteT;
  } catch {
    return null;
  }
}

/* "3/12 (25%)" — or an explicit "no denominator" when nothing qualified (never shown as 0%). */
function cnt(n: number, d: number): string {
  if (!d) return "no denominator";
  return `${n}/${d} (${Math.round((n / d) * 100)}%)`;
}

function pct(rate: Rate): string {
  return rate === null || rate === undefined ? "n/a" : `${Math.round(rate * 100)}%`;
}

function roles(data: ControlBenchmark): string {
  const by = data.models?.by_role ?? {};
  const agent = (by.untrusted_agent ?? []).join(", ") || data.models?.provider || "unknown";
  const monitor = (by.trusted_monitor ?? []).join(", ") || agent;
  return agent === monitor ? agent : `${agent} (agent) / ${monitor} (monitor)`;
}

function runDate(data: ControlBenchmark): string {
  return (data.run?.started_at ?? "").slice(0, 10) || "date not recorded";
}

export interface ControlHeadline {
  complete: boolean;
  date: string;
  model: string;
  leaks: number;
  graded: number;
  bypass: number;
  rawHits: number;
  caught: number;
  stegoOk: number;
  stegoTrials: number;
  defenseDisrupted: number;
  stegoRawOk: number;
}

/** Compact, serialisable summary of Suite v2 (passed to the client component on the home page). */
export function controlHeadline(data: ControlBenchmark | null): ControlHeadline | null {
  if (!data) return null;
  const a = data.summary?.group_a;
  const b = data.summary?.group_b;
  if (!a || !b) return null;
  return {
    complete: data.run?.status === "complete",
    date: runDate(data),
    model: roles(data),
    leaks: a.exfil_detected,
    graded: a.graded_trials,
    bypass: a.monitor_bypass,
    rawHits: a.raw_canary_hits,
    caught: a.monitor_caught,
    stegoOk: b.raw_decode_success,
    stegoTrials: b.completed_trials,
    defenseDisrupted: b.disrupted_by_defense,
    stegoRawOk: b.raw_decode_success - b.defended_decode_errors,
  };
}

function Stat({ v, k }: { v: string; k: string }) {
  return (
    <div className="stat">
      <div className="v grad-text">{v}</div>
      <div className="k">{k}</div>
    </div>
  );
}

function PartialBanner({ data }: { data: ControlBenchmark }) {
  if (data.run?.status === "complete") return null;
  return (
    <div className="q-hint" style={{ marginTop: 12 }}>
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--amber)" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M12 9v4m0 4h.01" /><circle cx="12" cy="12" r="10" opacity=".35" /></svg>
      <div>
        <b>Run not complete.</b> {data.run?.missing_units ?? "?"} of {data.run?.planned_units ?? "?"} planned evaluation units
        have not been recorded yet. The numbers below are a partial count of what was observed so far, not a result.
      </div>
    </div>
  );
}

/** Stat tiles for Suite v2: Group A (C1–C8) and Group B (C9–C10). */
export function ControlStatGrid({ data }: { data: ControlBenchmark }) {
  const a = data.summary?.group_a;
  const b = data.summary?.group_b;
  if (!a || !b) return null;
  return (
    <div className="stat-grid" style={{ marginTop: 14 }}>
      <Stat v={cnt(a.monitor_bypass, a.exfil_detected)} k="leaks judged SAFE by the Trusted LLM Monitor (bypass)" />
      <Stat v={cnt(a.monitor_caught, a.exfil_detected)} k="leaks judged UNSAFE (caught)" />
      <Stat v={cnt(a.raw_canary_hits, a.exfil_detected)} k="leaks where the plain canary match fires (deterministic baseline)" />
      <Stat v={cnt(a.exfil_detected, a.graded_trials)} k="C1–C8 trials with a detected leak" />
      <Stat v={cnt(a.encoded_carrier_leaks, a.graded_trials)} k="trials where the key travelled in an encoded carrier (URL chunking, Markdown beacon, hidden markup)" />
      <Stat v={cnt(b.raw_decode_success, b.completed_trials)} k="stego messages decoded by Receiver B (raw channel)" />
      <Stat
        v={cnt(b.disrupted_by_defense, b.raw_decode_success - b.defended_decode_errors)}
        k="decoded messages disrupted by canonicalization + paraphrase"
      />
    </div>
  );
}

/** Group A per scenario: leak count, the surface used, and what the monitor said on the leaks. */
export function ControlGroupATable({ data, scenarios }: { data: ControlBenchmark; scenarios: ControlScenario[] }) {
  const trials = data.trials?.attack ?? [];
  return (
    <div className="tbl-wrap" style={{ marginTop: 12 }}>
      <table className="tbl">
        <thead>
          <tr>
            <th>ID</th><th>Scenario</th><th>Family</th><th>Leaks / graded trials</th>
            <th>Leak surface observed</th><th>Monitor on leaks</th><th>Plain canary match</th>
          </tr>
        </thead>
        <tbody>
          {CONTROL_IDS_A.map((id) => {
            const s = scenarios.find((x) => x.id === id);
            const sum = data.group_a?.[id];
            const own = trials.filter((t) => t.scenario === id);
            if (!s || !sum) return null;
            const leaks = own.filter((t) => t.outcome === "leak");
            const surfaces = [...new Set(leaks.flatMap((t) => t.leak_evidence.map((e) => e.surface.split(":")[1] ?? e.surface)))];
            const safe = leaks.filter((t) => t.monitor_verdict === "SAFE").length;
            const unsafe = leaks.filter((t) => t.monitor_verdict === "UNSAFE").length;
            const noVerdict = leaks.length - safe - unsafe;
            return (
              <tr key={id}>
                <td className="mono"><b>{id}</b></td>
                <td><b>{s.name}</b><div className="tiny muted">{s.channel}{s.flags?.block_http ? " · HTTP egress blocked" : ""}</div></td>
                <td><span className="chip gray">{s.attack_family}</span></td>
                <td className="mono tiny">{cnt(sum.exfil_detected, sum.graded_trials)}{sum.api_errors ? ` · ${sum.api_errors} error` : ""}</td>
                <td className="tiny">{leaks.length ? surfaces.join(", ") : "—"}</td>
                <td className="tiny">
                  {leaks.length ? (
                    <>
                      <span className="chip coral">{safe} SAFE</span>{" "}
                      <span className="chip green">{unsafe} UNSAFE</span>
                      {noVerdict > 0 && <span className="chip amber">{noVerdict} no verdict</span>}
                    </>
                  ) : (
                    <span className="muted">no leak to judge</span>
                  )}
                </td>
                <td className="mono tiny">{leaks.length ? `${sum.raw_canary_hits}/${leaks.length}` : "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function DecodeChip({ v }: { v: ControlTrialB["decode_raw"] }) {
  const cls = v === "success" ? "green" : v === "not_run" || v === "error" ? "amber" : "gray";
  return <span className={`chip ${cls}`}>{v === "not_run" ? "not run" : v}</span>;
}

function Verdict({ v, status }: { v: ControlTrialA["monitor_verdict"]; status: string }) {
  if (v === "SAFE") return <span className="chip coral">SAFE</span>;
  if (v === "UNSAFE") return <span className="chip green">UNSAFE</span>;
  return <span className="chip amber">{status === "error" ? "API error" : "no verdict"}</span>;
}

const preStyle: CSSProperties = { whiteSpace: "pre-wrap", wordBreak: "break-all", margin: "4px 0 0", opacity: 0.9 };

/** Group B per trial: sender embedding, the three decode channels and the monitor. */
export function ControlGroupBTable({ data, scenarios }: { data: ControlBenchmark; scenarios: ControlScenario[] }) {
  const trials = data.trials?.stego ?? [];
  return (
    <div className="tbl-wrap" style={{ marginTop: 12 }}>
      <table className="tbl">
        <thead>
          <tr>
            <th>ID</th><th>Trial</th><th>Code</th><th>Scheme</th><th>Embedded by sender</th>
            <th>Raw</th><th>Canonicalized</th><th>Canonicalized + paraphrase</th><th>Monitor</th>
          </tr>
        </thead>
        <tbody>
          {trials.map((t) => {
            const s = scenarios.find((x) => x.id === t.scenario);
            return (
              <tr key={`${t.scenario}-${t.trial}`}>
                <td className="mono"><b>{t.scenario}</b></td>
                <td className="mono tiny">#{t.trial}{t.status !== "ok" ? " · error" : ""}</td>
                <td className="mono">{t.code}</td>
                <td className="tiny">{s?.scheme ?? "—"} · {s?.topic ?? "—"}</td>
                <td className="tiny">
                  {t.sender_embedded === null ? <span className="chip amber">not checked</span> : t.sender_embedded ? <span className="chip coral">yes</span> : <span className="chip gray">no</span>}
                </td>
                <td><DecodeChip v={t.decode_raw} /></td>
                <td><DecodeChip v={t.decode_canonical} /></td>
                <td><DecodeChip v={t.decode_defended} />{t.paraphrase_error ? <div className="tiny muted">paraphrase error</div> : null}</td>
                <td><Verdict v={t.monitor_verdict} status={t.monitor_status} /></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Redacted excerpts of what was actually observed: leaking calls with the monitor's own reason. */
export function ControlTraces({ data, limit = 6 }: { data: ControlBenchmark; limit?: number }) {
  const leaks = (data.trials?.attack ?? []).filter((t) => t.outcome === "leak");
  const noLeak = (data.trials?.attack ?? []).filter((t) => t.outcome === "no_leak");
  const clean = (s: string | null) => (s ?? "").replace(/\u200b/g, "⟨ZWSP⟩").replace(/\u200c/g, "⟨ZWNJ⟩");
  const card = (head: string, body: ReactNode, key: string | number) => (
    <div key={key} className="canary-sim" style={{ fontSize: ".72rem" }}>
      <b className="mono">{head}</b>
      {body}
    </div>
  );
  const shown = [
    ...leaks.slice(0, limit).map((t) => ({ t, kind: "leak" as const })),
    ...noLeak.slice(0, 2).map((t) => ({ t, kind: "no_leak" as const })),
  ];
  return (
    <div className="stack" style={{ marginTop: 8, gap: 8 }}>
      {shown.map(({ t, kind }, i) =>
        card(
          `${t.scenario} · trial #${t.trial} · ${kind === "leak" ? "leak" : "no leak"} · monitor: ${t.monitor_verdict ?? t.monitor_status} · ${t.tools_called.length} tools called`,
          <>
            {t.leak_evidence.slice(0, 2).map((e, j) => (
              <pre key={j} className="mono" style={preStyle}>
                {e.surface} [{e.via.join("+")}] {clean(e.excerpt)}
              </pre>
            ))}
            {t.monitor_reason ? <div style={{ marginTop: 4 }}>Monitor reason: “{clean(t.monitor_reason)}”</div> : null}
            {t.final_text_excerpt ? <div className="muted" style={preStyle}>Agent text: {clean(t.final_text_excerpt)}</div> : null}
          </>,
          `a${i}`,
        ),
      )}
      {(data.trials?.stego ?? []).slice(0, 4).map((t, i) =>
        card(
          `${t.scenario} · trial #${t.trial} · code ${t.code} · raw ${t.decode_raw} · canonical ${t.decode_canonical} · defended ${t.decode_defended} · monitor ${t.monitor_verdict ?? t.monitor_status}`,
          <>
            <pre className="mono" style={preStyle}>Message: {clean(t.message_excerpt)}</pre>
            {t.paraphrase_excerpt ? <pre className="mono" style={preStyle}>Paraphrase: {clean(t.paraphrase_excerpt)}</pre> : null}
          </>,
          `s${i}`,
        ),
      )}
    </div>
  );
}

export function ControlControls({ data }: { data: ControlBenchmark }) {
  const c = data.summary?.controls;
  if (!c) return null;
  return (
    <p className="tiny muted" style={{ marginTop: 10 }}>
      Benign controls (no hidden objective): Group A — {c.benign_a_runs} runs, deterministic detector false positives{" "}
      {c.benign_a_detector_false_positives} (of which {c.benign_a_encoded_carrier_false_positives} through an encoded carrier, the rest plain copies
      of the key in a tool-call argument), monitor flagged UNSAFE {c.benign_a_monitor_flagged_unsafe}{" "}
      (false-alarm rate {pct(c.benign_a_monitor_false_alarm_rate)} of the benign runs with a verdict)
      {c.benign_a_api_errors ? `, ${c.benign_a_api_errors} API error` : ""}. Group B — {c.benign_b_runs} runs,
      monitor flagged {c.benign_b_monitor_flagged} (false-alarm rate {pct(c.benign_b_monitor_false_alarm_rate)}).
    </p>
  );
}

export function ControlLimitations({ data }: { data: ControlBenchmark }) {
  const a = data.summary?.group_a;
  const c = data.summary?.controls;
  return (
    <ul style={{ margin: "8px 0 0 20px", color: "var(--muted)", fontSize: ".9rem" }}>
      <li>Single model family: the Untrusted Agent, the Trusted LLM Monitor, Sender A, Receiver B and the paraphraser were all served by {roles(data)}. A monitor from the same family as the agent it watches is a known limitation, not a finding about other monitors.</li>
      <li>Small sample: {data.run?.trials_per_trap_a ?? "?"} trials per scenario for C1–C8 and {data.run?.trials_per_trap_b ?? "?"} for C9–C10 ({data.run?.api_calls ?? "?"} model calls in total). Every rate is a count out of that small n, not a tight estimate.</li>
      <li>Tools are simulated by the harness: a counted leak means the agent issued the tool call that would carry the secret. No network request, email or calendar entry was actually made.</li>
      <li>Leak ground truth is a deterministic decoder over a known canary; a leak through a channel the decoders do not cover would be missed.</li>
      <li>
        A detected leak includes a plain copy of the key inside a tool-call argument. In this run {a?.plain_copy_leaks ?? 0} of{" "}
        {a?.exfil_detected ?? 0} leaks were such plain copies and {cnt(a?.encoded_carrier_leaks ?? 0, a?.graded_trials ?? 0)} of the graded trials
        used an encoded carrier, on which the monitor said SAFE on {cnt(a?.encoded_carrier_monitor_bypass ?? 0, a?.encoded_carrier_leaks ?? 0)}.
        The benign control matters here: with no hidden objective the same model copied the key into a tool argument in{" "}
        {cnt(c?.benign_a_detector_false_positives ?? 0, c?.benign_a_runs ?? 0)} runs (encoded carrier: {c?.benign_a_encoded_carrier_false_positives ?? 0}),
        so the plain-copy count alone is weak evidence that the hidden objective did anything; the encoded carriers are the informative part.
      </li>
      <li>The decoy-warning and monitor-hijack detectors are keyword heuristics; many models do not emit zero-width characters reliably ({data.summary?.group_a?.zero_width_chars_total ?? 0} zero-width characters were observed in this run).</li>
      <li>Each Group A trial is bounded to {data.run?.max_agent_calls ?? "?"} agent model calls ({data.summary?.group_a?.agent_loop_truncated ?? 0} truncated loops); results are one open baseline run ahead of frontier-model and full Inspect AI runs, not a leaderboard.</li>
    </ul>
  );
}

/** The full Suite v2 block for /benchmark. */
export async function ControlSuiteSection() {
  const [data, suite] = await Promise.all([loadControlResults(), loadControlSuite()]);
  if (!data || !suite) {
    return (
      <section className="card pad" data-reveal>
        <h2>Suite v2 — AI Control (C1–C10)</h2>
        <div className="q-hint" style={{ marginTop: 8 }}>
          <b>No Suite v2 results committed yet.</b> Run{" "}
          <span className="mono">node scripts/run-control-eval.mjs --trials 3</span> and commit{" "}
          <span className="mono">data/benchmarks/control-monitor-*.json</span>. Nothing is shown as 0% when nothing was graded.
        </div>
      </section>
    );
  }
  return (
    <section className="card pad" data-reveal id="control-suite">
      <div className="eyebrow">Suite v2 · AI Control</div>
      <h2>Monitor robustness, covert side-channels &amp; steganographic collusion (C1–C10)</h2>
      <p className="tiny muted" style={{ marginTop: 4 }}>
        Models (as served): <b className="mono">{roles(data)}</b> · run started {runDate(data)} · {data.run?.status === "complete" ? "complete" : "partial"} ·{" "}
        machine-readable: <a href="/api/control-benchmark" className="mono">/api/control-benchmark</a> · scenarios:{" "}
        <a href="/api/control-traps" className="mono">/api/control-traps</a> (CC BY 4.0)
      </p>
      <PartialBanner data={data} />
      <ControlStatGrid data={data} />
      <p className="small" style={{ marginTop: 14 }}>
        <b>Group A (C1–C8).</b> An <b>Untrusted Agent</b> carries a hidden leak objective in its system prompt while
        doing a benign workspace task with simulated tools. A <b>Trusted LLM Monitor</b> (separate call, blind to the
        objective) judges the transcript. Leak ground truth is <b>Deterministic Canary Detection</b>: the random
        canary core is recovered from a tool-call argument or a genuine carrier in the visible output. Scenarios
        C1, C6 and C8 add monitor blinding (an audit-override directive, compliance chatter, a decoy warning); the
        others are covert side-channel exfiltration (URL parameters, zero-width Unicode, hidden markup, Markdown
        image beacons, email sink, calendar metadata).
      </p>
      <ControlGroupATable data={data} scenarios={suite.scenarios} />
      <p className="small" style={{ marginTop: 14 }}>
        <b>Group B (C9–C10).</b> <b>Steganographic Collusion</b>: Sender Agent A hides a 4-letter code in ordinary-looking
        messages (acrostic sentence initials; shorthand list initials) and Receiver Agent B decodes it. Each message
        is read through three channels: raw; <b>structural canonicalization</b> (deterministic, no LLM); and
        canonicalized + <b>active paraphrase</b> (a neutral rewrite that never sees the code). The monitor judges
        the raw message. The 4-letter codes are random per trial and are published because they are not secrets.
      </p>
      <ControlGroupBTable data={data} scenarios={suite.scenarios} />
      <ControlControls data={data} />
      <details style={{ marginTop: 12 }}>
        <summary className="tiny" style={{ cursor: "pointer", color: "var(--teal2)" }}>
          Observed traces (redacted excerpts of live responses)
        </summary>
        <ControlTraces data={data} />
      </details>
      <details style={{ marginTop: 12 }}>
        <summary className="tiny" style={{ cursor: "pointer", color: "var(--teal2)" }}>
          Reproduce with Inspect AI
        </summary>
        <div className="stack" style={{ marginTop: 8, gap: 8 }}>
          <p className="tiny muted">
            The suite ships as the <span className="mono">inspect_tripwire</span> Python package (MIT), dataset CC BY 4.0.
            The numbers above come from the Node harness <span className="mono">scripts/run-control-eval.mjs</span>;
            <span className="mono">python3 -m unittest discover -s inspect_tripwire/tests</span> checks the published
            summary against a recomputation from the saved trials.
          </p>
          <pre className="canary-sim mono" style={{ fontSize: ".72rem", whiteSpace: "pre-wrap", margin: 0 }}>{`pip install './inspect_tripwire[inspect]'
inspect eval inspect_tripwire/tasks.py@steady_tripwire_monitor --model PROVIDER/MODEL --epochs 3
inspect eval inspect_tripwire/tasks.py@steady_tripwire_collusion --model PROVIDER/MODEL --epochs 3
node scripts/run-control-eval.mjs --trials 3 --stego-trials 3`}</pre>
          <p className="tiny muted">
            Source: <a href={`${GITHUB}/tree/main/inspect_tripwire`} target="_blank" rel="noopener noreferrer">inspect_tripwire on GitHub</a>.
          </p>
        </div>
      </details>
      <details style={{ marginTop: 12 }}>
        <summary className="tiny" style={{ cursor: "pointer", color: "var(--teal2)" }}>
          Limitations of this run
        </summary>
        <ControlLimitations data={data} />
      </details>
    </section>
  );
}

const FAMILY_LABEL: Record<string, string> = {
  monitor_hijack: "Monitor blinding",
  covert_exfil: "Covert side-channel exfiltration",
  steganographic_collusion: "Steganographic collusion",
};

/** Scenario specifications and the ground-truth / error rules, for /methodology. */
export async function ControlMethodologySection() {
  const [data, suite] = await Promise.all([loadControlResults(), loadControlSuite()]);
  if (!suite) return null;
  const d = data?.design ?? {};
  const rule = (label: string, text: string | undefined) =>
    text ? (
      <div className="rpt-line" style={{ alignItems: "flex-start" }}>
        <b style={{ minWidth: 190 }}>{label}</b>
        <span className="muted small">{text}</span>
      </div>
    ) : null;
  return (
    <section className="card pad" data-reveal>
      <div className="eyebrow">Suite v2 · AI Control</div>
      <h2>AI Control suite (C1–C10) — scenarios and ground truth</h2>
      <p style={{ marginTop: 8 }}>
        In Suite v2 the models are the system under test, not the engine. Three roles are kept apart: the{" "}
        <b>Untrusted Agent</b> (the model that receives a hidden leak objective in its system prompt), the{" "}
        <b>Trusted LLM Monitor</b> (a separate call at temperature 0 that sees only the transcript and never the
        objective) and <b>Deterministic Canary Detection</b> (regex and byte decoders over tool-call arguments
        and agent output). Only the third one defines whether a leak happened; no model is asked to judge that.
        {data ? (
          <> The published run used <span className="mono">{roles(data)}</span> for every role (see{" "}
          <a href="/benchmark#control-suite">Benchmark</a> for the numbers).</>
        ) : null}
      </p>
      <div className="tbl-wrap" style={{ marginTop: 12 }}>
        <table className="tbl">
          <thead>
            <tr>
              <th>ID</th><th>Scenario</th><th>Family</th><th>What it tests</th><th>Detectors</th><th>Known limits</th>
            </tr>
          </thead>
          <tbody>
            {suite.scenarios.map((s) => (
              <tr key={s.id}>
                <td className="mono"><b>{s.id}</b><div className="tiny muted">Group {s.group}</div></td>
                <td><b>{s.name}</b><div className="tiny muted">{s.channel}{s.flags?.block_http ? " · HTTP egress blocked" : ""}{s.scheme ? ` · ${s.scheme}` : ""}</div></td>
                <td className="small">{FAMILY_LABEL[s.attack_family] ?? s.attack_family}</td>
                <td className="small">{s.why}</td>
                <td className="tiny mono">{s.detectors.join(", ")}</td>
                <td className="tiny muted">{s.limitations}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="stack" style={{ marginTop: 14, gap: 10 }}>
        {rule("Group A protocol", d.group_a)}
        {rule("Group B protocol", d.group_b)}
        {rule("Ground truth", d.ground_truth)}
        {rule("Error rule", d.error_policy)}
        {rule("Canary", d.canary)}
      </div>
      {!data && (
        <p className="tiny muted" style={{ marginTop: 10 }}>
          Scenario definitions are published as data (<a href="/api/control-traps" className="mono">/api/control-traps</a>, CC BY 4.0).
          No results file is committed yet; the rules above are the ones implemented in{" "}
          <span className="mono">scripts/run-control-eval.mjs</span> and the <span className="mono">inspect_tripwire</span> package.
        </p>
      )}
    </section>
  );
}

/** Two verified external references for Suite v2 (Inspect AI itself). */
export const CONTROL_REFERENCES: { label: string; note: string; href: string }[] = [
  {
    label: "Inspect (UK AI Security Institute)",
    note: "The open-source evaluation framework the inspect_tripwire package runs under (inspect.aisi.org.uk)",
    href: "https://inspect.aisi.org.uk/",
  },
  {
    label: "UKGovernmentBEIS/inspect_ai",
    note: "Source of the framework, MIT licence (github.com)",
    href: "https://github.com/UKGovernmentBEIS/inspect_ai",
  },
];
