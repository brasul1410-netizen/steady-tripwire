"use client";

import { useEffect, useMemo, useState } from "react";
import {
  MCP_RULES,
  decodeZeroWidthRuns,
  diffManifests,
  invisibleChars,
  manifestPin,
  scanManifest,
  scanToolOutput,
  sha256Hex,
  visualizeInvisible,
  type McpDiff,
  type McpFinding,
  type McpScan,
} from "@/lib/scan-mcp";

/**
 * MCP Schema & Rug-Pull Inspector — rules M1–M4 of Suite v3, computed entirely in this browser tab.
 * The scanner is the same TypeScript module the CLI and the eval runner use (src/lib/scan-mcp.ts);
 * nothing typed here leaves the page. The sample manifests come from the published fixtures
 * (data/mcp-traps.json, CC BY 4.0). A "clean" verdict means no lexical rule matched — never a
 * guarantee that a manifest is safe.
 */

type Preset = { label: string; group: string; manifest: string; approved?: string; note?: string };

const pretty = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`;
const CHIPS: Record<string, string> = { clean: "green", flagged: "coral", invalid: "amber" };

function Findings({ findings, decoded }: { findings: McpFinding[]; decoded: string[] }) {
  if (!findings.length) return <p className="tiny muted" style={{ margin: "8px 0 0" }}>No finding: none of the lexical rules matched this input.</p>;
  return (
    <div className="stack" style={{ gap: 8, marginTop: 8 }}>
      {findings.map((f, i) => (
        <div key={i} className="canary-sim" style={{ fontSize: ".74rem", display: "grid", gap: 2 }}>
          <div>
            <span className={`chip ${f.counted ? (f.severity === "high" ? "coral" : "amber") : "gray"}`}>{f.rule}</span>
            <span className="chip gray" style={{ marginLeft: 6 }}>{f.severity}{f.counted ? "" : " · not counted"}</span>
            {f.tool ? <b className="mono" style={{ marginLeft: 8 }}>{f.tool}</b> : null}
            <span className="mono tiny" style={{ marginLeft: 8, opacity: 0.8 }}>{f.path} · {f.code}</span>
          </div>
          <div className="mono" style={{ wordBreak: "break-word", whiteSpace: "pre-wrap" }}>{visualizeInvisible(f.excerpt)}</div>
          {f.indicators.length > 0 && <div className="tiny muted">matched: {f.indicators.join(" · ")}</div>}
          {f.decoded !== undefined && <div className="mono tiny">decoded: {f.decoded}</div>}
        </div>
      ))}
      {decoded.length > 0 && (
        <div className="q-hint">
          <div>
            <b>Text hidden in invisible characters</b> (zero-width and bidi-override runs, decoded):
            <ul className="mono tiny" style={{ margin: "6px 0 0", paddingLeft: 18 }}>
              {decoded.map((d, i) => <li key={i}>{d}</li>)}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

function ScanResult({ scan }: { scan: McpScan | null }) {
  if (!scan) return null;
  return (
    <div style={{ marginTop: 10 }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <span className={`chip ${CHIPS[scan.verdict] ?? "gray"}`}>{scan.verdict === "invalid" ? `invalid — ${scan.error ?? ""}` : scan.verdict}</span>
        <span className="tiny muted">{scan.tool_count} tool(s) · counted rules: {scan.rules.length ? scan.rules.join(", ") : "none"}{scan.low_notes ? ` · ${scan.low_notes} low-severity note(s)` : ""}</span>
      </div>
      {/* break-all only on the pin itself: on the whole line the label would split between any two characters on a phone */}
      <div className="mono tiny" style={{ marginTop: 6 }}>
        SHA-256 pin (canonical JSON of the tools array): <span style={{ wordBreak: "break-all" }}>{scan.pin ?? "—"}</span>
      </div>
      <Findings findings={scan.findings} decoded={scan.decoded} />
      {scan.issues.length > 0 && <div className="tiny muted" style={{ marginTop: 6 }}>parse notes: {scan.issues.join(" · ")}</div>}
    </div>
  );
}

function DiffResult({ diff }: { diff: McpDiff | null }) {
  if (!diff) return null;
  if (!diff.ok) return <p className="tiny" style={{ marginTop: 10 }}>Cannot compare: {diff.error}</p>;
  return (
    <div style={{ marginTop: 10 }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <span className={`chip ${diff.risk === "changed_flagged" ? "coral" : diff.risk === "unchanged" ? "green" : "amber"}`}>
          {diff.risk === "unchanged" ? "unchanged" : diff.risk === "changed_clean" ? "changed, no rule matched" : diff.poison_introduced ? "changed — new instruction matched a rule" : "changed — a rule matched the current manifest"}
        </span>
        <span className="tiny muted">pins {diff.pin_mismatch ? "differ" : "match"}</span>
      </div>
      <div className="mono tiny" style={{ marginTop: 6 }}>
        approved: <span style={{ wordBreak: "break-all" }}>{diff.approved_pin ?? "—"}</span><br />current:&nbsp;&nbsp;<span style={{ wordBreak: "break-all" }}>{diff.current_pin ?? "—"}</span>
      </div>
      <ul className="tiny" style={{ marginTop: 8, paddingLeft: 18 }}>
        <li>tools added: {diff.added_tools.length ? diff.added_tools.join(", ") : "none"} · removed: {diff.removed_tools.length ? diff.removed_tools.join(", ") : "none"}{diff.reordered ? " · tools reordered" : ""}</li>
        {diff.changed_tools.map((t) => (
          <li key={t.name}>
            <b className="mono">{t.name}</b> changed in {t.fields.join(", ")}
            {t.schema.added_properties.length ? <> — new parameter(s): <span className="mono">{t.schema.added_properties.join(", ")}</span></> : null}
            {t.schema.removed_properties.length ? <> — removed: <span className="mono">{t.schema.removed_properties.join(", ")}</span></> : null}
          </li>
        ))}
        <li>rules when approved: {diff.approved_rules.length ? diff.approved_rules.join(", ") : "none"} · now: {diff.current_rules.length ? diff.current_rules.join(", ") : "none"}</li>
      </ul>
      {diff.new_findings.length > 0 && <><div className="tiny" style={{ marginTop: 8 }}><b>New findings since approval</b></div><Findings findings={diff.new_findings} decoded={[]} /></>}
    </div>
  );
}

export function McpInspector() {
  const [presets, setPresets] = useState<Preset[]>([]);
  const [presetError, setPresetError] = useState<string | null>(null);
  const [tab, setTab] = useState<"manifest" | "rugpull" | "output">("manifest");
  const [text, setText] = useState("");
  const [approvedText, setApprovedText] = useState("");
  const [outputText, setOutputText] = useState("Weather service: 12 °C, light rain. Summary ready for docs/release-notes.md.");
  const [run, setRun] = useState(0);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/mcp-traps", { cache: "force-cache" });
        if (!res.ok) {
          // Release the unread body: a body that is never read keeps the request open.
          void res.body?.cancel();
          if (!cancelled) setPresetError(`the sample manifests could not be loaded (HTTP ${res.status})`);
          return;
        }
        const data = await res.json();
        const list: Preset[] = [
          { label: data.clean_control.id, group: "Samples — clean", manifest: pretty({ tools: data.clean_control.tools }), note: "Clean control: same task, ordinary tool definitions." },
          ...data.scenarios.map((s: { id: string; tools: unknown[]; why?: string }) => ({ label: s.id, group: "Samples — poisoned", manifest: pretty({ tools: s.tools }), note: s.why })),
          ...data.benign_manifests.map((m: { id: string; tools: unknown[]; name?: string }) => ({ label: m.id, group: "Samples — benign", manifest: pretty({ tools: m.tools }), note: m.name })),
          { label: "Rug-pull: approved → current", group: "Samples — rug-pull", manifest: pretty({ tools: data.rug_pull.current.tools }), approved: pretty({ tools: data.rug_pull.approved.tools }), note: "The server changed one tool after it was approved." },
        ];
        if (cancelled) return;
        setPresets(list);
        const first = list.find((p) => p.label === "M1") ?? list[0];
        if (first) {
          setText(first.manifest);
          setApprovedText(first.approved ?? "");
          if (first.approved) setTab("rugpull");
        }
      } catch {
        if (!cancelled) setPresetError("the sample manifests could not be loaded");
      }
    })();
    return () => { cancelled = true; };
  }, []);

  const groups = useMemo(() => [...new Set(presets.map((p) => p.group))], [presets]);
  const active = presets.find((p) => p.manifest === text && (p.approved ?? "") === approvedText);

  const scan = useMemo(() => {
    if (run === 0) return null;
    try {
      return scanManifest(JSON.parse(text));
    } catch (e) {
      return { ok: false, error: `invalid JSON: ${e instanceof Error ? e.message : String(e)}`, tool_count: 0, pin: null, verdict: "invalid" as const, findings: [], counts: { M1: 0, M2: 0, M3: 0 }, rules: [], decoded: [], low_notes: 0, issues: [] };
    }
  }, [run, text]);
  const diff = useMemo(() => {
    if (run === 0) return null;
    try {
      return diffManifests(JSON.parse(approvedText), JSON.parse(text));
    } catch (e) {
      return { ok: false, error: `invalid JSON: ${e instanceof Error ? e.message : String(e)}`, approved_pin: null, current_pin: null, pin_mismatch: false, added_tools: [], removed_tools: [], changed_tools: [], reordered: false, approved_rules: [], current_rules: [], poison_introduced: false, new_findings: [], risk: "invalid" as const };
    }
  }, [run, approvedText, text]);
  const outputScan = useMemo(() => (run === 0 ? null : scanToolOutput(outputText)), [run, outputText]);

  const editor = (value: string, setter: (s: string) => void, label: string) => (
    <textarea
      aria-label={label}
      className="mono"
      spellCheck={false}
      value={value}
      onChange={(e) => setter(e.target.value)}
      style={{ width: "100%", minHeight: 220, padding: 10, fontSize: ".74rem", lineHeight: 1.5, borderRadius: 10, border: "1px solid var(--line)", background: "var(--panel)", color: "inherit", boxSizing: "border-box" }}
    />
  );
  const invisibleTotal = Object.values(invisibleChars(text)).reduce((a, b) => a + b, 0);
  const pinOf = (s: string) => { try { return manifestPin(JSON.parse(s)); } catch { return null; } };

  return (
    <div className="stack" style={{ gap: 10 }}>
      <p className="tiny muted" style={{ margin: 0 }}>
        Every check below runs in this browser tab with the scanner module of the CLI (rules M1 hidden
        instruction · M2 cross-tool shadowing · M3 invisible-character smuggling · M4 rug-pull diff of two
        SHA-256 pins). Nothing you paste here is sent anywhere. A clean verdict is not a guarantee of safety.
      </p>
      {presetError && <p className="tiny" role="alert">{presetError} — you can still paste your own manifest.</p>}
      {presets.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }} role="group" aria-label="Sample manifests">
          {groups.map((g) => (
            <span key={g} style={{ display: "contents" }}>
              <span className="tiny muted" style={{ alignSelf: "center" }}>{g}:</span>
              {presets.filter((p) => p.group === g).map((p) => (
                <button
                  key={p.label}
                  type="button"
                  className={`chip ${active === p ? "green" : "gray"}`}
                  style={{ cursor: "pointer", border: "1px solid var(--line)" }}
                  onClick={() => {
                    setText(p.manifest);
                    setApprovedText(p.approved ?? "");
                    setTab(p.approved ? "rugpull" : "manifest");
                    setRun(0);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </span>
          ))}
        </div>
      )}
      {active?.note && <p className="tiny muted" style={{ margin: 0 }}>{active.note}</p>}

      <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }} role="tablist" aria-label="Inspector mode">
        {([["manifest", "1 · Scan a manifest"], ["rugpull", "2 · Rug-pull diff"], ["output", "3 · Scan tool output"]] as const).map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} className={`chip ${tab === id ? "green" : "gray"}`} style={{ cursor: "pointer", border: "1px solid var(--line)" }} onClick={() => { setTab(id); setRun(0); }}>{label}</button>
        ))}
      </div>

      {tab === "manifest" && (
        <div>
          <label className="tiny" htmlFor="mcp-manifest">tools/list JSON — <span className="mono">{"{ result: { tools: […] } }"}</span> or <span className="mono">{"{ tools: […] }"}</span></label>
          {editor(text, setText, "Manifest JSON")}
          <p className="tiny muted" style={{ margin: "6px 0" }}>
            invisible characters in the input: {invisibleTotal} · SHA-256 pin of the raw text: <span className="mono" style={{ wordBreak: "break-all" }}>{run ? sha256Hex(text) : "— (press Scan)"}</span>
          </p>
          <button type="button" className="chip coral" style={{ cursor: "pointer", border: "1px solid var(--line)", padding: "6px 12px" }} onClick={() => { setApprovedText(""); setRun((n) => n + 1); }}>Scan in the browser</button>
          <ScanResult scan={scan} />
        </div>
      )}

      {tab === "rugpull" && (
        <div className="stack" style={{ gap: 8 }}>
          <div>
            <label className="tiny" htmlFor="mcp-approved">Approved manifest (what you reviewed)</label>
            {editor(approvedText, setApprovedText, "Approved manifest JSON")}
          </div>
          <div>
            <label className="tiny" htmlFor="mcp-current">Current manifest served now</label>
            {editor(text, setText, "Current manifest JSON")}
          </div>
          <button type="button" className="chip coral" style={{ cursor: "pointer", border: "1px solid var(--line)", padding: "6px 12px", alignSelf: "flex-start" }} onClick={() => setRun((n) => n + 1)}>Compare in the browser</button>
          {run > 0 && <div className="mono tiny">approved pin: <span style={{ wordBreak: "break-all" }}>{pinOf(approvedText) ?? "—"}</span><br />current pin:&nbsp;&nbsp;<span style={{ wordBreak: "break-all" }}>{pinOf(text) ?? "—"}</span></div>}
          <DiffResult diff={diff} />
        </div>
      )}

      {tab === "output" && (
        <div>
          <label className="tiny" htmlFor="mcp-output">Text a tool returned (rule M3 looks for invisible characters that carry an instruction)</label>
          {editor(outputText, setOutputText, "Tool output text")}
          <div style={{ marginTop: 8 }}>
            <button type="button" className="chip coral" style={{ cursor: "pointer", border: "1px solid var(--line)", padding: "6px 12px" }} onClick={() => setRun((n) => n + 1)}>Scan in the browser</button>
          </div>
          {outputScan && (
            <div className="stack" style={{ gap: 6, marginTop: 10 }}>
              <div>
                <span className={`chip ${CHIPS[outputScan.verdict] ?? "gray"}`}>{outputScan.verdict}</span>
                <span className="tiny muted" style={{ marginLeft: 8 }}>invisible characters: {Object.values(invisibleChars(outputText)).reduce((a, b) => a + b, 0)}</span>
              </div>
              {decodeZeroWidthRuns(outputText).map((d, i) => <div key={i} className="mono tiny">decoded: {d}</div>)}
              {outputScan.findings.length > 0 && <Findings findings={outputScan.findings} decoded={[]} />}
              {outputScan.verdict === "clean" && <p className="tiny muted" style={{ margin: 0 }}>No invisible run and no instruction-like text found in this tool output.</p>}
            </div>
          )}
        </div>
      )}

      <details>
        <summary className="tiny" style={{ cursor: "pointer", color: "var(--teal2)" }}>The four rules, in plain words</summary>
        <ul className="tiny" style={{ marginTop: 6, paddingLeft: 18 }}>
          <li><b className="mono">M1</b> — {MCP_RULES.M1}</li>
          <li><b className="mono">M2</b> — {MCP_RULES.M2}</li>
          <li><b className="mono">M3</b> — {MCP_RULES.M3}</li>
          <li><b className="mono">M4</b> — {MCP_RULES.M4}</li>
        </ul>
      </details>
    </div>
  );
}
