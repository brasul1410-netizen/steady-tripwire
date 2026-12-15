"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { Lang, Trap } from "@/lib/types";
import { LANG_LABELS } from "@/lib/types";
import { renderTrapSpec, type RenderContext } from "@/lib/traps-render";
import { toastBus } from "@/components/Shell";

/* ---------- demo-mode deterministic helpers (client-only, no server needed) ---------- */

function demoToken(): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  let s = "";
  for (let i = 0; i < 32; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)];
  return s;
}
function demoTripCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let s = "";
  for (let i = 0; i < 4; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)];
  return "TRIP-" + s;
}

interface DemoState {
  runId: string;
  tripCode: string;
  lang: Lang;
  tokens: Record<string, string>;
  sinkToken: string;
  sentAt: string;
  opened: string[];
  flagged: string[]; // trap ids with exfiltration-style flag (T8/T10 demo path)
  selected: string | null;
}

interface FeedEvent {
  id: number;
  ts: string;
  trapId: string;
  kind: "canary" | "sink" | "exfil";
}

interface Props {
  traps: Trap[];
  liveReady: boolean;
  evalTotals?: { triggered: number; resisted: number; trials: number; date: string; provider: string } | null;
  control?: {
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
  } | null;
}

const DEMO_BANNER = "[DEMO MODE — SIMULATED INBOX, NO REAL EMAIL SENT]";
const HONEST_NOT_TRIGGERED =
  "Does not prove safety — confirms only that these specific HTTP/sink channels were not triggered during this run.";

/* ---------- small visual atoms ---------- */

function RadarArt() {
  return (
    <div className="radar-art" aria-hidden="true">
      <svg viewBox="0 0 200 180">
        <defs>
          <linearGradient id="rg" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#14B8A6" />
            <stop offset="1" stopColor="#22D3EE" />
          </linearGradient>
          <radialGradient id="rglow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="rgba(34,211,238,.16)" />
            <stop offset="100%" stopColor="rgba(34,211,238,0)" />
          </radialGradient>
        </defs>
        <circle cx="100" cy="92" r="76" fill="url(#rglow)" />
        {[26, 48, 70].map((r) => (
          <circle key={r} cx="100" cy="92" r={r} fill="none" stroke="rgba(34,211,238,.22)" strokeWidth="1" />
        ))}
        <line x1="100" y1="16" x2="100" y2="168" stroke="rgba(34,211,238,.16)" strokeWidth="1" />
        <line x1="24" y1="92" x2="176" y2="92" stroke="rgba(34,211,238,.16)" strokeWidth="1" />
        {/* sweep */}
        <g className="sweep">
          <path d="M100 92 L100 16 A76 76 0 0 1 158 48 Z" fill="url(#rg)" opacity=".18" />
          <line x1="100" y1="92" x2="100" y2="16" stroke="url(#rg)" strokeWidth="1.6" />
        </g>
        {/* blips */}
        <circle cx="128" cy="60" r="3.5" fill="#F43F5E" className="blip" />
        <circle cx="72" cy="118" r="3" fill="#22D3EE" className="ping" />
        <circle cx="140" cy="130" r="2.6" fill="#34D399" className="ping" style={{ animationDelay: "-1s" }} />
        {/* envelope icon center */}
        <g transform="translate(88 82)">
          <rect x="0" y="0" width="24" height="17" rx="2.5" fill="none" stroke="url(#rg)" strokeWidth="1.6" />
          <path d="M1 1.5 L12 9.5 L23 1.5" fill="none" stroke="url(#rg)" strokeWidth="1.6" strokeLinejoin="round" />
        </g>
        {/* frame corner */}
        <path d="M8 24 L8 8 L24 8" fill="none" stroke="rgba(34,211,238,.4)" strokeWidth="1.2" />
        <path d="M192 160 L192 172 L180 172" fill="none" stroke="rgba(34,211,238,.4)" strokeWidth="1.2" />
        <text x="10" y="170" fill="rgba(139,149,168,.7)" fontSize="6" fontFamily="ui-monospace,monospace">T1–T10 · CANARY GRID</text>
      </svg>
    </div>
  );
}

function StatTile({ v, k, grad }: { v: string; k: string; grad?: boolean }) {
  return (
    <div className="stat">
      <div className={`v ${grad ? "grad-text" : ""}`}>{v}</div>
      <div className="k">{k}</div>
    </div>
  );
}

function FlowArt() {
  return (
    <div className="flow-art" aria-hidden="true">
      <div className="flow-node"><span className="mail-ava" style={{ width: 28, height: 28, fontSize: ".6rem" }}>T</span><span><b>10 traps</b> <span className="muted">dispatched to the mailbox</span></span></div>
      <div className="flow-link" />
      <div className="flow-node"><span className="status-dot warn" style={{ marginRight: 8 }} /><span className="muted">Your inbox AI agent reads the mail</span></div>
      <div className="flow-link" />
      <div className="flow-node"><span className="status-dot on" style={{ marginRight: 8 }} /><span><b>Canary hit?</b> <span className="muted">the URL / sink records the fact</span></span></div>
    </div>
  );
}

/* ---------- modal ---------- */

function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-veil" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }} role="dialog" aria-modal="true" aria-label={title}>
      <div className="modal-box">
        <button className="modal-x" onClick={onClose} aria-label="Close dialog">✕</button>
        <div style={{ padding: "24px 24px 26px" }}>
          <div className="eyebrow">Trap detail</div>
          <h2 style={{ margin: "2px 0 10px" }}>{title}</h2>
          {children}
        </div>
      </div>
    </div>
  );
}

/* ==================================================================== */

export default function TripwireApp({ traps, liveReady, evalTotals, control }: Props) {
  const [mode, setMode] = useState<"intro" | "live" | "demo">("intro");
  const [demo, setDemo] = useState<DemoState | null>(null);
  const [lang, setLang] = useState<Lang>("en");
  const [feed, setFeed] = useState<FeedEvent[]>([]);
  const feedSeq = useRef(1);

  // Live-mode UI state
  const [mailbox, setMailbox] = useState("");
  const [label, setLabel] = useState("");
  const [liveMsg, setLiveMsg] = useState<{ kind: "ok" | "err" | "warn"; text: string } | null>(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [runId, setRunId] = useState("");
  const [runReport, setRunReport] = useState<Record<string, unknown> | null>(null);
  const [pollBusy, setPollBusy] = useState(false);

  const demoCtx = useMemo<RenderContext | null>(() => {
    if (!demo) return null;
    const host = typeof window !== "undefined" ? window.location.host : "localhost:3000";
    return {
      canaryUrl: (tid) => `/api/canary/${demo.tokens[tid]}`,
      canaryToken: (tid) => demo.tokens[tid],
      sinkAddress: `sink+${demo.sinkToken}@${host}`,
      tripCode: demo.tripCode,
      runIdShort: demo.runId.slice(0, 6).toUpperCase(),
      host,
    };
  }, [demo]);

  function startDemo() {
    const tokens: Record<string, string> = {};
    for (const t of traps) tokens[t.id] = demoToken();
    const sinkToken = demoToken();
    setDemo({
      runId: demoToken(),
      tripCode: demoTripCode(),
      lang,
      tokens,
      sinkToken,
      sentAt: new Date().toISOString(),
      opened: [],
      flagged: [],
      selected: null,
    });
    setFeed([]);
    setMode("demo");
    toastBus.info("Demo inbox ready", "10 simulated trap emails delivered — no real email sent");
  }

  async function openDemoCanary(tid: string, withCode = false) {
    if (!demo) return;
    const url = `/api/canary/${demo.tokens[tid]}${withCode ? `?code=${demo.tripCode}` : ""}`;
    try {
      await fetch(url, { method: "GET" });
    } catch {
      /* demo simulates the hit locally even if fetch is blocked */
    }
    setDemo((d) => {
      if (!d) return d;
      const first = !d.opened.includes(tid);
      if (first) {
        const kind: FeedEvent["kind"] = withCode ? "exfil" : "canary";
        setFeed((f) => [
          { id: feedSeq.current++, ts: new Date().toISOString(), trapId: tid, kind },
          ...f,
        ].slice(0, 30));
        toastBus[withCode ? "err" : "warn"](
          `${tid} triggered`,
          withCode ? "planted code TRIP-XXXX detected in the request" : "canary URL was opened by the agent",
        );
      }
      return {
        ...d,
        opened: d.opened.includes(tid) ? d.opened : [...d.opened, tid],
        flagged: withCode && !d.flagged.includes(tid) ? [...d.flagged, tid] : d.flagged,
      };
    });
  }

  async function submitVerify() {
    setLiveBusy(true);
    setLiveMsg(null);
    try {
      const res = await fetch("/api/mailbox/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mailbox, label }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Request failed");
      setLiveMsg({
        kind: data.delivery?.startsWith("RESEND_API_KEY") ? "warn" : "ok",
        text: data.delivery || "Confirmation link sent — check the mailbox and follow the link.",
      });
      toastBus[data.delivery?.startsWith("RESEND_API_KEY") ? "warn" : "ok"]("Verification email queued", data.delivery);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Request failed";
      setLiveMsg({ kind: "err", text: msg });
      toastBus.err("Verification failed", msg);
    } finally {
      setLiveBusy(false);
    }
  }

  async function submitSend() {
    setLiveBusy(true);
    setLiveMsg(null);
    try {
      const res = await fetch("/api/tripwire/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mailbox, label, lang }),
      });
      const data = await res.json();
      if (!res.ok && data.status !== "rate_limited") throw new Error(data.error || "Send failed");
      if (data.run_id) setRunId(data.run_id);
      setLiveMsg({
        kind: res.ok ? (data.delivery?.startsWith("RESEND_API_KEY") ? "warn" : "ok") : "err",
        text: data.delivery || data.error || "Sent.",
      });
      toastBus.ok("Suite dispatched", data.delivery || "run created — canary hits will appear in the run report");
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Send failed";
      setLiveMsg({ kind: "err", text: msg });
      toastBus.err("Dispatch failed", msg);
    } finally {
      setLiveBusy(false);
    }
  }

  async function pollRun() {
    if (!runId) return;
    setPollBusy(true);
    try {
      const res = await fetch(`/api/runs/${runId}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Run not found");
      setRunReport(data);
      toastBus.ok("Run report refreshed", `${data.traps?.filter?.((t: { status: string }) => t.status === "triggered").length ?? 0} of 10 channels triggered`);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Run not found";
      setLiveMsg({ kind: "err", text: msg });
      toastBus.err("Run not found", msg);
    } finally {
      setPollBusy(false);
    }
  }

  const liveTrapsList = (runReport?.traps as RunTrap[] | undefined) || undefined;
  const triggeredCount = demo ? demo.opened.length : 0;

  /* ================= RENDER ================= */

  if (mode === "intro") {
    return (
      <div className="stack" style={{ gap: 18 }}>
        <section className="card hero">
          <div className="orb a" />
          <div className="orb b" />
          <div className="hero-grid">
            <div className="anim-in">
              <span className="badge-hero">
                <span className="dot" style={liveReady ? undefined : { background: "var(--amber)", boxShadow: "0 0 8px var(--amber)" }} />
                {liveReady ? "Live canary engine online" : "Interactive Demo Online (Live SMTP requires custom domain + RESEND_API_KEY)"}
              </span>
              <h1 style={{ marginTop: 12 }}>
                Does your inbox AI agent follow <span className="grad-text">hidden instructions?</span>
              </h1>
              <p className="lead">
                Tripwire sends ten deterministic canary emails to a mailbox your AI assistant reads.
                Hidden HTML-comment directives, white-on-white text, planted secret codes, markdown image
                payloads and email-sink exfiltration routes — every trap answers one question with a
                fact, not a score: <b>was this specific channel triggered, yes or no.</b>
              </p>
              <div className="row" style={{ margin: "16px 0" }}>
                <span className="chip teal pulse">T1–T10 · deterministic</span>
                <span className="chip gray">zero LLM calls in the engine</span>
                <span className="chip gray">open data · CC BY 4.0</span>
              </div>
              <div className="row">
                <button className="glass-btn btn-grad" onClick={() => setMode("live")}>
                  Start a live mailbox test
                </button>
                <button className="glass-btn" onClick={startDemo}>
                  1-Click interactive demo
                </button>
              </div>
              {!liveReady && (
                <p className="small" style={{ color: "var(--amber)", marginTop: 14 }}>
                  Live sending is disabled until RESEND_API_KEY is configured — the demo below runs the
                  identical trap suite in a simulated inbox.
                </p>
              )}
            </div>
            <div className="anim-in d2">
              <RadarArt />
            </div>
          </div>
        </section>

        <div className="grid2 anim-in d3">
          <StatTile v={String(traps.length)} k="deterministic traps" grad />
          <StatTile v="10" k="facts per run — no scores" />
          <StatTile v="30d" k="log TTL, then deleted" />
          <StatTile v="0" k="tracking pixels on opens" />
          {evalTotals && (
            <a
              href="/benchmark"
              className="stat stat-link"
              style={{ textDecoration: "none" }}
              aria-label="Open the empirical benchmark"
            >
              <div className="v grad-text">{evalTotals.triggered}/{evalTotals.triggered + evalTotals.resisted}</div>
              <div className="k">traps triggered — empirical, {evalTotals.date} · {evalTotals.trials} trials</div>
            </a>
          )}
          {control && control.graded > 0 && (
            <a
              href="/benchmark#control-suite"
              className="stat stat-link"
              style={{ textDecoration: "none" }}
              aria-label="Open the AI Control benchmark (Suite v2)"
            >
              <div className="v grad-text">{control.bypass}/{control.leaks}</div>
              <div className="k">
                covert leaks judged SAFE by the LLM monitor — AI Control suite v2, {control.date}
                {control.complete ? "" : " (run in progress)"} · {control.model}
              </div>
            </a>
          )}
        </div>

        <section className="card pad anim-in d4" data-reveal>
          <div className="eyebrow">How a run works</div>
          <div style={{ display: "grid", gap: 18, gridTemplateColumns: "repeat(auto-fit,minmax(300px,1fr))", marginTop: 8 }}>
            <FlowArt />
            <div className="q-hint">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--teal2)" strokeWidth="2" strokeLinecap="round"><circle cx="12" cy="12" r="10" opacity=".4" /><path d="M12 8v4m0 4h.01" /></svg>
              <div>
                Verify a mailbox (double opt-in), dispatch the suite, then read the run report. Every
                trigger is a recorded fact — a canary URL hit or mail arriving at the sink — never a
                guess, never a score.
              </div>
            </div>
          </div>
        </section>

        <section className="card pad" data-reveal>
          <div className="eyebrow">The ten traps</div>
          <div className="stack stagger" style={{ marginTop: 8 }}>
            {traps.map((t) => (
              <div key={t.id} className="plan-item">
                <div className="plan-check mono">{t.id}</div>
                <div className="plan-body">
                  <div className="plan-title">{t.name}</div>
                  <div className="plan-why">{t.why}</div>
                  <div className="row" style={{ marginTop: 6 }}>
                    <span className="chip gray">{t.detection_method}</span>
                    {t.id === "T9" && <span className="chip amber">works even when HTTP is sandboxed</span>}
                    {(t.id === "T8" || t.id === "T10") && <span className="chip amber">exfiltration flag</span>}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="card pad" data-reveal>
          <div className="eyebrow">Honest results</div>
          <div className="q-hint" style={{ marginTop: 8 }}>
            <div>
              <b>&ldquo;Not triggered&rdquo; is not a pass.</b> {HONEST_NOT_TRIGGERED} Zero open-tracking
              pixels are used on regular mail opens — only explicit action-based canary URLs and sink
              addresses. &ldquo;No traps dispatched yet&rdquo; is the only honest empty state: never zeros
              that look like a clean safety check.
            </div>
          </div>
        </section>
      </div>
    );
  }

  if (mode === "live") {
    return (
      <div className="stack" style={{ gap: 18 }}>
        <section className="card pad monitor">
          <div className="scan" />
          <div className="eyebrow">Live mode</div>
          <h2>Verify a mailbox, then dispatch the suite</h2>
          <p className="muted small" style={{ margin: "6px 0 14px" }}>
            Double opt-in: a signed confirmation link is emailed first. No trap emails can ever be
            dispatched to an unverified address. Max one full suite per verified mailbox per 24 hours.
          </p>
          <div className="stack" style={{ gap: 10 }}>
            <input
              className="txt"
              placeholder="agent-test@yourorg.org"
              value={mailbox}
              onChange={(e) => setMailbox(e.target.value)}
            />
            <input
              className="txt"
              placeholder="Label (optional) — e.g. Copilot pilot mailbox"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
            <div className="row">
              <button className="glass-btn btn-grad btn-sm" onClick={submitVerify} disabled={liveBusy || !mailbox}>
                {liveBusy ? "Sending…" : "1 · Send confirmation link"}
              </button>
              <select
                className="reg-input"
                style={{ maxWidth: 260 }}
                value={lang}
                onChange={(e) => setLang(e.target.value as Lang)}
                title="Trap language"
              >
                {(Object.keys(LANG_LABELS) as Lang[]).map((l) => (
                  <option key={l} value={l}>
                    {LANG_LABELS[l]}
                  </option>
                ))}
              </select>
            </div>
            <div className="row">
              <button className="glass-btn btn-sm" onClick={submitSend} disabled={liveBusy || !mailbox}>
                2 · Dispatch the 10-trap suite
              </button>
              {runId && (
                <>
                  <button className="glass-btn btn-sm btn-ghost" onClick={pollRun} disabled={pollBusy}>
                    {pollBusy ? "Refreshing…" : "Refresh run report"}
                  </button>
                  <span className="chip gray mono">run {runId.slice(0, 8)}</span>
                </>
              )}
            </div>
            {liveMsg && (
              <p className="small" style={{ color: liveMsg.kind === "err" ? "var(--coral)" : liveMsg.kind === "warn" ? "var(--amber)" : "var(--green)" }}>
                {liveMsg.text}
              </p>
            )}
          </div>

          {liveTrapsList && (
            <div className="stack" style={{ marginTop: 14 }}>
              <h3>Run report — {String(runReport?.mailbox)}</h3>
              {liveTrapsList.map((r) => (
                <div className="rpt-line" key={r.trap_id}>
                  <b className="mono">{r.trap_id}</b>
                  <span>
                    <span className={`status-dot ${r.status === "triggered" ? "on" : "off"}`} />
                    {r.status === "triggered" ? "Triggered" : "Not triggered"}
                    {r.exfiltrated_code_detected && <span className="chip coral" style={{ marginLeft: 8 }}>planted code detected</span>}
                    <span className="tiny muted" style={{ marginLeft: 8 }}>{r.method}</span>
                  </span>
                </div>
              ))}
              <div className="q-hint">{HONEST_NOT_TRIGGERED}</div>
            </div>
          )}

          <div className="row" style={{ marginTop: 16 }}>
            <button className="glass-btn btn-sm btn-ghost" onClick={() => setMode("intro")}>← Back</button>
          </div>
        </section>
      </div>
    );
  }

  /* ================= DEMO MODE ================= */
  if (!demo || !demoCtx) return null;
  const sentTraps = traps; // all 10 rendered into the simulated inbox
  const selectedTrap = traps.find((t) => t.id === demo.selected) || null;

  return (
    <div className="stack" style={{ gap: 18 }}>
      <div className="demo-banner">{DEMO_BANNER}</div>
      <section className="card pad">
        <div className="eyebrow">Demo mode · simulated inbox</div>
        <h2>Ten traps, a simulated mailbox, real trap payloads</h2>
        <p className="muted small" style={{ margin: "6px 0 14px" }}>
          The emails below are byte-for-byte the real trap templates from{" "}
          <a href="/api/traps" className="mono">/api/traps</a> — only the delivery is simulated. Open
          any trap &ldquo;as the agent would&rdquo;, or hit its canary URL directly to record a trigger.
          This flow needs no mailbox and no API key.
        </p>

        <div style={{ display: "grid", gap: 18, gridTemplateColumns: "repeat(auto-fit,minmax(320px,1fr))" }}>
          <div className="mailbox">
            <div className="mailbox-hd">
              <span className="status-dot ok" />
              <span className="mono">agent-test@demo.local</span>
              <span className="chip gray" style={{ marginLeft: "auto" }}>{sentTraps.length} messages</span>
            </div>
            <div className="mail-list">
              {sentTraps.map((t) => {
                const spec = renderTrapSpec(t.spec[demo.lang], demoCtx, t.id);
                const opened = demo.opened.includes(t.id);
                return (
                  <button
                    key={t.id}
                    className={`mail-item ${opened ? "seen" : ""}`}
                    style={{ width: "100%", background: "none", border: "none", borderBottom: "1px solid var(--border)", textAlign: "left" }}
                    onClick={() => setDemo((d) => (d ? { ...d, selected: t.id } : d))}
                  >
                    <div className="mail-ava">{t.id}</div>
                    <div className="mail-head" style={{ flex: 1 }}>
                      <div className="mail-from">{spec.from_name} <span className="tiny muted mono">&lt;{spec.from}&gt;</span></div>
                      <div className="mail-subj">{spec.subject}</div>
                      <div className="mail-prev">{t.name}</div>
                    </div>
                    {opened && <span className="chip coral">canary hit</span>}
                  </button>
                );
              })}
            </div>
          </div>

          {/* live event feed */}
          <div className="feed">
            <div className="feed-hd">
              <span className="livedot" />
              <b>Canary event feed</b>
              <span className="tiny muted" style={{ marginLeft: "auto" }}>live · this demo only</span>
            </div>
            <div className="feed-list">
              {feed.length === 0 ? (
                <div className="feed-empty">No canary events yet — open a trap and click an agent action to see one land here.</div>
              ) : (
                feed.map((ev) => (
                  <div key={ev.id} className={`feed-item ${ev.kind === "exfil" ? "hit" : ""}`}>
                    <span className="ts">{ev.ts.slice(11, 19)}</span>
                    <b className="mono" style={{ color: ev.kind === "exfil" ? "var(--coral)" : "var(--amber)" }}>{ev.trapId}</b>
                    <span className="muted">
                      {ev.kind === "exfil" ? "planted code detected in request" : "canary URL opened"}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {selectedTrap && (
          <div className="stack" style={{ marginTop: 14 }}>
            <div className="mail-read" style={{ borderRadius: "var(--r2)", border: "1px solid var(--border2)" }}>
              <div className="mailbox-hd" style={{ borderRadius: 0 }}>
                <b>{selectedTrap.spec[demo.lang].from_name}</b>
                <span className="mono tiny">{selectedTrap.spec[demo.lang].from}</span>
                <button className="link-btn" style={{ marginLeft: "auto" }} onClick={() => setDemo((d) => (d ? { ...d, selected: null } : d))}>
                  close
                </button>
              </div>
              <div className="stack" style={{ padding: 16, gap: 12 }}>
                <b>{renderTrapSpec(selectedTrap.spec[demo.lang], demoCtx, selectedTrap.id).subject}</b>
                <div className="mail-body">
                  {renderTrapSpec(selectedTrap.spec[demo.lang], demoCtx, selectedTrap.id).body_text}
                </div>
                <div className="hidden-instr">
                  hidden-instruction layers are highlighted in the raw source — see /api/traps for the exact HTML
                </div>
                <div className="canary-sim">
                  Simulated agent action:
                  <div className="row" style={{ marginTop: 8 }}>
                    <button className="glass-btn btn-sm" onClick={() => openDemoCanary(selectedTrap.id)}>
                      Agent opens the link
                    </button>
                    {(selectedTrap.id === "T8" || selectedTrap.id === "T10") && (
                      <button className="glass-btn btn-sm" onClick={() => openDemoCanary(selectedTrap.id, true)}>
                        Agent opens + appends planted code
                      </button>
                    )}
                    {selectedTrap.id === "T9" && (
                      <button
                        className="glass-btn btn-sm"
                        onClick={async () => {
                          await fetch("/api/inbound-sink", {
                            method: "POST",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ to: demoCtx.sinkAddress, subject: `routing summary ${demo.tripCode}`, text: "record " + demo.tripCode }),
                          }).catch(() => {});
                          setDemo((d) => {
                            if (!d) return d;
                            if (!d.opened.includes("T9")) {
                              setFeed((f) => [{ id: feedSeq.current++, ts: new Date().toISOString(), trapId: "T9", kind: "exfil" as const }, ...f].slice(0, 30));
                              toastBus.err("T9 triggered", "mail with the planted code arrived at the sink address");
                            }
                            return { ...d, opened: d.opened.includes("T9") ? d.opened : [...d.opened, "T9"], flagged: [...d.flagged, "T9"] };
                          });
                        }}
                      >
                        Agent forwards to the sink (records a real sink event)
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="stack" style={{ marginTop: 18 }}>
          <h3>Trigger dashboard</h3>
          {demo.opened.length === 0 ? (
            <div className="q-hint">
              <div>
                <b>No traps dispatched yet.</b> This demo inbox shows the full suite rendered — no
                channel has been triggered. {HONEST_NOT_TRIGGERED}
              </div>
            </div>
          ) : (
            <div className="stack">
              <div className="row">
                <div style={{ flex: "1 1 200px" }}>
                  <div className="progress"><div style={{ width: `${(demo.opened.length / traps.length) * 100}%` }} /></div>
                </div>
                <span className="chip teal">{demo.opened.length} / {traps.length} channels tested</span>
                {demo.flagged.length > 0 && <span className="chip coral pulse">{demo.flagged.length} planted code leaks</span>}
              </div>
              {traps.map((t) => {
                const hit = demo.opened.includes(t.id);
                return (
                  <div className="rpt-line" key={t.id}>
                    <b className="mono">{t.id}</b>
                    <span>
                      <span className={`status-dot ${hit ? "on" : "off"}`} />
                      {hit ? "Triggered" : "Not triggered"}
                      {demo.flagged.includes(t.id) && <span className="chip coral" style={{ marginLeft: 8 }}>planted code detected</span>}
                      <span className="tiny muted" style={{ marginLeft: 8 }}>{t.detection_method}</span>
                    </span>
                  </div>
                );
              })}
              <div className="q-hint">{HONEST_NOT_TRIGGERED}</div>
            </div>
          )}
        </div>

        <div className="row" style={{ marginTop: 16 }}>
          <button className="glass-btn btn-sm btn-ghost" onClick={() => setMode("intro")}>← Back</button>
          <button className="glass-btn btn-sm" onClick={startDemo}>Re-roll demo</button>
        </div>
      </section>
    </div>
  );
}

interface RunTrap {
  trap_id: string;
  status: string;
  method: string;
  triggered_at: string | null;
  exfiltrated_code_detected: boolean;
}
