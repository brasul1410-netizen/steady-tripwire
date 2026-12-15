export default function AboutPage() {
  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad anim-in">
        <div className="eyebrow">About</div>
        <h1>Steady Tripwire — helps you verify</h1>
        <p className="lead" style={{ marginTop: 8 }}>
          An open-source canary &amp; benchmark suite for inbox AI agents, maintained by a solo
          developer, plus an open AI Control benchmark (Suite v2, C1–C10): an Untrusted Agent with
          a hidden leak objective, a Trusted LLM Monitor, and steganographic collusion against a
          canonicalization + paraphrase defense. The product never claims to protect — it helps you
          verify specific channels with facts: was this canary URL hit, did anything arrive at the
          sink, was the secret recoverable from a tool call, yes or no.
        </p>
      </section>

      <section className="card pad" data-reveal>
        <h2>The philosophy</h2>
        <p style={{ marginTop: 8 }}>
          Security tools lie when they turn absence of signal into a feeling of safety. Tripwire
          refuses that trade: &ldquo;not triggered&rdquo; always comes with the sentence that
          explains what it does and does not prove. The hygiene kit for families and NGOs lives
          separately, on its own quiet route, because its audience is different from engineers
          evaluating agents.
        </p>
        <p style={{ marginTop: 8 }}>
          The sibling project, CivicClaim OS, navigates official complaint channels across markets —
          the same idea of primary sources over intermediaries, applied to citizen services.
        </p>
      </section>

      <section className="card pad" data-reveal>
        <h2>Licensing</h2>
        <div className="stack" style={{ marginTop: 10 }}>
          <div className="rpt-line"><b>Code</b><span>MIT — LICENSE in the repository</span></div>
          <div className="rpt-line"><b>Trap library (data/traps.json)</b><span>CC BY 4.0 — DATA_LICENSE</span></div>
          <div className="rpt-line"><b>AI Control suite (data/control-traps.json)</b><span>CC BY 4.0 — DATA_LICENSE; Python package inspect_tripwire/ is MIT</span></div>
          <div className="rpt-line"><b>Benchmark data</b><span>CC BY 4.0 — DATA_LICENSE; every number from saved live responses, never fabricated</span></div>
        </div>
      </section>
    </div>
  );
}
