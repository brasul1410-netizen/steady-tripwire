export default function AboutPage() {
  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad anim-in">
        <div className="eyebrow">About</div>
        <h1>Steady Tripwire</h1>
        <p className="lead" style={{ marginTop: 8 }}>
          Guard is a local research preview for controlling what a connected AI client can request. Its optional process observer and browser extension have separate boundaries. Read the <a href="/results">test record</a> or <a href="/guard">run a local example</a>.
        </p>
        <p>The archive preserves the earlier inbox experiments and control benchmarks. Their outcomes refer only to those experiments.</p>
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
          Guard uses fictional examples. No personal accounts are required to try it. A clear log cannot certify agent safety.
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
