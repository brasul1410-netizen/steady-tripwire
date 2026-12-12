export default function PrivacyPage() {
  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad anim-in">
        <div className="eyebrow">Trust</div>
        <h1>Privacy</h1>
        <p className="lead" style={{ marginTop: 8 }}>
          What the app stores, what it never stores, and for how long. No analytics, no cookies, no
          tracking pixels anywhere — including on the mail you receive from it.
        </p>
      </section>

      <section className="card pad" data-reveal>
        <h2>What is stored</h2>
        <div className="tbl-wrap" style={{ marginTop: 10 }}>
          <table className="tbl">
            <thead><tr><th>Record</th><th>Fields</th><th>Retention</th></tr></thead>
            <tbody>
              <tr><td>Mailbox</td><td className="small">address, optional label, confirmation state, tokens</td><td>until confirmed + 30 days of runs, unverified rows expire after 30 days</td></tr>
              <tr><td>Run</td><td className="small">run id, mailbox, mode, language, timestamps</td><td>30 days, auto-deleted</td></tr>
              <tr><td>Canary hit</td><td className="small">token, trap id, timestamp, exfil flag (boolean), truncated salted IP hash, user-agent</td><td>30 days, auto-deleted</td></tr>
              <tr><td>Sink event</td><td className="small">token, run, trap id, exfil flag, timestamp — email body discarded immediately on receipt</td><td>30 days, auto-deleted</td></tr>
              <tr><td>Trap emails</td><td className="small">body content</td><td><b>never stored</b></td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="card pad" data-reveal>
        <h2>What never happens</h2>
        <ul style={{ margin: "8px 0 0 20px", color: "var(--muted)", fontSize: ".9rem" }}>
          <li>No open-tracking pixels on regular mail opens — the only observable events are explicit canary URL visits and mail arriving at sink addresses.</li>
          <li>No analytics, no cookies, no third-party trackers on any page.</li>
          <li>No LLM calls anywhere in the engine — trap rendering is deterministic template filling.</li>
          <li>No email body content is stored, even briefly: the inbound-sink endpoint parses, records metadata and discards.</li>
          <li>No selling, sharing or &ldquo;anonymized&rdquo; reuse of any of the above — the 30-day TTL deletes, not exports.</li>
        </ul>
      </section>

      <section className="card pad" data-reveal>
        <h2>Local storage</h2>
        <p style={{ marginTop: 8 }}>
          The hygiene kit stores your checklist answers, registry rows and drill state in your
          browser&apos;s localStorage only. They never leave the device and are never transmitted to
          any server.
        </p>
      </section>
    </div>
  );
}
