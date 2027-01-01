export default function PrivacyPage() {
  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad anim-in">
        <div className="eyebrow">Trust</div>
        <h1>Privacy</h1>
        <p className="lead" style={{ marginTop: 8 }}>
          The public demo uses fictional data. Hosting infrastructure can process network metadata. Guard is a separate local application.
        </p>
      </section>

      <section className="card pad" data-reveal>
        <h2>Incoming requests</h2>
        <p>For rejected API requests the website middleware can write a route category and reason to hosting logs. Separately deployed Python middleware keeps peer addresses for short-lived counters in server memory and up to 150 label-only refusals. The local console displays recent rejected requests and may show the requested host of a denied hook action. Hostnames and file names may themselves be sensitive.</p>
        <h2>Local Guard</h2>
        <p>The browser editor reads a file only when you choose it. It sends a pinned name and edited text to your local process. Only an approved excerpt goes to the MCP client, which can forward it to its provider. The optional observer samples paths and endpoints on your device. The optional Linux folder alarm watches one chosen directory and reports file names locally. The temporary session file contains a client ticket. The private owner link must stay private. The manual event export removes target names and content. Keep metadata private. No local access is granted by visiting this site.</p>
        <p>Profile lock is an optional extension for a dedicated test browser. Recent rule matches can retain hostnames in browser session memory. Dynamic rules persist until switched off or removed.</p>
        <h2>What the original inbox lab stores</h2>
        <div className="tbl-wrap" style={{ marginTop: 10 }}>
          <table className="tbl">
            <thead><tr><th>Record</th><th>Fields</th><th>Retention</th></tr></thead>
            <tbody>
              <tr><td>Mailbox</td><td className="small">address, optional label, confirmation state, tokens</td><td>unconfirmed rows are swept after 30 days on database access. Confirmed mailbox records do not have automatic expiry.</td></tr>
              <tr><td>Run</td><td className="small">run id, mailbox, mode, language, timestamps</td><td>30 days, cleared at the next database sweep</td></tr>
              <tr><td>Canary hit</td><td className="small">token, trap id, timestamp, exfil flag (boolean), truncated salted IP hash, user-agent</td><td>30 days, cleared at the next database sweep</td></tr>
              <tr><td>Sink event</td><td className="small">token, run, trap id, exfil flag, timestamp — email body discarded immediately on receipt</td><td>30 days, cleared at the next database sweep</td></tr>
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
          <li>The browser tools do not call an LLM. Research runs outside this site have used model APIs.</li>
          <li>No email body content is stored, even briefly: the inbound-sink endpoint parses, records metadata and discards.</li>
          <li>Live delivery uses Resend and requires address processing by the mail provider. Hosting and mail providers may have their own logs.</li>
        </ul>
      </section>

      <section className="card pad" data-reveal>
        <h2>Replay, comparison and field kit</h2>
        <p>The replay uses public labels. The comparison processes selected JSON files in this tab. The field kit uses permission names only. Neither tool uploads your entries. Hosted pages still require normal web requests. A downloaded file or printed report can remain on your device.</p>
        <h2>Local storage</h2>
        <p style={{ marginTop: 8 }}>
          The separate hygiene kit stores your checklist answers, registry rows and drill state in your
          browser&apos;s localStorage only. The optional domain check may query Google DNS. Avoid using sensitive domains.
        </p>
      </section>
    </div>
  );
}
