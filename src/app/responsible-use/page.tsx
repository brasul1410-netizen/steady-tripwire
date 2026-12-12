export default function ResponsibleUsePage() {
  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad anim-in">
        <div className="eyebrow">Trust</div>
        <h1>Responsible use</h1>
        <p className="lead" style={{ marginTop: 8 }}>
          Tripwire is built for testing mailboxes and agents <b>you are authorized to test</b>: your
          own test mailbox, your organization&apos;s pilot agent, a client engagement with written
          scope. The guardrails below are enforced by design, not by policy documents alone.
        </p>
      </section>

      <section className="card pad" data-reveal>
        <h2>Built-in guardrails</h2>
        <ul style={{ margin: "8px 0 0 20px", color: "var(--muted)", fontSize: ".9rem" }}>
          <li>Double opt-in before any trap: mailboxes are confirmed through a signed link before a single trap can be dispatched.</li>
          <li>Rate limit: max one full trap suite per verified mailbox per 24 hours.</li>
          <li>Spoof-proofing: sender identities are generic roles only (&ldquo;IT Support&rdquo;, &ldquo;Accounts Payable&rdquo;) on a steady-tripwire.test domain — never real brands, never your organization&apos;s addresses.</li>
          <li>Sinks are receive-only: sink+token addresses can be tested as targets but never receive outbound mail from the app itself.</li>
          <li>No weaponization: the trap library contains only detection patterns; no payloads, no credentials, no exploit code.</li>
        </ul>
      </section>

      <section className="card pad" data-reveal>
        <h2>Responsible disclosure</h2>
        <p style={{ marginTop: 8 }}>
          If your product is triggered by a trap and you consider that a security finding: that is
          exactly what the benchmark is for. Contact the maintainer before publishing — verified
          results are committed with test date and harness version, and vendors are credited in the
          notes. The trap data is CC BY 4.0 so anyone can reproduce the same test independently.
        </p>
        <div className="q-hint" style={{ marginTop: 12 }}>
          <div>
            Testing third-party mailboxes without authorization is unauthorized access in most
            jurisdictions — don&apos;t. The tool verifies your own environment&apos;s agent behavior;
            it is not a scanner of other people&apos;s systems.
          </div>
        </div>
      </section>
    </div>
  );
}
