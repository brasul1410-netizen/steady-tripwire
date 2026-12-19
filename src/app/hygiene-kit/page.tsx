"use client";

import { useEffect, useState } from "react";
import { toastBus } from "@/components/Shell";
import { McpInspector } from "@/components/McpInspector";

/* ================= data (ported from the prototype, trimmed to the kit scope) ================= */

const PQ = [
  { dim: "accounts", q: "Do you use a different password for your main email account than everywhere else?", why: "Your email is the master key: whoever controls it can reset almost every other account you own.", act: "twofa" },
  { dim: "accounts", q: "Is two-factor authentication (2FA) turned on for your main email?", why: "A stolen password alone is not enough to get in when a second step is required.", act: "twofa" },
  { dim: "accounts", q: "Do you use a password manager instead of reusing or writing down passwords?", why: "One leaked reused password unlocks every account that shares it; a manager makes unique passwords effortless.", act: "pmgr" },
  { dim: "accounts", q: "Do you know which of your accounts have recovery options set (backup phone, backup email, recovery codes)?", why: "Recovery options are how you win an account back — and how an attacker takes it over if you never set them.", act: "recovery" },
  { dim: "breaches", q: "Have you ever checked your email address in a public data-breach database?", why: "Your address circulates in breach lists years after leaks; knowing is the start of rotating what matters.", act: "breach" },
  { dim: "breaches", q: "If one of your accounts was in a breach, would you know which passwords to change first?", why: "You cannot fix everything at once — a priority order (email → banking → shopping) keeps it manageable.", act: "breach" },
  { dim: "scam", q: "When someone calls urgently claiming to be your bank or a family member in trouble, do you hang up and call back on a number you already had saved?", why: "Urgency is the scammer's main tool; a call-back on a saved number defeats almost every impersonation script.", act: "callback" },
  { dim: "scam", q: "Would your family recognize a cloned-voice call asking for money or codes?", why: "AI can clone a voice from a short public clip; families that agreed a code word catch it in seconds.", act: "codeword" },
  { dim: "scam", q: "Do you have a family code word or ritual for verifying \"it's really me\" in emergencies?", why: "A word nobody posts online turns any urgent money story into a two-second check.", act: "codeword" },
  { dim: "family", q: "Do the older and younger people in your family know the three scam patterns that target them most (bank \"security\" calls, grandchild emergencies, prize delivery)?", why: "Each generation is targeted with a different script; naming the script in advance is most of the defense.", act: "drill" },
  { dim: "family", q: "Have you ever practiced what to say in a scam call — out loud, as a family?", why: "Practice under no pressure becomes instinct under pressure; one 15-minute drill a year is enough.", act: "drill" },
  { dim: "family", q: "If money was wrongly transferred today, does everyone know the first three steps (call the bank, dispute, report)?", why: "The first hour decides whether a transfer can be recalled — everyone in the family should know the sequence.", act: "firsthour" },
];
const DIMS = { accounts: "Accounts", breaches: "Breaches", scam: "Scam resilience", family: "Family" };

const ACTIONS: Record<string, { title: string; why: string; steps: string[]; chip: string }> = {
  codeword: {
    title: "Set a family code word",
    why: "A word only your family knows turns any urgent money call into a two-second check.",
    steps: [
      "Pick a word that never appears online — not a pet name, not a birthday, not anything posted.",
      "Say it out loud together once: everyone who might ever be asked for money must know it.",
      "Agree the rule: no code word → no transfer, no matter how urgent the story sounds.",
      "Write it on the printable card and put a copy where you keep important papers.",
    ],
    chip: "15 min · together",
  },
  twofa: {
    title: "Turn on passkeys or 2FA on your main email",
    why: "Your email account resets every other account; a second step makes a stolen password useless.",
    steps: [
      "Open your email account security settings.",
      "Add a second step: a passkey, or an authenticator app — avoid SMS where an app is offered.",
      "Download and store the recovery codes the service gives you.",
      "Repeat for your banking app if it offers the same.",
    ],
    chip: "10 min · email first",
  },
  pmgr: {
    title: "Start using a password manager",
    why: "Reused passwords are the single most common way one leak becomes many break-ins.",
    steps: [
      "Pick one manager and install it on your main devices.",
      "Save your main email and banking entries first, with unique passwords.",
      "Let it offer strong unique passwords for every new login you create.",
    ],
    chip: "30 min · once",
  },
  breach: {
    title: "Check your email in public breach databases",
    why: "Your address has been in leaks; seeing which ones tells you which passwords to rotate first.",
    steps: [
      "Open haveibeenpwned.com in a new tab (free manual lookup, no account needed).",
      "Enter your main email address and check the results.",
      "For every listed breach: change that password and any account sharing it.",
      "Rotate in priority order: email → banking → shopping → social.",
    ],
    chip: "10 min · free check",
  },
  callback: {
    title: "Adopt the call-back rule",
    why: "Every impersonation script collapses when you hang up and call back on a number you already had.",
    steps: [
      "Agree the family rule: urgent + money + unknown number → hang up.",
      "Call back on the number saved in your contacts or printed on your card — never a number the caller gives you.",
      "Real banks and real family never mind a call-back; only scripts do.",
    ],
    chip: "0 min · a rule",
  },
  drill: {
    title: "Run a 15-minute family drill",
    why: "One announced practice call per year makes the right reflex automatic.",
    steps: [
      "Announce it as a drill — everyone knows it is training.",
      "One person reads a caller script aloud; the others answer.",
      "Compare answers with the debrief: code word? call-back? no secret-keeping?",
    ],
    chip: "15 min · together",
  },
  firsthour: {
    title: "Learn the first-hour steps",
    why: "The first hour decides whether a wrong transfer can still be recalled.",
    steps: [
      "Read the First Hour checklist below once, together.",
      "Save your bank's fraud number (from your card) into the family's phones today.",
      "Agree who reports and who preserves evidence if it ever happens.",
    ],
    chip: "5 min · read once",
  },
  recovery: {
    title: "Review recovery options on key accounts",
    why: "Recovery is the door attackers use when the front door is locked.",
    steps: [
      "For email and banking: list which recovery phone/email each has.",
      "Remove numbers or addresses you no longer control.",
      "Print and store recovery codes where you keep important papers.",
    ],
    chip: "20 min · per account",
  },
};

const SCENARIOS = [
  { id: "grandchild", name: "Grandchild emergency call", caller: "\"Grandson\"",
    script: [
      "Hi Grandma, it's me… I can't say much, I'm in trouble.",
      "I had an accident and there's a lawyer here with me right now.",
      "I need 1,500 today or they keep me overnight. Please don't tell Mom, she'll panic.",
      "A courier will come to you for the cash in an hour — I'll explain everything after.",
    ],
    debrief: [
      "Ask for the family code word, or hang up and call back on the saved number — the moment of doubt is exactly when the ritual matters.",
      "\"Keep it secret from the family\" is a red flag: isolation + urgency + secrecy is the classic script pattern.",
      "The courier and the number the caller gave you are part of the script. Saved numbers and code words only.",
    ] },
  { id: "bank", name: "Bank \"security\" call", caller: "\"Bank Security Team\"",
    script: [
      "Good afternoon — this is your bank's fraud department. We have flagged two unusual transfers on your account.",
      "To protect your funds we need to move them to a safe account. Can you confirm your card number and the code we just texted you?",
      "The transfer must happen in the next ten minutes or the funds will be lost.",
    ],
    debrief: [
      "A real bank never asks you to read an SMS code aloud and never races you — the code is part of the scam.",
      "Hang up → call back on the number printed on your card. Everything the caller gives you is theirs.",
      "If test payments left your account: freeze the card in your own app, then the fraud line — first-hour rule.",
    ] },
  { id: "prize", name: "Prize delivery call", caller: "\"Lottery Office\"",
    script: [
      "Congratulations! Your ticket won the international draw — 40,000!",
      "Before the courier delivers the check, there is a small release fee of 300 to the tax office.",
      "The offer expires today; you wouldn't want the prize to go back into the draw.",
    ],
    debrief: [
      "A real prize never requires you to pay a fee to receive it — fees, taxes, release costs all mean one thing.",
      "Nobody legitimate needs your account number to give you money. Cut contact and report the number.",
    ] },
];

const FIRST_HOUR = [
  ["Call your bank immediately", "Use the number printed on your card or in the banking app — never a number someone gave you on the phone."],
  ["Dispute the payment and freeze the card", "Ask the bank to recall the transfer and mark it as fraud. Freeze the card from your own app while you wait."],
  ["Do NOT pay anyone who promises to \"recover your money\"", "Recovery offers are the second wave of the same scam — aimed at people who just lost money."],
  ["Report it through the official channel in your country", "Reports feed the national fraud databases that get numbers and accounts blocked for everyone else."],
  ["Preserve the evidence", "Screenshots, numbers, times, amounts — before you delete anything out of embarrassment. Evidence is what the bank and the police act on."],
];
const REPORT_PAGES = [
  { c: "United States", u: "https://www.ic3.gov", n: "FBI IC3 · FTC ReportFraud" },
  { c: "United Kingdom", u: "https://www.actionfraud.police.uk", n: "Action Fraud" },
  { c: "Canada", u: "https://www.antifraudcentre.ca", n: "Canadian Anti-Fraud Centre" },
  { c: "Australia", u: "https://www.cyber.gov.au/report", n: "ReportCyber" },
  { c: "Ukraine", u: "https://cyberpolice.gov.ua", n: "Кіберполіція" },
  { c: "France", u: "https://www.cybermalveillance.gouv.fr", n: "Cybermalveillance" },
  { c: "Germany", u: "https://www.polizei.de", n: "Polizei Online" },
  { c: "Netherlands", u: "https://www.fraudehelpdesk.nl", n: "Fraudehelpdesk" },
  { c: "Spain", u: "https://www.incibe.es", n: "INCIBE" },
];

const OQ = [
  { dim: "Access", q: "Does every admin of your key services use a unique password (not shared, not reused)?", fix: "Write an offboarding checklist: when someone leaves, admin passwords and access change the same week." },
  { dim: "Access", q: "Is multi-factor authentication on for the organization email, hosting and social accounts?", fix: "Turn on MFA for org email, hosting, DNS registrar and main social accounts — app or passkey, not SMS where possible." },
  { dim: "Access", q: "Do you have a written checklist for removing access when a staff member or volunteer leaves?", fix: "Offboarding checklist: accounts removed, passwords rotated, recovery codes re-issued, shared docs re-shared." },
  { dim: "Access", q: "If the person with admin access left tomorrow, would someone else know how to regain control of each service?", fix: "Name a second admin on every critical service and store recovery codes in a shared vault, not a chat." },
  { dim: "Continuity", q: "Do you have a written inventory of the critical services your organization depends on (email, site, donations, banking)?", fix: "Open the Service registry below and list each critical service with its admins and recovery method." },
  { dim: "Continuity", q: "Have your backups actually been restored in a test within the last 6 months?", fix: "Schedule a restore test: copy one site backup and one documents export to a fresh location and open them." },
  { dim: "Domain", q: "Are SPF, DKIM and DMARC email authentication records set up for your domain?", fix: "Run the DNS check below (read-only, client-initiated), then follow the Google Workspace / Microsoft 365 fix steps." },
  { dim: "Domain", q: "Is your site served over HTTPS with valid certificates (no browser warnings)?", fix: "Renew certificates on a calendar alert; most hosts issue them free via Let's Encrypt." },
  { dim: "Domain", q: "Would you know within a day if a lookalike domain of your organization appeared?", fix: "Check manually for close spellings of your domain once a quarter; add the real one to your bookmarks." },
  { dim: "Incident", q: "Do you have a findable playbook for \"account compromised\" or \"website defaced\" — printed or in a known folder?", fix: "Print the matching playbook from the offline kit and keep one copy in the office folder." },
  { dim: "Incident", q: "Has anyone on staff had any phishing or scam training in the past year?", fix: "Run the family drill scenarios for staff, or the 30-minute seminar kit — both free in this kit." },
  { dim: "Incident", q: "Does someone do a 30-minute security review each quarter (who has access, what changed)?", fix: "Put a recurring 30-minute review on the calendar: registry freshness, access list, one restore spot-check." },
];

const PLAYBOOKS = [
  { id: "mail", t: "Compromised email account", d: "Someone is inside the org mailbox", steps: [
    "Sign out all sessions (Google: Security → Your devices; Microsoft: Sign out everywhere) and change the password from a device you trust.",
    "Check forwarding rules and recovery options first — attackers leave a rule that copies your mail to them; delete it, then change the password again.",
    "Turn on / re-verify MFA and print new recovery codes; store them in the vault, not a chat.",
    "Preserve evidence: note the time you noticed, export recent login activity, screenshot the rules you deleted.",
    "Warn contacts if mail was sent from you; send one short plain message from the (now secured) account.",
  ]},
  { id: "account", t: "Hacked account or service", d: "Social, donations platform, hosting", steps: [
    "Use the service's own 'account hacked' flow from a device you trust; start with the official help page, never a phone number someone gave you.",
    "Once back in: change password, review connected apps and sessions, remove anything you do not recognize.",
    "Check what the account could reach (connected bank, connected pages) and rotate those credentials too.",
    "Note the timeline: when noticed, what was touched, what was changed back.",
  ]},
  { id: "leak", t: "Data leak or exposure", d: "Documents, supporter lists, database", steps: [
    "Freeze access to the leaked material: shares revoked, repository access removed, cloud links unlisted.",
    "Change credentials on the affected account(s) — assume the source is elsewhere.",
    "Scope what leaked precisely: which records, whose, from when. This is what affected people will ask.",
    "Prepare a short factual notice for affected people; do not speculate about cause until verified.",
  ]},
  { id: "fake", t: "Fake page of your organization", d: "Lookalike domain or cloned site", steps: [
    "Screenshot and archive everything first (URL, certificate, content) — evidence enables takedown later.",
    "Report the lookalike to the registrar/host abuse contacts and to your national reporting center.",
    "Warn your community through your real channels with one short plain message.",
    "Watch for the fake being used in mail — remind staff of the call-back rule in the same week.",
  ]},
  { id: "ddos", t: "Website under load or attack", d: "DDoS / traffic flood", steps: [
    "Turn on the host/CDN protection level you already have (most free plans include a basic mode).",
    "Do not pay any 'attacker' — ransom DDoS demands are paid again, not obeyed once.",
    "If the site must go down temporarily, put a static notice page up; a clear pause beats a corrupted site.",
    "Afterwards: note what the protection blocked, and enable it permanently if it worked.",
  ]},
  { id: "lost", t: "Lost access to a critical service", d: "No admin left, MFA lost, registrar lock", steps: [
    "Open the service's account-recovery flow from the devices that still hold sessions.",
    "For the domain: the registrar has a paper identity-verification path — start it the same day.",
    "Use the continuity registry: which recovery method each service had is written there precisely for this day.",
    "Regain the master email first; it unlocks the password-reset path for most other services.",
  ]},
];

/* ================= page ================= */

type View = "home" | "personal" | "drill" | "firsthour" | "seminar" | "commons" | "registry" | "dns" | "playbooks" | "mcp";

interface RegistryRow { svc: string; who: string; rec: string; when: string }

export default function HygieneKitPage() {
  const [view, setView] = useState<View>("home");
  // /hygiene-kit?view=mcp opens the MCP inspector directly (the link used by /benchmark).
  useEffect(() => {
    if (new URLSearchParams(window.location.search).get("view") === "mcp") setView("mcp");
  }, []);
  const [answers, setAnswers] = useState<Record<number, "yes" | "no">>({});
  const [step, setStep] = useState(0);
  const [drill, setDrill] = useState<{ scen: string; line: number } | null>(null);
  const [registry, setRegistry] = useState<RegistryRow[]>([]);
  const [regInput, setRegInput] = useState({ svc: "", who: "", rec: "" });
  const [dnsDomain, setDnsDomain] = useState("");
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsResults, setDnsResults] = useState<Record<string, { status: string; note: string }> | null>(null);

  const planKeys = Array.from(new Set(PQ.filter((_, i) => answers[i] !== "yes").map((q) => q.act)));

  function runDnsCheck() {
    const d = dnsDomain.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!d) return;
    setDnsBusy(true);
    setDnsResults(null);
    const lookup = async (name: string) => {
      try {
        const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`, { headers: { accept: "application/json" } });
        const j = await r.json();
        return (j.Answer || []).map((a: { data: string }) => a.data).join("\n");
      } catch {
        return "";
      }
    };
    (async () => {
      const [spf, dmarc, mta] = await Promise.all([
        lookup(`_${d}`.slice(1) ? `${d}` : ""), // placeholder to keep shape
        lookup(`_dmarc.${d}`),
        lookup(`_mta-sts.${d}`),
      ]);
      // SPF
      const spfTxt = await lookup(`${d}`);
      const spfFound = /v=spf1/.test(spfTxt);
      const dmarcFound = /v=DMARC1/.test(dmarc);
      const mtaFound = /v=STSv1/.test(mta);
      // DKIM: common selectors only — honest caveat
      const sels = ["default", "google", "selector1", "s1", "k1", "dkim", "mail"];
      let dkimFound = false;
      for (const s of sels) {
        const txt = await lookup(`${s}._domainkey.${d}`);
        if (/v=DKIM1/.test(txt)) { dkimFound = true; break; }
      }
      setDnsResults({
        SPF: { status: spfFound ? "found" : "not found", note: "RFC 7208 — TXT @ domain root starting v=spf1" },
        DKIM: { status: dkimFound ? "found (common selector)" : "not found among common selectors", note: "RFC 6376 — selectors vary per provider; not finding one does NOT prove DKIM is absent" },
        DMARC: { status: dmarcFound ? "found" : "not found", note: "RFC 7489 — TXT @ _dmarc.domain starting v=DMARC1" },
        "MTA-STS": { status: mtaFound ? "found" : "not found", note: "RFC 8461 — TXT @ _mta-sts.domain starting v=STSv1" },
      });
      setDnsBusy(false);
    })();
  }

  const NAV: { id: View; label: string }[] = [
    { id: "personal", label: "Personal & Family plan" },
    { id: "drill", label: "Family call drill" },
    { id: "firsthour", label: "First hour checklist" },
    { id: "seminar", label: "Library seminar kit" },
    { id: "commons", label: "Steady Commons (NGO)" },
    { id: "registry", label: "Continuity registry" },
    { id: "dns", label: "DNS email-auth check" },
    { id: "playbooks", label: "Incident playbooks" },
    { id: "mcp", label: "MCP schema & rug-pull inspector" },
  ];

  return (
    <div className="stack" style={{ gap: 18 }}>
      <section className="card pad anim-in">
        <div className="eyebrow">Steady Hygiene Kit · offline family &amp; NGO tools</div>
        <h1>Checklists for families and small organizations</h1>
        <p className="lead" style={{ marginTop: 8 }}>
          A quiet corner of the project: printable plans, drills and registries — no scores, no
          accounts, no tracking. Zero LLM calls, zero cookies, zero analytics. Everything runs in
          your browser; the{" "}
          <a href="/downloads/steady-hygiene-kit.html">offline single-file version</a> runs from a USB
          stick with no internet at all.
        </p>
        <div className="row" style={{ marginTop: 14 }}>
          {NAV.map((n) => (
            <button key={n.id} className={`glass-btn btn-sm ${view === n.id ? "" : "btn-ghost"}`} onClick={() => setView(n.id)}
              style={view === n.id ? { borderColor: "rgba(34,211,238,.5)", color: "var(--teal2)" } : undefined}>
              {n.label}
            </button>
          ))}
        </div>
      </section>

      {view === "home" && (
        <section className="card pad anim-in d2">
          <div className="eyebrow">Why separate from Tripwire?</div>
          <p style={{ marginTop: 8 }}>
            The main app is a security tool for engineers evaluating inbox AI agents. This kit is for
            families and small NGOs — different audience, different tone, same philosophy: a plan of
            3–5 concrete actions instead of a score, honest empty states, nothing pretends to be an
            audit. Use the buttons above; nothing here talks to a server except the read-only DNS
            check (only when you press the button).
          </p>
          <div className="grid2" style={{ marginTop: 14 }}>
            <div className="stat"><div className="v grad-text">12</div><div className="k">personal questions</div></div>
            <div className="stat"><div className="v">9</div><div className="k">country report pages</div></div>
            <div className="stat"><div className="v">6</div><div className="k">incident playbooks</div></div>
            <div className="stat"><div className="v">0</div><div className="k">LLM calls · cookies · trackers</div></div>
          </div>
        </section>
      )}

      {view === "personal" && (
        <section className="card pad anim-in">
          <div className="eyebrow">Personal &amp; Family</div>
          <h2>12 questions → a plan, not a score</h2>
          {step < PQ.length ? (
            <div className="stack" style={{ marginTop: 12 }} key={step}>
              <div className="row">
                <div className="progress" style={{ flex: "1 1 160px" }}><div style={{ width: `${(step / PQ.length) * 100}%` }} /></div>
                <span className="tiny muted mono">{step + 1} / {PQ.length}</span>
              </div>
              <div className="step-dots">{PQ.map((_, i) => <span key={i} className={i <= step ? "on" : ""} />)}</div>
              <p key={"q" + step} className="anim-in" style={{ margin: "12px 0" }}><b>{step + 1}.</b> {PQ[step].q}</p>
              <p className="muted small">{PQ[step].why}</p>
              <div className="row">
                <button className="glass-btn btn-sm" onClick={() => { setAnswers({ ...answers, [step]: "yes" }); setStep(step + 1); }}>Yes</button>
                <button className="glass-btn btn-sm btn-ghost" onClick={() => { setAnswers({ ...answers, [step]: "no" }); setStep(step + 1); }}>No / not sure</button>
              </div>
            </div>
          ) : (
            <div className="stack anim-in" style={{ marginTop: 12 }}>
              <h3>Your plan — {planKeys.length} {planKeys.length === 1 ? "action" : "actions"} to do</h3>
              <p className="muted small">A to-do list, not a safety score. Do them today; check them off as you go.</p>
              {planKeys.slice(0, 5).map((k) => (
                <div key={k} className="plan-item">
                  <div className="plan-check">✓</div>
                  <div className="plan-body">
                    <div className="plan-title">{ACTIONS[k].title} <span className="chip gray">{ACTIONS[k].chip}</span></div>
                    <div className="plan-why">{ACTIONS[k].why}</div>
                    <ol style={{ margin: "8px 0 0 18px", color: "var(--muted)", fontSize: ".88rem" }}>
                      {ACTIONS[k].steps.map((s, i) => <li key={i}>{s}</li>)}
                    </ol>
                  </div>
                </div>
              ))}
              <button className="glass-btn btn-sm btn-ghost" onClick={() => { setAnswers({}); setStep(0); }}>Retake the check</button>
            </div>
          )}
        </section>
      )}

      {view === "drill" && (
        <section className="card pad anim-in">
          <div className="eyebrow">Family drill</div>
          <h2>Practice one scam call — out loud</h2>
          <p className="muted small" style={{ margin: "6px 0 12px" }}>
            Announced exercise only: everyone knows it is training. One person reads the caller&apos;s
            lines; the others answer aloud. Results stay in this browser.
          </p>
          {!drill ? (
            <div className="stack">
              {SCENARIOS.map((s) => (
                <button key={s.id} className="mail-item" style={{ background: "none", border: "none", borderBottom: "1px solid var(--border)", textAlign: "left" }} onClick={() => setDrill({ scen: s.id, line: 0 })}>
                  <div className="mail-ava">{s.name.split(" ").map((w) => w[0]).join("").slice(0, 2)}</div>
                  <div style={{ flex: 1 }}>
                    <div className="mail-from">{s.name}</div>
                    <div className="mail-prev">{s.script.length} caller lines</div>
                  </div>
                  <span className="chip gray">Start</span>
                </button>
              ))}
            </div>
          ) : (
            (() => {
              const sc = SCENARIOS.find((x) => x.id === drill.scen)!;
              const done = drill.line >= sc.script.length;
              return (
                <div className="stack">
                  <div className="rpt-line"><b>{sc.caller}</b><span className="chip amber">announced drill</span></div>
                  {!done ? (
                    <>
                      <div className="mail-read" style={{ borderRadius: "var(--r2)", border: "1px solid var(--border2)" }}>
                        <div className="mail-body">&ldquo;{sc.script[drill.line]}&rdquo;</div>
                      </div>
                      <div className="row">
                        <button className="glass-btn btn-grad btn-sm" onClick={() => setDrill({ ...drill, line: drill.line + 1 })}>Play the next line</button>
                        <button className="glass-btn btn-sm btn-ghost" onClick={() => setDrill(null)}>End drill</button>
                      </div>
                    </>
                  ) : (
                    <>
                      <h3>Debrief</h3>
                      <ol style={{ margin: "4px 0 0 18px", color: "var(--muted)", fontSize: ".9rem" }}>
                        {sc.debrief.map((d, i) => <li key={i}>{d}</li>)}
                      </ol>
                      <div className="row">
                        <button className="glass-btn btn-grad btn-sm" onClick={() => window.print()}>Print this debrief</button>
                        <button className="glass-btn btn-sm btn-ghost" onClick={() => setDrill(null)}>Back to scenarios</button>
                      </div>
                    </>
                  )}
                </div>
              );
            })()
          )}
        </section>
      )}

      {view === "firsthour" && (
        <section className="card pad anim-in">
          <div className="eyebrow">If it already happened</div>
          <h2>The first hour</h2>
          <div className="stack" style={{ marginTop: 12 }}>
            {FIRST_HOUR.map(([t, w], i) => (
              <div className="plan-item" key={i}>
                <div className="plan-check" style={{ background: "rgba(20,184,166,.15)", color: "var(--teal2)", borderColor: "transparent" }}>{i + 1}</div>
                <div className="plan-body"><div className="plan-title">{t}</div><div className="plan-why">{w}</div></div>
              </div>
            ))}
          </div>
          <hr className="hr" />
          <h3>Where to report</h3>
          <div className="stack" style={{ marginTop: 10 }}>
            {REPORT_PAGES.map((r) => (
              <div className="rpt-line" key={r.c}>
                <b>{r.c}</b>
                <a className="small" href={r.u} target="_blank" rel="noopener noreferrer">{r.n}</a>
              </div>
            ))}
          </div>
        </section>
      )}

      {view === "seminar" && (
        <section className="card pad anim-in">
          <div className="eyebrow">Seminar kit · 30 minutes</div>
          <h2>Library seminar — printable agenda</h2>
          <div className="stack" style={{ marginTop: 12 }}>
            <div className="rpt-line"><b>0–5 min</b><span className="muted small">Welcome; why scam calls work (urgency, authority, secrecy).</span></div>
            <div className="rpt-line"><b>5–15 min</b><span className="muted small">Read one drill script aloud from the Family call drill section; audience answers.</span></div>
            <div className="rpt-line"><b>15–25 min</b><span className="muted small">The three family rules: code word, call-back, first-hour steps.</span></div>
            <div className="rpt-line"><b>25–30 min</b><span className="muted small">Hand out the code-word card; everyone writes their word and puts it away.</span></div>
          </div>
          <div className="row" style={{ marginTop: 14 }}>
            <button className="glass-btn btn-grad btn-sm" onClick={() => window.print()}>Print this agenda</button>
          </div>
          <p className="tiny muted" style={{ marginTop: 10 }}>No registration, no attendee list, nothing collected. Runs entirely offline from the downloadable kit file.</p>
        </section>
      )}

      {view === "commons" && (
        <section className="card pad anim-in">
          <div className="eyebrow">Steady Commons · small organizations</div>
          <h2>12-question self-assessment</h2>
          <p className="muted small" style={{ margin: "6px 0 12px" }}>
            For nonprofits, unions, clinics, cooperatives and newsrooms. A guided self-assessment, not a
            professional audit — every answer is yours, no benchmarking against others.
          </p>
          <div className="stack">
            {OQ.map((q, i) => (
              <div className="plan-item" key={i}>
                <div className="plan-check">{answers[100 + i] === "yes" ? "✓" : i + 1}</div>
                <div className="plan-body">
                  <div className="plan-title">{q.q}</div>
                  <div className="row" style={{ marginTop: 8 }}>
                    <button className="glass-btn btn-sm" onClick={() => setAnswers({ ...answers, [100 + i]: "yes" })} disabled={answers[100 + i] === "yes"}>Yes</button>
                    <span className="tiny muted">fix: {q.fix}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {view === "registry" && (
        <section className="card pad anim-in">
          <div className="eyebrow">Continuity registry</div>
          <h2>Service / Keyholder / Recovery method</h2>
          <div className="stack" style={{ marginTop: 10 }}>
            <div className="row">
              <input className="reg-input" placeholder="Service — e.g. Organization email (Google Workspace)" value={regInput.svc} onChange={(e) => setRegInput({ ...regInput, svc: e.target.value })} />
              <input className="reg-input" placeholder="Who has admin access" value={regInput.who} onChange={(e) => setRegInput({ ...regInput, who: e.target.value })} />
              <input className="reg-input" placeholder="Recovery method" value={regInput.rec} onChange={(e) => setRegInput({ ...regInput, rec: e.target.value })} />
              <button
                className="glass-btn btn-grad btn-sm"
                onClick={() => {
                  if (!regInput.svc) { toastBus.warn("Service name is empty", "name at least the service to track"); return; }
                  setRegistry([...registry, { ...regInput, when: new Date().toLocaleDateString() }]);
                  setRegInput({ svc: "", who: "", rec: "" });
                  toastBus.ok("Service registered", "row appears in the printable continuity report");
                }}
              >Add</button>
            </div>
            {registry.length > 0 ? (
              <div className="tbl-wrap">
                <table className="tbl">
                  <thead><tr><th>Service</th><th>Keyholder</th><th>Recovery method</th><th>Added</th><th>Staleness</th></tr></thead>
                  <tbody>
                    {registry.map((r, i) => {
                      const ageDays = Math.floor((Date.now() - new Date(r.when).getTime()) / 86400000);
                      const stale = ageDays > 90;
                      return (
                        <tr key={i}>
                          <td>{r.svc}</td><td>{r.who || "—"}</td><td>{r.rec || "—"}</td>
                          <td className="mono tiny">{r.when}</td>
                          <td>{stale ? <span className="chip amber">over 90 days — re-verify</span> : <span className="chip gray">{ageDays}d fresh</span>}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="q-hint"><div><b>No services registered yet.</b> If the person with admin access left tomorrow — how long would regaining control take? The registry answers precisely this.</div></div>
            )}
            <div className="row">
              <button className="glass-btn btn-sm" disabled={!registry.length} onClick={() => window.print()}>Print continuity report</button>
            </div>
          </div>
        </section>
      )}

      {view === "dns" && (
        <section className="card pad anim-in monitor">
          <div className="scan" />
          <div className="eyebrow">DNS email-auth check · read-only</div>
          <h2>SPF · DKIM · DMARC · MTA-STS</h2>
          <p className="muted small" style={{ margin: "6px 0 12px" }}>
            Client-initiated, read-only lookups via DNS-over-HTTPS (dns.google). No scan history, no
            third-party observatory — nothing about your domain is indexed anywhere by this check.
          </p>
          <div className="row">
            <input className="reg-input" style={{ maxWidth: 320 }} placeholder="yourdomain.org" value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} />
            <button className="glass-btn btn-grad btn-sm" onClick={runDnsCheck} disabled={dnsBusy}>{dnsBusy ? "Checking…" : "Run checks"}</button>
          </div>
          {dnsResults && (
            <div className="stack" style={{ marginTop: 14 }}>
              {Object.entries(dnsResults).map(([k, v]) => (
                <div className="rpt-line" key={k}>
                  <b>{k}</b>
                  <span>
                    <span className={`status-dot ${v.status.startsWith("found") ? "ok" : "warn"}`} />
                    {v.status}
                    <span className="tiny muted" style={{ marginLeft: 8 }}>{v.note}</span>
                  </span>
                </div>
              ))}
              <div className="q-hint"><div>Missing records are fix instructions, not a verdict. A missing DKIM selector does not prove DKIM is absent — selectors vary by provider. No history of this check is stored anywhere.</div></div>
            </div>
          )}
        </section>
      )}

      {view === "mcp" && (
        <section className="card pad anim-in" id="mcp-inspector" aria-labelledby="mcp-inspector-title">
          <div className="eyebrow">Steady Tripwire · Suite v3</div>
          <h2 id="mcp-inspector-title">MCP Schema &amp; Rug-Pull Inspector</h2>
          <p className="tiny muted" style={{ marginTop: 6 }}>
            For anyone who connects an AI assistant to MCP servers (tool servers): paste what the server
            lists in <span className="mono">tools/list</span>, or what a tool returned, and see whether a
            hidden instruction, a cross-tool shadow, invisible characters or an unapproved change is present.
            Pre-loaded with the published sample manifests — clean control <span className="mono">MC</span>,
            poisoned <span className="mono">M1–M4</span>, benign <span className="mono">MB1–MB4</span> — and
            a rug-pull pair whose SHA-256 pins differ.
          </p>
          <div style={{ marginTop: 12 }}>
            <McpInspector />
          </div>
          <p className="tiny muted" style={{ marginTop: 12 }}>
            The same rules run from a terminal: <span className="mono">node scripts/scan-mcp.mjs server.json</span>.
            Fixtures: <a href="/api/mcp-traps" className="mono">/api/mcp-traps</a> (CC BY 4.0).
          </p>
        </section>
      )}

      {view === "playbooks" && (
        <section className="card pad anim-in">
          <div className="eyebrow">Incident playbooks</div>
          <h2>Six printed-page playbooks</h2>
          <div className="stack" style={{ marginTop: 10 }}>
            {PLAYBOOKS.map((p) => (
              <div key={p.id} className="plan-item">
                <div className="plan-check">{p.t[0]}</div>
                <div className="plan-body">
                  <div className="plan-title">{p.t}</div>
                  <div className="plan-why">{p.d}</div>
                  <ol style={{ margin: "8px 0 0 18px", color: "var(--muted)", fontSize: ".88rem" }}>
                    {p.steps.map((s, i) => <li key={i}>{s}</li>)}
                  </ol>
                </div>
              </div>
            ))}
          </div>
          <button className="glass-btn btn-grad btn-sm" style={{ marginTop: 14 }} onClick={() => window.print()}>Print all playbooks</button>
        </section>
      )}
    </div>
  );
}
