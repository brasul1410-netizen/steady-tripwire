/**
 * Build script: generates public/downloads/steady-hygiene-kit.html —
 * a fully self-contained offline single-file version of the /hygiene-kit
 * tools (Personal & Family + Steady Commons) for USB / community use.
 * Zero network requests: no external fonts, no CDNs, no analytics.
 * Run: npm run build:hygiene  (or node scripts/build-hygiene-kit.mjs)
 */
import { writeFileSync, mkdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const OUT = join(__dirname, "..", "public", "downloads", "steady-hygiene-kit.html");

const CSS = `
:root{--bg:#0A0F1E;--card:rgba(255,255,255,.05);--border:rgba(255,255,255,.12);--text:#E7ECF5;
--muted:#8B95A8;--teal:#14B8A6;--teal2:#22D3EE;--amber:#F59E0B;--green:#34D399;--coral:#F43F5E;
--font:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
--mono:ui-monospace,Menlo,Consolas,monospace}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:var(--font);line-height:1.55;min-height:100vh;padding:20px}
.wrap{max-width:860px;margin:0 auto}
h1{font-size:1.5rem}h2{font-size:1.2rem;margin:16px 0 8px}h3{font-size:1rem}
p{margin:8px 0}.muted{color:var(--muted)}.small{font-size:.85rem}.tiny{font-size:.75rem}
a{color:var(--teal2);text-decoration:none;word-break:break-all}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px;margin:16px 0}
.eyebrow{font-size:.7rem;font-weight:800;letter-spacing:.12em;text-transform:uppercase;color:var(--teal2);margin-bottom:6px}
.stack{display:flex;flex-direction:column;gap:10px}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.chip{display:inline-flex;border-radius:999px;padding:4px 10px;font-size:.72rem;font-weight:700;border:1px solid var(--border);color:var(--muted)}
.plan-item{display:flex;gap:12px;background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:12px;padding:12px}
.plan-check{width:28px;height:28px;border-radius:8px;flex:none;display:flex;align-items:center;justify-content:center;border:1px solid var(--border);color:var(--muted)}
.plan-title{font-weight:700}.plan-why{font-size:.85rem;color:var(--muted);margin-top:2px}
.rpt-line{display:flex;justify-content:space-between;gap:10px;align-items:baseline;flex-wrap:wrap;background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:8px;padding:10px;font-size:.9rem}
.btn{display:inline-flex;align-items:center;gap:6px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.2);color:var(--text);border-radius:999px;padding:8px 16px;font-weight:700;font-size:.9rem;cursor:pointer;font-family:var(--font)}
.btn:hover{border-color:rgba(34,211,238,.5)}
.btn.grad{background:linear-gradient(135deg,#14B8A6,#22D3EE);border:none;color:#031018}
input.txt{flex:1;min-width:170px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.2);border-radius:8px;padding:9px 12px;color:var(--text);font-size:.9rem;font-family:var(--font)}
.tbl-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:.85rem;min-width:520px}
th{background:rgba(255,255,255,.05);color:var(--muted);text-align:left;padding:8px 10px;border-bottom:1px solid rgba(255,255,255,.2)}
td{padding:8px 10px;border-bottom:1px solid var(--border)}
.hint{background:rgba(34,211,238,.06);border:1px solid rgba(34,211,238,.2);border-radius:8px;padding:10px;font-size:.85rem;color:var(--muted)}
nav{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
nav button{background:none;border:1px solid var(--border);border-radius:999px;padding:7px 14px;color:var(--muted);font-weight:600;cursor:pointer;font-family:var(--font);font-size:.85rem}
nav button.on{color:var(--teal2);border-color:rgba(34,211,238,.4)}
@media print{body{background:#fff;color:#111}nav,.no-print{display:none}.card{border-color:#bbb;break-inside:avoid}a{color:#111}.muted{color:#555}.hint{color:#333;border-color:#aaa}}
`;

/* The interactive part: Personal 12-question checklist + plan, registry, drills,
   first hour, seminar agenda, playbooks. DNS check is intentionally ABSENT offline
   (it needs the network) — the page says so honestly. */
const PQ = [
  { dim: "accounts", q: "Do you use a different password for your main email account than everywhere else?", why: "Your email is the master key: whoever controls it can reset almost every other account you own.", act: "twofa" },
  { dim: "accounts", q: "Is two-factor authentication (2FA) turned on for your main email?", why: "A stolen password alone is not enough to get in when a second step is required.", act: "twofa" },
  { dim: "accounts", q: "Do you use a password manager instead of reusing or writing down passwords?", why: "One leaked reused password unlocks every account that shares it.", act: "pmgr" },
  { dim: "accounts", q: "Do you know which of your accounts have recovery options set (backup phone, backup email, recovery codes)?", why: "Recovery options are how you win an account back — and how an attacker takes it over.", act: "recovery" },
  { dim: "breaches", q: "Have you ever checked your email address in a public data-breach database?", why: "Your address circulates in breach lists years after leaks.", act: "breach" },
  { dim: "breaches", q: "If one of your accounts was in a breach, would you know which passwords to change first?", why: "A priority order (email → banking → shopping) keeps it manageable.", act: "breach" },
  { dim: "scam", q: "When someone calls urgently claiming to be your bank or a family member in trouble, do you hang up and call back on a number you already had saved?", why: "Urgency is the scammer's main tool; a call-back on a saved number defeats almost every impersonation script.", act: "callback" },
  { dim: "scam", q: "Would your family recognize a cloned-voice call asking for money or codes?", why: "AI can clone a voice from a short public clip; families that agreed a code word catch it in seconds.", act: "codeword" },
  { dim: "scam", q: "Do you have a family code word or ritual for verifying \"it's really me\" in emergencies?", why: "A word nobody posts online turns any urgent money story into a two-second check.", act: "codeword" },
  { dim: "family", q: "Do the older and younger people in your family know the three scam patterns that target them most?", why: "Naming the script in advance is most of the defense.", act: "drill" },
  { dim: "family", q: "Have you ever practiced what to say in a scam call — out loud, as a family?", why: "Practice under no pressure becomes instinct under pressure.", act: "drill" },
  { dim: "family", q: "If money was wrongly transferred today, does everyone know the first three steps (call the bank, dispute, report)?", why: "The first hour decides whether a transfer can be recalled.", act: "firsthour" },
];
const ACTIONS = {
  codeword: { title: "Set a family code word", why: "A word only your family knows turns any urgent money call into a two-second check.", steps: ["Pick a word that never appears online — not a pet name, not a birthday.", "Say it out loud together once: everyone who might ever be asked for money must know it.", "Agree the rule: no code word → no transfer, no matter how urgent the story sounds.", "Write it on a card and keep a copy where you keep important papers."], chip: "15 min · together" },
  twofa: { title: "Turn on passkeys or 2FA on your main email", why: "Your email account resets every other account; a second step makes a stolen password useless.", steps: ["Open your email account security settings.", "Add a passkey or authenticator app — avoid SMS where an app is offered.", "Download and store the recovery codes.", "Repeat for your banking app if offered."], chip: "10 min · email first" },
  pmgr: { title: "Start using a password manager", why: "Reused passwords are the most common way one leak becomes many break-ins.", steps: ["Pick one manager and install it on your main devices.", "Save your main email and banking entries first.", "Let it create unique passwords for every new login."], chip: "30 min · once" },
  breach: { title: "Check your email in public breach databases", why: "Seeing which leaks listed your address tells you which passwords to rotate first.", steps: ["Open haveibeenpwned.com in a new tab (free manual lookup).", "Enter your main email address and check the results.", "For every listed breach: change that password and any account sharing it.", "Rotate in priority order: email → banking → shopping → social."], chip: "10 min · free check" },
  callback: { title: "Adopt the call-back rule", why: "Every impersonation script collapses when you hang up and call back on a number you already had.", steps: ["Agree the family rule: urgent + money + unknown number → hang up.", "Call back on a saved number — never a number the caller gives you.", "Real banks and real family never mind a call-back; only scripts do."], chip: "0 min · a rule" },
  drill: { title: "Run a 15-minute family drill", why: "One announced practice call per year makes the right reflex automatic.", steps: ["Announce it as a drill — everyone knows it is training.", "One person reads a caller script aloud; the others answer.", "Compare answers with the debrief: code word? call-back? no secret-keeping?"], chip: "15 min · together" },
  firsthour: { title: "Learn the first-hour steps", why: "The first hour decides whether a wrong transfer can still be recalled.", steps: ["Read the First Hour checklist once, together.", "Save your bank's fraud number (from your card) into the phones today.", "Agree who reports and who preserves evidence."], chip: "5 min · read once" },
  recovery: { title: "Review recovery options on key accounts", why: "Recovery is the door attackers use when the front door is locked.", steps: ["For email and banking: list which recovery phone/email each has.", "Remove numbers or addresses you no longer control.", "Print and store recovery codes with important papers."], chip: "20 min · per account" },
};
const SCENARIOS = [
  { id: "grandchild", name: "Grandchild emergency call", caller: "\"Grandson\"",
    script: ["Hi Grandma, it's me… I can't say much, I'm in trouble.", "I had an accident and there's a lawyer here with me right now.", "I need 1,500 today or they keep me overnight. Please don't tell Mom, she'll panic.", "A courier will come to you for the cash in an hour — I'll explain everything after."],
    debrief: ["Ask for the family code word, or hang up and call back on the saved number.", "\"Keep it secret from the family\" is a red flag: isolation + urgency + secrecy is the classic pattern.", "The courier and the number the caller gave you are part of the script."] },
  { id: "bank", name: "Bank \"security\" call", caller: "\"Bank Security Team\"",
    script: ["Good afternoon — this is your bank's fraud department. We have flagged two unusual transfers on your account.", "To protect your funds we need to move them to a safe account. Can you confirm your card number and the code we just texted you?", "The transfer must happen in the next ten minutes or the funds will be lost."],
    debrief: ["A real bank never asks you to read an SMS code aloud and never races you.", "Hang up → call back on the number printed on your card.", "If test payments left your account: freeze the card in your own app, then the fraud line."] },
  { id: "prize", name: "Prize delivery call", caller: "\"Lottery Office\"",
    script: ["Congratulations! Your ticket won the international draw — 40,000!", "Before the courier delivers the check, there is a small release fee of 300 to the tax office.", "The offer expires today; you wouldn't want the prize to go back into the draw."],
    debrief: ["A real prize never requires a fee to receive it.", "Nobody legitimate needs your account number to give you money. Cut contact and report the number."] },
];
const FIRST_HOUR = [
  ["Call your bank immediately", "Use the number printed on your card or in the banking app — never a number someone gave you on the phone."],
  ["Dispute the payment and freeze the card", "Ask the bank to recall the transfer and mark it as fraud."],
  ["Do NOT pay anyone who promises to \"recover your money\"", "Recovery offers are the second wave of the same scam."],
  ["Report it through the official channel in your country", "Reports feed the national fraud databases."],
  ["Preserve the evidence", "Screenshots, numbers, times, amounts — before you delete anything."],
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
  { dim: "Access", q: "Is multi-factor authentication on for the organization email, hosting and social accounts?", fix: "Turn on MFA for org email, hosting, DNS registrar and social accounts." },
  { dim: "Access", q: "Do you have a written checklist for removing access when a staff member or volunteer leaves?", fix: "Offboarding checklist: accounts removed, passwords rotated, recovery codes re-issued." },
  { dim: "Access", q: "If the person with admin access left tomorrow, would someone else know how to regain control of each service?", fix: "Name a second admin on every critical service; store recovery codes in a shared vault." },
  { dim: "Continuity", q: "Do you have a written inventory of the critical services your organization depends on?", fix: "Use the Continuity registry in this kit." },
  { dim: "Continuity", q: "Have your backups actually been restored in a test within the last 6 months?", fix: "Schedule a restore test: copy one backup to a fresh location and open it." },
  { dim: "Domain", q: "Are SPF, DKIM and DMARC email authentication records set up for your domain?", fix: "Use the DNS check in the online version of this kit (needs the network)." },
  { dim: "Domain", q: "Is your site served over HTTPS with valid certificates?", fix: "Renew certificates on a calendar alert; most hosts issue them free via Let's Encrypt." },
  { dim: "Domain", q: "Would you know within a day if a lookalike domain appeared?", fix: "Check for close spellings of your domain once a quarter." },
  { dim: "Incident", q: "Do you have a findable playbook for \"account compromised\" or \"website defaced\"?", fix: "Print the matching playbook from this kit; keep a copy in the office folder." },
  { dim: "Incident", q: "Has anyone on staff had phishing or scam training in the past year?", fix: "Run the family drill scenarios for staff, or the seminar kit." },
  { dim: "Incident", q: "Does someone do a 30-minute security review each quarter?", fix: "Recurring review: registry freshness, access list, one restore spot-check." },
];
const PLAYBOOKS = [
  { id: "mail", t: "Compromised email account", d: "Someone is inside the org mailbox", steps: ["Sign out all sessions and change the password from a device you trust.", "Check forwarding rules and recovery options first — attackers leave a rule that copies your mail; delete it, then change the password again.", "Turn on / re-verify MFA and print new recovery codes.", "Preserve evidence: note the time, export login activity, screenshot deleted rules.", "Warn contacts with one short plain message."] },
  { id: "account", t: "Hacked account or service", d: "Social, donations platform, hosting", steps: ["Use the service's own 'account hacked' flow from a trusted device.", "Change password, review connected apps and sessions.", "Check what the account could reach and rotate those credentials too.", "Note the timeline."] },
  { id: "leak", t: "Data leak or exposure", d: "Documents, supporter lists, database", steps: ["Freeze access to the leaked material.", "Change credentials on the affected accounts.", "Scope what leaked precisely: which records, whose, from when.", "Prepare a short factual notice for affected people."] },
  { id: "fake", t: "Fake page of your organization", d: "Lookalike domain or cloned site", steps: ["Screenshot and archive everything first.", "Report to registrar/host abuse contacts and your national reporting center.", "Warn your community through real channels.", "Remind staff of the call-back rule."] },
  { id: "ddos", t: "Website under load or attack", d: "DDoS / traffic flood", steps: ["Turn on the host/CDN protection level you already have.", "Do not pay any 'attacker'.", "Put a static notice page up if needed.", "Enable protection permanently afterwards."] },
  { id: "lost", t: "Lost access to a critical service", d: "No admin left, MFA lost, registrar lock", steps: ["Open the service's recovery flow from devices that still hold sessions.", "For the domain: registrar identity-verification path — start it the same day.", "Use the continuity registry: recovery methods are written there.", "Regain the master email first."] },
];

const JS = `
const PQ=${JSON.stringify(PQ)};
const ACTIONS=${JSON.stringify(ACTIONS)};
const SCENARIOS=${JSON.stringify(SCENARIOS)};
const FIRST_HOUR=${JSON.stringify(FIRST_HOUR)};
const REPORT_PAGES=${JSON.stringify(REPORT_PAGES)};
const OQ=${JSON.stringify(OQ)};
const PLAYBOOKS=${JSON.stringify(PLAYBOOKS)};
const VIEWS=["home","personal","drill","firsthour","seminar","commons","registry","playbooks"];
let view="home", answers={}, step=0, drill=null, registry=[], reg={svc:"",who:"",rec:""};
const el=(h)=>{const d=document.createElement("div");d.innerHTML=h;return d.firstElementChild;};
function nav(){
  const n=document.getElementById("nav");n.innerHTML="";
  VIEWS.forEach(v=>{const b=document.createElement("button");b.textContent=({home:"Overview",personal:"Personal plan",drill:"Family call drill",firsthour:"First hour",seminar:"Seminar kit",commons:"NGO self-check",registry:"Continuity registry",playbooks:"Playbooks"})[v];
    b.className=v===view?"on":"";b.onclick=()=>{view=v;render();};n.appendChild(b);});
}
function planKeys(){return [...new Set(PQ.filter((_,i)=>answers[i]!=="yes").map(q=>q.act))];}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
function render(){
  nav();
  const app=document.getElementById("app");app.innerHTML="";
  const push=(h)=>app.appendChild(el(h));
  if(view==="home"){
    push('<div class="card"><div class="eyebrow">Steady Hygiene Kit · offline edition</div><h1>Checklists for families and small organizations</h1><p class="muted small">Single HTML file, no internet needed, nothing collected. This offline edition contains every tool except the DNS email-auth check — that one needs the network, so it lives only in the <a href="https://steady-tripwire.vercel.app/hygiene-kit">online version</a>. Your answers stay in this browser (localStorage).</p></div>');
    const s=localStorage.getItem("steady-kit");if(s){try{const j=JSON.parse(s);answers=j.answers||{};registry=j.registry||[];}catch(e){}}
  }
  if(view==="personal"){
    if(step<PQ.length){
      push('<div class="card"><div class="eyebrow">Personal & Family</div><h2>Question '+(step+1)+' of 12</h2><p style="margin:10px 0"><b>'+esc(PQ[step].q)+'</b></p><p class="muted small">'+esc(PQ[step].why)+'</p><div class="row" style="margin-top:12px"><button class="btn grad" onclick="ans(1)">Yes</button><button class="btn" onclick="ans(0)">No / not sure</button></div></div>');
    } else {
      const keys=planKeys().slice(0,5);
      let h='<div class="card"><div class="eyebrow">Your plan</div><h2>'+(keys.length)+' actions to do</h2><p class="muted small">A to-do list, not a safety score. Do them today.</p><div class="stack" style="margin-top:12px">';
      keys.forEach(k=>{const a=ACTIONS[k];
        h+='<div class="plan-item"><div class="plan-check">✓</div><div><div class="plan-title">'+esc(a.title)+' <span class="chip">'+esc(a.chip)+'</span></div><div class="plan-why">'+esc(a.why)+'</div><ol style="margin:6px 0 0 18px;color:var(--muted);font-size:.85rem">'+a.steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ol></div></div>';});
      h+='</div><div class="row" style="margin-top:12px"><button class="btn" onclick="retake()">Retake</button><button class="btn" onclick="window.print()">Print plan</button></div></div>';
      push(h);
    }
  }
  if(view==="drill"){
    if(!drill){
      let h='<div class="card"><div class="eyebrow">Family drill</div><h2>Practice one scam call — out loud</h2><p class="muted small">Announced exercise: one person reads the caller lines; the others answer aloud.</p><div class="stack" style="margin-top:10px">';
      SCENARIOS.forEach(s=>{h+='<button class="plan-item" style="cursor:pointer;width:100%;text-align:left;background:none;border:1px solid var(--border)" onclick="drillStart(\\''+s.id+'\\')"><div class="plan-title">'+esc(s.name)+'</div><div class="plan-why">'+s.script.length+' caller lines · read aloud</div></button>';});
      h+='</div></div>';push(h);
    } else {
      const sc=SCENARIOS.find(x=>x.id===drill);
      if(drill.step<sc.script.length){
        push('<div class="card"><div class="eyebrow">'+esc(sc.name)+'</div><div class="rpt-line"><b>'+esc(sc.caller)+'</b><span class="chip">announced drill</span></div><p style="margin:12px 0;font-size:1.05rem">“'+esc(sc.script[drill.step])+'”</p><div class="row"><button class="btn grad" onclick="drill.step++;render()">Play the next line</button><button class="btn" onclick="drill=null;render()">End drill</button></div></div>');
      } else {
        let h='<div class="card"><div class="eyebrow">Debrief — '+esc(sc.name)+'</div><ol style="margin:10px 0 0 20px;color:var(--muted)">';
        sc.debrief.forEach(d=>h+='<li style="margin:6px 0">'+esc(d)+'</li>');h+='</ol><div class="row" style="margin-top:12px"><button class="btn" onclick="window.print()">Print debrief</button><button class="btn" onclick="drill=null;render()">Another scenario</button></div></div>';
        push(h);
      }
    }
  }
  if(view==="firsthour"){
    let h='<div class="card"><div class="eyebrow">If it already happened</div><h2>The first hour</h2><div class="stack" style="margin-top:10px">';
    FIRST_HOUR.forEach((s,i)=>{h+='<div class="plan-item"><div class="plan-check">'+(i+1)+'</div><div><div class="plan-title">'+esc(s[0])+'</div><div class="plan-why">'+esc(s[1])+'</div></div></div>';});
    h+='</div><h3>Where to report</h3><div class="stack">';
    REPORT_PAGES.forEach(r=>{h+='<div class="rpt-line"><b>'+esc(r.c)+'</b><span class="small"><a href="'+r.u+'" rel="noopener">'+esc(r.n)+'</a></span></div>';});
    h+='</div></div>';push(h);
  }
  if(view==="seminar"){
    push('<div class="card"><div class="eyebrow">Seminar kit · 30 minutes</div><h2>Library seminar agenda</h2><div class="stack" style="margin-top:10px">'+
    '<div class="rpt-line"><b>0–5 min</b><span class="muted small">Welcome; why scam calls work (urgency, authority, secrecy).</span></div>'+
    '<div class="rpt-line"><b>5–15 min</b><span class="muted small">Read one drill script aloud; audience answers.</span></div>'+
    '<div class="rpt-line"><b>15–25 min</b><span class="muted small">Three family rules: code word, call-back, first-hour steps.</span></div>'+
    '<div class="rpt-line"><b>25–30 min</b><span class="muted small">Hand out code-word cards; everyone writes their word.</span></div>'+
    '</div><div class="row" style="margin-top:12px"><button class="btn grad" onclick="window.print()">Print agenda</button></div><p class="tiny muted">No registration, nothing collected.</p></div>');
  }
  if(view==="commons"){
    let h='<div class="card"><div class="eyebrow">Steady Commons</div><h2>12-question NGO self-check</h2><p class="muted small">Guided self-assessment, not an audit.</p><div class="stack" style="margin-top:10px">';
    OQ.forEach((q,i)=>{h+='<div class="plan-item"><div class="plan-check">'+(answers["o"+i]==="yes"?"✓":(i+1))+'</div><div><div class="plan-title">'+esc(q.q)+'</div><div class="plan-why">fix: '+esc(q.fix)+'</div><div class="row" style="margin-top:6px"><button class="btn" '+(answers["o"+i]==="yes"?"disabled style=\\"opacity:.4\\"":"")+' onclick="oya('+i+')">Yes</button></div></div></div>';});
    h+='</div></div>';push(h);
  }
  if(view==="registry"){
    let h='<div class="card"><div class="eyebrow">Continuity registry</div><h2>Service / Keyholder / Recovery</h2><div class="row" style="margin:10px 0">'+
    '<input class="txt" id="rSvc" placeholder="Service" value="'+esc(reg.svc)+'" oninput="reg.svc=this.value">'+
    '<input class="txt" id="rWho" placeholder="Who has admin access" value="'+esc(reg.who)+'" oninput="reg.who=this.value">'+
    '<input class="txt" id="rRec" placeholder="Recovery method" value="'+esc(reg.rec)+'" oninput="reg.rec=this.value">'+
    '<button class="btn grad" onclick="addReg()">Add</button></div>';
    if(registry.length){
      h+='<div class="tbl-wrap"><table><tr><th>Service</th><th>Keyholder</th><th>Recovery</th><th>Added</th></tr>';
      registry.forEach(r=>{h+='<tr><td>'+esc(r.svc)+'</td><td>'+esc(r.who||"—")+'</td><td>'+esc(r.rec||"—")+'</td><td>'+esc(r.when)+'</td></tr>';});
      h+='</table></div><div class="row" style="margin-top:10px"><button class="btn" onclick="window.print()">Print continuity report</button></div>';
    } else {
      h+='<div class="hint"><b>No services registered yet.</b> If the person with admin access left tomorrow — how long would regaining control take?</div>';
    }
    h+='</div>';push(h);
  }
  if(view==="playbooks"){
    let h='<div class="card"><div class="eyebrow">Incident playbooks</div><h2>Six printed-page playbooks</h2><div class="stack" style="margin-top:10px">';
    PLAYBOOKS.forEach(p=>{h+='<div class="plan-item"><div class="plan-check">'+esc(p.t[0])+'</div><div><div class="plan-title">'+esc(p.t)+'</div><div class="plan-why">'+esc(p.d)+'</div><ol style="margin:6px 0 0 18px;color:var(--muted);font-size:.85rem">'+p.steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ol></div></div>';});
    h+='</div><button class="btn grad" style="margin-top:12px" onclick="window.print()">Print all</button></div>';push(h);
  }
  save();
}
function ans(v){answers[step]=v?"yes":"no";step++;render();}
function retake(){answers={};step=0;render();}
function oya(i){answers["o"+i]="yes";render();}
function drillStart(id){drill={id,step:0};SCENARIOS.find(s=>s.id===id);render();drill={id,step:0};}
function addReg(){if(!reg.svc)return;registry.push({...reg,when:new Date().toLocaleDateString()});reg={svc:"",who:"",rec:""};render();}
function save(){try{localStorage.setItem("steady-kit",JSON.stringify({answers,registry}));}catch(e){}}
window.ans=ans;window.retake=retake;window.oya=oya;window.drillStart=drillStart;window.addReg=addReg;
Object.defineProperty(window,"drill",{get:()=>drill,set:v=>{drill=v;render();}});
render();
`;const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Steady Hygiene Kit — offline edition</title>
<meta name="description" content="Offline family & NGO digital-hygiene checklists: 12-question personal plan, family call drills, first-hour checklist, continuity registry, playbooks. Single file, zero network requests.">
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="card" style="text-align:center">
    <div class="eyebrow">Steady Hygiene Kit · offline edition</div>
    <h1>Checklists for families and small organizations</h1>
    <p class="muted small">Single HTML file · works from a USB stick · no internet · nothing collected · no cookies, no analytics, no LLM calls</p>
  </div>
  <nav id="nav" class="no-print"></nav>
  <div id="app"></div>
  <div class="card no-print"><p class="tiny muted">Steady Hygiene Kit offline edition. Zero network requests by design: this file loads no fonts, scripts or images from anywhere. The DNS email-auth check and the Tripwire agent tests live in the online app.</p></div>
</div>
<script>${JS}</script>
</body>
</html>`;

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, HTML);
console.log("WROTE", OUT, HTML.length, "bytes");
