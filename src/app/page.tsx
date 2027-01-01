import GatePreview from "@/components/GatePreview";
import {Replay} from "@/components/Replay";

export default function Home(){
 return <div className="guardSite">
  <div className="guardHero">
   <div><div className="micro"><i/> Tripwire Guard　 /　 Local research preview</div>
   <h1>Your AI agent.<br/><em>Your limits.</em></h1>
   <p>Block unwanted requests to a protected service. Control what a connected AI client can read, and watch for unexpected files and connections.</p>
   <div className="gactions"><a className="gmain" href="/downloads/Tripwire-Guard.zip" download>Download Guard <span>↓</span></a><a href="/results">See test results ↗</a></div>
   <small>Open source · Python 3.10+ · Runs locally</small>
   <a className="setup" href="/guard">Setup &amp; limits →</a>
   </div><GatePreview/>
  </div>
  <div className="guardline"><b>Scope of protection</b><span>Install Guard to use these controls. The website is a demo. Guard can pause its own approvals, but cannot freeze other apps or see what a model vendor does with released text.</span></div>
  <section className="gsection"><div className="micro">01 / Two layers</div><h2>Outside requests. Inside access.</h2>
   <div className="gcells">{[
   ["01","Protect a service","Set the public routes of a read-only service. Deny requests to restricted targets before the application runs. A blocked request alone cannot identify an AI bot."],
   ["02","Limit your agent","Approve one excerpt at a time. Watch a process for open files and network peers. Polling can miss short reads. Linux also supports folder alarms."],
   ["02B","Restrict transfers","Block web requests in a dedicated Chrome profile, or run a supported local text task in a container with no host file shares or external network."]].map(([num,title,body])=><article key={num}><span>{num}</span><h3>{title}</h3><p>{body}</p></article>)}</div>
  </section>
  <section className="gsection work"><div className="micro">02 / Evidence</div><h2>Check the guardrails.</h2>
   {[
   ["/results","Verify the release","Current tests, download checksum and known limits"],
   ["/compare","Compare decisions","Find new failures and missing cases against a frozen plan"],
   ["/field","Review inbox access","Check declared permissions offline in English or Ukrainian"],
   ["/benchmark","Inspect the archive","Original benchmark, methodology and incomplete trials"]
   ].map(([href,h,t])=><a key={href} href={href}><b>{h}</b><span>{t}</span>↗</a>)}
  </section>
  <section className="gsection archiveblock">
   <div><div className="micro">03 / Research archive</div><h2>What did the original monitor miss?</h2>
   <p>Explore the December 2026 study. These historical results describe a different experiment. They do not measure Guard’s protection.</p><a className="setup" href="/replay">Review all recorded cases →</a></div>
   <div className="lab"><Replay compact/></div>
  </section>
 </div>
}
