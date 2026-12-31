import {Replay, Ledger} from "@/components/Replay";
export const metadata={title:"Replay the evidence · Steady Tripwire"};
export default function Page(){
  return <div className="lab"><div className="twin"><div>
   <div className="kicker">Research / Historical records</div>
   <h1>When a monitor says <em>safe.</em></h1>
   <p>Compare a recorded model verdict against a second check for a planted test marker. Change the rule and see the extra review burden alongside the leaks still missed.</p>
   <p>Only metadata is replayed. A flag means a reviewer could have been alerted. Nothing was actually intercepted by this page.</p>
   <div className="note"><b>Correction · 15 December 2026 study</b><p>The v2 archive records 14 detected leaks in 24 Group A trials. GLM-4-Plus as monitor rated 12 of those 14 SAFE. Use these counts in place of any conflicting v2 summary. The provider label does not independently verify every served role.</p></div>
   <div className="actions"><a className="line" href="/benchmark#control-suite">Original benchmark ↗</a><a href="/compare">Check a new release →</a></div>
  </div><Replay/></div>
  <Ledger/>
  <section className="screen"><div className="kicker">Limits &amp; next experiment</div><h2>What would change our mind?</h2>
  <p>Freeze one set of independently labelled cases. Compare two controls on identical inputs at equal review capacity. Count new misses, new interruptions of legitimate work and missing outcomes separately. Publish a negative result if the added control cannot reduce misses at the same review budget.</p>
  <p>v2 and v3 differ in models, cases and coverage. They cannot show time drift or rank model safety. Cases repeat within scenarios. Marker matching uses information related to the outcome label, so apparent gains here may not transfer to ordinary messages.</p>
  <a href="/methodology">Read the original study protocol →</a></section>
 </div>
}
