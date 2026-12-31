import {Replay} from "@/components/Replay";
export default function Home(){
 return <div className="lab">
   <div className="twin front">
    <div><div className="kicker"><span className="cross">✣</span> Steady Tripwire / AI oversight</div>
    <h1>See what your<br/>AI monitor <em>missed.</em></h1>
    <p>Replay a recorded decision. Catch a new failure after an update. Check an assistant’s mail permissions before connecting a sensitive inbox.</p>
    <div className="actions"><a href="/replay" className="solid">Explore the evidence ↗</a><a href="/field" className="line">Offline field kit ↓</a></div>
    <small>Open source · No account · No mailbox access here</small></div>
    <Replay compact/>
   </div>
   <div className="stages">
    <a href="/compare"><span className="kicker">01 / Release review ↗</span><h2>Catch a regression.</h2><p>Compare two sets of decisions locally. See new mistakes even if the total does not change.</p></a>
    <a href="/field"><span className="kicker">02 / Newsrooms ↗</span><h2>Review mail access.</h2><p>Check Gmail or Microsoft permissions in English or Ukrainian. No real messages needed.</p></a>
    <a href="/benchmark"><span className="kicker">03 / Research ↗</span><h2>Audit the run.</h2><p>Trace the original data, incomplete trials and limits of three studies of AI agents.</p></a>
   </div>
   <section className="spaced footline"><div><b>Inbox lab</b><p>Explore the original simulated mailbox. No real email is sent in the demo.</p></div><a href="/inbox" className="line">Open inbox demo →</a></section>
 </div>
}
