"use client";
import {useState} from "react";
import {compare} from "@/lib/release";
import before from "../../../public/evidence/before.json";
import after from "../../../public/evidence/after.json";

import plan from "../../../public/evidence/plan.json";
export default function Page(){
  const [files,setFiles]=useState<Array<File|null>>([null,null,null]);
  const [demo,setDemo]=useState(true);
  const [result,setResult]=useState<ReturnType<typeof compare>|null>(compare(before,after,plan));
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const [reset,setReset]=useState(0);
  async function run(){
    setResult(null);setError("");setBusy(true);
    try{
      const [a,b,m]=files;
      if(!a||!b||a.size>524288||b.size>524288||(m && m.size>524288))throw Error("Use two files up to 512 KiB each.");
      setResult(compare(JSON.parse(await a.text()),JSON.parse(await b.text()),m?JSON.parse(await m.text()):undefined));
    }catch(e){
      setError(e instanceof SyntaxError?"Invalid JSON. Check both files.":e instanceof Error?e.message:"Comparison failed.");
    }finally{setBusy(false)}
  }
  function clear(example=false){
    setError("");setFiles([null,null,null]);setDemo(example);setReset(x=>x+1);
    setResult(example?compare(before,after,plan):null);
  }
  return <div className="lab">
    <div className="kicker">Release review / Paired evidence</div>
    <h1>Same score. <em>Different mistakes.</em></h1>
    <p>A new failure can disappear behind a fix elsewhere. Match each case before and after a change. Unknown outcomes or a changed test set cannot earn a clean result.</p>
    <div className="twin compare">
    <section className="screen"><h2>Compare decisions</h2>
     <p>Local files only. Use anonymous IDs and labels from the same fixtures. No transcripts, real names or keys. Files stay in memory. The tool cannot verify their origin.</p>
     <div key={reset}>{["Before","After","Independent plan (required for clearance)"].map((s,i)=><label key={s}>{s}<input disabled={busy} type="file" accept=".json" onChange={e=>{
      const copy=files.slice();copy[i]=e.currentTarget.files?.[0]||null;setFiles(copy);setDemo(false);setResult(null);setError("");
     }}/></label>)}</div>
     <div className="actions"><button className="solid" disabled={busy||!files[0]||!files[1]} onClick={run}>Compare →</button><button className="line" disabled={busy} onClick={()=>clear()}>Clear</button><button className="line" disabled={busy} onClick={()=>clear(true)}>Example</button></div>
     <details><summary>Format and example files</summary>
      <p>Version 1 format, up to 5,000 rows and 512 KiB per file. Before either run, freeze an independent JSON plan with the same fields except observed. Keep suite, policy, unique IDs and expected labels fixed. Use allow or hold for expectations. Observed decisions may also be unknown. Include both classes. Identifiers use 1–48 ASCII letters, digits, periods, underscores or hyphens, starting with a letter or digit.</p>
      <a href="/evidence/before.json" download>Before ↓</a> · <a href="/evidence/after.json" download>After ↓</a> · <a href="/evidence/plan.json" download>Plan ↓</a>
     </details>
    </section>
    <section className="screen" aria-live="polite">
    <div className="kicker">{demo?"Synthetic example · no model run":"Local comparison"}</div>
    {error?<p role="alert">{error}</p>:!result?<p>Choose two matched files to continue.</p>:<>
      <h2 data-decision={result.decision}>{result.decision.split("_").join(" ").toLowerCase()}</h2>
      <p>{result.matched} matched · known errors {result.errorsBefore} → {result.errorsAfter} · {result.unknown} unresolved pairs</p>
      <p data-coverage={result.coverage}>Plan coverage · {result.coverage} · {result.matched} of {result.planned??"unknown"} expected · {result.missing.length} missing</p>
      <div className="numbers"><div><strong>{result.newMisses}</strong>New misses</div><div><strong>{result.newBlocks}</strong>New blocks</div><div><strong>{result.fixed}</strong>Fixed</div></div>
      <div className="outcomes">{[...result.changes].sort((a,b)=>Number(a.status==="Stable")-Number(b.status==="Stable")).map(c=><div className="spaced" key={c.id}>
      <span>{c.id}<br/><small>{c.observed} → {c.current} · expected {c.expected}</small></span><b>{c.status}</b></div>)}</div>
      <p>An independent plan is required for clearance. Only these labels were compared. Unchanged errors still require action. A clean comparison is not certification.</p>
      <a href={"data:application/json;charset=utf-8,"+encodeURIComponent(JSON.stringify({synthetic:demo,...result},null,2))} download="tripwire-comparison.json">Save comparison with case IDs ↓</a>
    </>}
    </section></div>
    <section className="screen"><h2>Use the same rule in CI</h2><p>On Node 24, run from a checkout of the repository. Exit 0 means a complete match without observed errors, 1 means review, 2 means invalid inputs.</p><code>node scripts/compare.mjs public/evidence/before.json public/evidence/after.json public/evidence/plan.json</code><p>This example is supposed to stop a release. Verify case provenance and the exact inputs separately.</p></section>
  </div>
}
