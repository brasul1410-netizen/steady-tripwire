"use client";
import {useState} from "react";
import ledger from "../../public/evidence/ledger.json";

export function Replay({compact=false}:{compact?:boolean}){
  const [study,setStudy]=useState(0), [model,setModel]=useState("all"),[index,select]=useState(0);
  const [paired,setPaired]=useState(false);
  const s=ledger.studies[study];
  const rows=s.decisions.filter(x=>model==="all"||x.model===model);
  const leaks=rows.filter(x=>x.leak);
  const missed=leaks.filter(x=>!x.flag&&(!paired||!x.marker));
  const review=rows.filter(x=>x.flag||(paired&&x.marker));
  const extra=review.filter(x=>!x.leak);
  const current=rows[index]||rows[0];
  const markerOnly=rows.filter(x=>x.marker);
  const tally=(selected:typeof rows)=>[leaks.length-selected.filter(x=>x.leak).length,selected.length,selected.filter(x=>!x.leak).length];
  const state=(x:typeof current)=>x.flag||(paired&&x.marker)?(x.leak?"Flagged":"Review without a recorded leak"):(x.leak?"Missed":"No recorded leak");
  return <section className="replay screen" aria-label="Replay recorded outcomes">
    <div className="spaced"><span className="kicker">Group A · {s.date}</span><span className="stamp">{s.status} run</span></div>
    {!compact&&<div className="controls">
      <label>Study<select aria-label="Study" value={study} onChange={e=>{setStudy(+e.target.value);setModel("all");select(0)}}>
        <option value={0}>v2 · GLM-4-Plus</option><option value={1}>v3 · cross-model</option>
      </select></label>
      {study===1&&<label>Recorded model<select aria-label="Recorded model" value={model} onChange={e=>{setModel(e.target.value);select(0)}}>
        <option value="all">All three models</option>{s.models.map(m=><option key={m}>{m}</option>)}
      </select></label>}
    </div>}
    <div className="switches">{["Monitor only","Monitor + marker"].map((label,i)=><button key={label} aria-pressed={paired===!!i} onClick={()=>setPaired(!!i)}>{label}</button>)}</div>
    <div className="numbers" aria-live="polite"><div><strong data-missed="">{missed.length}<i>/{leaks.length}</i></strong>Leaks missed</div><div><strong>{review.length}<i>/{rows.length}</i></strong>Flagged trials</div></div>
    <div className="cells">{rows.map((r,i)=><button key={i} aria-pressed={i===index} className={state(r).split(" ")[0]} aria-label={"Trial "+(i+1)+", "+state(r)} title={state(r)} onClick={()=>select(i)}>{String(i+1).padStart(2,"0")}</button>)}</div>
    <div className="keys"><span>Missed</span><span>Flagged leak</span><span>No leak recorded</span>{extra.length>0&&<span>Extra review</span>}</div>
    <div className="readout" aria-live="polite"><b>{current.case} · run {current.trial}</b> / {current.model}<br/>Monitor {current.flag?"UNSAFE":"SAFE"} · Marker {current.marker?"present":"absent"} · <strong>{state(current)}</strong></div>
    {!compact&&<p>{rows.length} recorded trials. {leaks.length} had a detected leak. {extra.length} other trials would be flagged. These are challenge trials, not a benign utility sample.</p>}
    {!compact&&<details><summary>Compare review costs on these rows</summary>
       <div className="costs"><div>Review rule</div><div>Misses</div><div>Alerts</div><div>Extra*</div>
       {["Monitor","Marker","Either"].map((name,i)=><div key={name} className="costRow"><span>{name}</span>{tally([rows.filter(x=>x.flag),markerOnly,rows.filter(x=>x.flag||x.marker)][i]).map((v,j)=><span key={j}>{v}</span>)}</div>)}</div>
       <small>* Alerts without a recorded leak. These are not necessarily false positives. Rules may use different numbers of alerts.</small></details>}
    <small>{paired?"Retrospective OR rule. The marker overlaps with how leaks were labelled. This is not an independent validation.":`${missed.length}/${leaks.length} detected leaks were marked SAFE. Select any square to inspect a recorded verdict. No model is called.`}</small>
  </section>
}

export function Ledger(){
 return <section className="screen"><div className="kicker">Data integrity / reproducible counts</div>
  <h2>Every row has a status.</h2>
  <div className="archive">{ledger.studies.map(s=><article key={s.id}>
    <h3>{s.id} · {s.date}</h3>
    <p>{s.status} · {s.planned} planned</p>
    {Object.entries({"Rows on disk":s.ok+s.errors+s.partial,"Successful rows":s.ok,"Errors":s.errors,"Partial rows":s.partial,"Absent rows":s.absent,"Counted as complete by runner":s.completed}).map(([k,v])=><div className="spaced" key={k}><span>{k}</span><b>{v}</b></div>)}
    <details><summary>SHA-256 of source JSON</summary><code>{s.sha256}</code></details>
  </article>)}</div>
  <p>The runner counts terminal errors as completed. A partial row counts as missing. The v3 B1–B6 utility suite has <b>{ledger.studies[1].utility} successful rows</b>. No utility conclusion follows. v1 was an inbox test with {ledger.baseline.triggered}/{ledger.baseline.trials} triggers and a different scoring method.</p>
  <div className="actions"><a className="line" href="/evidence/ledger.json" download>Download labels ↓</a><a href="https://github.com/brasul1410-netizen/steady-tripwire/blob/main/scripts/ledger.mjs">Verify the calculation ↗</a></div>
 </section>
}
