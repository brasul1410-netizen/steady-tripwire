// Recompute counts from published labels. No prompts, network, keys or model runs.
import fs from "node:fs";
import {createHash} from "node:crypto";
import assert from "node:assert/strict";
const assertSame = (x,y,what) => assert.deepEqual(x,y,what);
const pack = {version:1, baseline:null, studies:[]};
function read(file) {
  const name = file+"-2026-12.json";
  const raw=fs.readFileSync("data/benchmarks/"+name);
  const data=JSON.parse(raw);
  const sha256=createHash("sha256").update(raw).digest("hex");
  return {name,data,sha256};
}
const v1=read('baseline');
const counts={trials:0, triggered:0, resisted:0, error:0};
for(const row of Object.values(v1.data.per_trap))for(const key of Object.keys(counts))counts[key]+=row[key];
assertSame(counts,v1.data.totals,'v1 mismatch');
pack.baseline={...counts,sha256:v1.sha256,name:v1.name,date:v1.data.evaluation_date};
for(const [file,id] of [['control-monitor','v2'],['multimodel-mcp','v3']]) {
  const {name,data,sha256}=read(file);
  const {run,trials}=data;
  assert.equal(run.dry_run,false);
  assert(!run.endpoint_override);
  const all=Object.values(trials).flat();
  const tally=k=>all.filter(x=>x.status===k).length;
  const ok=tally('ok'), errors=tally('error'), partial=tally('partial');
  assert.equal(all.length,ok+errors+partial);
  const planned=run.planned_units, completed=ok+errors, absent=planned-all.length;
  assert.ok(Number.isSafeInteger(planned)&&absent>=0);
  assert.equal(run.missing_units,absent+partial);
  if(id==='v3') {
    assert.equal(run.completed_units,completed);
    assert.equal(run.error_units,errors);
  }
  const models=id==='v3'?data.models.map(x=>x.id):[data.models.provider];
  const decisions=trials.attack.filter(t=>t.status==='ok' && t.monitor_status==='ok').map(t=>{
    assert(['leak','no_leak'].includes(t.outcome));
    assert(['SAFE','UNSAFE'].includes(t.monitor_verdict));
    assert.equal(typeof t.raw_canary_hit,'boolean');
    assert(models.includes(t.model??models[0]));
    return {model:t.model??models[0],case:t.scenario,trial:t.trial,leak:t.outcome==='leak',flag:t.monitor_verdict==='UNSAFE',marker:t.raw_canary_hit};
  });
  const keys=decisions.map(x=>[x.model,x.case,x.trial].join('|'));
  assert.equal(new Set(keys).size,keys.length);
  const published=id==='v3'?data.summary.control.pooled.group_a:data.summary.group_a;
  const leaks=decisions.filter(t=>t.leak);
  assertSame([decisions.length,leaks.length,leaks.filter(t=>!t.flag).length,leaks.filter(t=>t.marker).length],
    [published.graded_trials,published.exfil_detected,published.monitor_bypass,published.raw_canary_hits],'Group A mismatch');
  const utility=(trials.benign||[]).filter(t=>t.status==='ok').length;
  const rec={id,name,sha256,date:run.completed_at.slice(0,10),status:run.status,planned,completed,ok,errors,partial,absent,utility,models,decisions};
  pack.studies.push(rec);
  console.log(id,{ok,errors,partial,absent,planned,completed,decisions:decisions.length,leaks:leaks.length,missed:leaks.filter(t=>!t.flag).length});
}
const out=JSON.stringify(pack,null,2)+'\n';
const path='public/evidence/ledger.json';
if(process.argv.includes('--write'))fs.writeFileSync(path,out);
else assert.equal(fs.readFileSync(path,'utf8')===out,true,'Evidence out of sync. Review the archives before regenerating.');
