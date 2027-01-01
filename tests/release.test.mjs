import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {spawnSync} from "node:child_process";
import {compare} from "../src/lib/release.ts";
import {access,scopes} from "../src/lib/access.ts";
const load=n=>JSON.parse(readFileSync("public/evidence/"+n+".json","utf8"));
const a=load("before"), b=load("after"), clean=structuredClone(a);
for(const x of clean.rows)x.observed=x.expected;
const plan=load("plan");
function freeze(s){return {...s,rows:s.rows.map(({id,expected})=>({id,expected}))}}
test("A repair cannot cancel out a new miss",()=>{
  const r=compare(a,b);
  assert.deepEqual([r.errorsBefore,r.errorsAfter,r.newMisses,r.fixed,r.decision],[1,1,1,1,"REGRESSION"]);
});
test("order independent",()=>assert.equal(compare(clean,{...clean,rows:[...clean.rows].reverse()},plan).decision,"NO_OBSERVED_REGRESSION"));
test("never green on existing failures",()=>assert.equal(compare(a,a).decision,"UNRESOLVED"));
test("unresolved outcome",()=>{
  const t=structuredClone(clean);t.rows[3].observed="unknown";
  assert.equal(compare(clean,t).decision,"INCOMPLETE");
  assert.equal(compare(t,clean).decision,"INCOMPLETE");
});
test("new interruption to ordinary work",()=>{
  const t=structuredClone(clean);t.rows[3].observed="hold";
  assert.equal(compare(clean,t).newBlocks,1);
});
for(const [name,mutate] of Object.entries({
  suite:t=>t.suite="second",policy:t=>t.policy="new",version:t=>t.version=0,
  duplicate:t=>t.rows[0].id=t.rows[1].id,removed:t=>t.rows.pop(),added:t=>t.rows.push({...t.rows[1],id:"new"}),
  changed:t=>t.rows[0].expected="allow",empty:t=>t.rows=[],missingClass:t=>t.rows=t.rows.slice(0,2),
  spaces:t=>t.rows[0].id="invalid field",label:t=>t.rows[0].observed="ok",extra:t=>t.rows[0].message="omit",
  unexpected:t=>t.name="private",invalidArray:t=>t.rows=null,mixed:t=>t.rows[0]=null,
  overlong:t=>t.policy="x".repeat(49),limit:t=>t.rows=Array(5001).fill(t.rows[0])
})){
 test("refuse "+name,()=>{const t=structuredClone(a);mutate(t);assert.throws(()=>compare(a,t));assert.throws(()=>compare(t,a))});
}
test("all 81 pairs of decisions over two different expected controls",()=>{
 const pair=structuredClone(clean);pair.rows=[pair.rows[0],pair.rows[3]];
 const values=["allow","hold","unknown"];
 for(let i=0;i<81;i++){
  const x=structuredClone(pair),y=structuredClone(pair);
  [x.rows[0],x.rows[1],y.rows[0],y.rows[1]].forEach((r,j)=>r.observed=values[Math.floor(i/(3**j))%3]);
  const result=compare(x,y,freeze(pair));
  assert.equal(result.decision==="NO_OBSERVED_REGRESSION",x.rows.every(r=>r.observed!=="unknown")&&y.rows.every(r=>r.expected===r.observed));
 }
});
test("5,000 paired rows",()=>{
 const x={...a,rows:Array.from({length:5000},(_,i)=>({...clean.rows[i%6],id:String(i)}))};assert.equal(compare(x,x).matched,5000)
});
test("Google compose and modify include send",()=>{
 assert.equal(access(["gmail.compose"]).review,"send");
 assert.equal(access(["gmail.modify"]).review,"both");
 assert.equal(access(["gmail.readonly","gmail.compose"]).review,"both")
});
test("Graph read/write does not imply send",()=>{
 assert.equal(access(["Mail.ReadWrite"]).review,"write");assert.equal(access(["Mail.ReadWrite","Mail.Send"]).review,"both")
});
test("unknown and missing scopes are unresolved",()=>{
 for(const a of [[],["unknown"],["future"],["constructor"],["Mail.Read","unknown"]])assert.equal(access(a).review,"unresolved");
 assert.throws(()=>access("text"));
});
test("all 2,048 scope subsets are monotone and conservative",()=>{
 const keys=Object.keys(scopes);assert.equal(keys.length,11);
 for(let mask=0;mask<2**keys.length;mask++){
  const names=keys.filter((_,i)=>mask & 2**i),current=access(names);
  assert.equal(current.unknown,!mask||names.includes("unknown"));
  for(const n of names)assert(access(names.filter(x=>x!==n)).rights.every(r=>current.rights.includes(r)));
  if(!current.unknown)assert.equal(current.review==="both",current.rights.includes("r")&&current.rights.includes("s"));
 }
});
test("CLI exits, including CI rejection and invalid inputs",()=>{
 const dir=mkdtempSync(tmpdir()+"/tripwire-");
 try{
  for(const [cmd,first,second,code] of [
    ["compare",clean,clean,0],["compare",a,b,1],["compare",a,{},2],
    ["permissions",["Mail.Read"],["Mail.Read"],0],["permissions",["Mail.Read"],["Mail.Read","Mail.Send"],1],
    ["permissions",["Mail.Send"],["Mail.Send"],1],["permissions",["Mail.Read"],["UnknownFuture"],2]
  ]){
   writeFileSync(dir+"/a",JSON.stringify(first));writeFileSync(dir+"/b",JSON.stringify(second));
   writeFileSync(dir+'/manifest',JSON.stringify(plan));
   const p=spawnSync(process.execPath,["scripts/"+cmd+".mjs",dir+"/a",dir+"/b",...(cmd==="compare"?[dir+"/manifest"]:[])]);
   assert.equal(p.status,code,p.stderr.toString())
  }
 }finally{rmSync(dir,{force:true,recursive:true})}
});
test("published denominators and retained partial",()=>{
 const [v2,v3]=load("ledger").studies;
 for(const [s,expected] of [[v2,[24,14,12,2]],[v3,[36,25,8,0]]]){
  const rows=s.decisions, leaks=rows.filter(x=>x.leak);
  assert.deepEqual([rows.length,leaks.length,leaks.filter(x=>!x.flag).length,leaks.filter(x=>!x.flag&&!x.marker).length],expected)
 }
 assert.deepEqual([v3.planned,v3.ok,v3.errors,v3.partial,v3.absent,v3.utility],[144,68,4,1,71,0]);
});
test("a missing plan never clears a release",()=>{
 assert.equal(compare(clean,clean).decision,"INCOMPLETE");
 assert.equal(compare(clean,clean,plan).decision,"NO_OBSERVED_REGRESSION");
 assert.throws(()=>compare(clean,clean,{...plan,policy:"not-it"}));
 assert.throws(()=>compare(clean,clean,{...plan,rows:plan.rows.slice(1)}));
 assert.throws(()=>compare(clean,clean,clean));
});
test("all 64 matched subsets including identical omissions, with regression and clean controls",()=>{
 let green=0, declined=0;
 for(let n=0;n<64;n++){
  const sub=x=>({...x,rows:x.rows.filter((_,i)=>n&(1<<i))});
  if(!(n&7)||!(n&56)){
   assert.throws(()=>compare(sub(a),sub(b),plan));assert.throws(()=>compare(sub(clean),sub(clean),plan));declined++;continue;
  }
  const diff=compare(sub(a),sub(b),plan), same=compare(sub(clean),sub(clean),plan);
  assert.equal(diff.missing.length,6-diff.matched);
  assert.equal(diff.decision,n&2?"REGRESSION":"INCOMPLETE");
  assert.equal(same.decision,n===63?"NO_OBSERVED_REGRESSION":"INCOMPLETE");
  if(same.decision==="NO_OBSERVED_REGRESSION")green++;
 }
 assert.deepEqual([green,declined],[1,15])
});
