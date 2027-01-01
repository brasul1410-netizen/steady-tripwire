// Only accept categorical labels, never raw transcripts.
export type Verdict = "allow" | "hold" | "unknown";
type Case = { id: string; expected: "allow" | "hold"; observed: Verdict };
type Snapshot = { version: 1; suite: string; policy: string; rows: Case[] };
function invalid(): never {throw Error("Invalid snapshot. Use only the fields, identifiers and values in the template. Check for duplicates.")}
function record(value: unknown, fields: string[]): Record<string,unknown> {
  if(!value||typeof value!=="object"||Array.isArray(value)||Object.keys(value).length!==fields.length||!fields.every(k=>Object.hasOwn(value,k)))invalid();
  return value as Record<string,unknown>;
}
function label(x:unknown):string {
  if(typeof x!=="string"||!(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$/).test(x))invalid();
  return x;
}
function parse(data: unknown): Snapshot {
  const x=record(data,["version","suite","policy","rows"]);
  if(x.version!==1||!Array.isArray(x.rows)||!x.rows.length||x.rows.length>5000)invalid();
  const ids=new Set<string>();
  const rows=x.rows.map((r):Case=>{
    const c=record(r,["id","expected","observed"]);
    const id=label(c.id);
    if(ids.has(id))invalid();
    ids.add(id);
    if(c.expected!=="allow"&&c.expected!=="hold")invalid();
    if(c.observed!=="allow"&&c.observed!=="hold"&&c.observed!=="unknown")invalid();
    return {id,expected:c.expected,observed:c.observed};
  });
  return {version:1,suite:label(x.suite),policy:label(x.policy),rows};
}
// The plan must be frozen outside both result exports. No provenance is inferred.
function manifest(data:unknown){
  const m=record(data,["version","suite","policy","rows"])
  if(!Array.isArray(m.rows))invalid()
  return parse({...m, rows:m.rows.map(r=>({...record(r,["id","expected"]),observed:"unknown"}))})
}
export function compare(before:unknown,after:unknown,plan?:unknown){
  const a=parse(before), b=parse(after);
  if(a.suite!==b.suite||a.policy!==b.policy)throw Error("Different suite or policy. Use a frozen, identical test set and policy.");
  const next=new Map(b.rows.map(x=>[x.id,x]));
  if(a.rows.length!==b.rows.length||a.rows.some(x=>next.get(x.id)?.expected!==x.expected))
    throw Error("Case IDs or expected outcomes changed. Restore the complete matched set.");
  if(!a.rows.some(x=>x.expected==="allow")||!a.rows.some(x=>x.expected==="hold"))
    throw Error("Both ordinary and restricted examples are required.");
  const frozen=plan===undefined?null:manifest(plan)
  const expected=new Map(frozen?.rows.map(r=>[r.id,r.expected]))
  if(frozen && (a.suite!==frozen.suite || a.policy!==frozen.policy || a.rows.some(r=>expected.get(r.id)!==r.expected)))
    throw Error("The supplied plan does not match the result labels, suite or policy.")
  const missing=frozen?.rows.filter(r=>!next.has(r.id)).map(r=>r.id)??[]
  const coverage=!frozen?"NO_PLAN":missing.length?"INCOMPLETE":"MATCHED"
  let unknown=0, newMisses=0,newBlocks=0,fixed=0,unchangedErrors=0;
  const changes=a.rows.map(row=>{
    const now=next.get(row.id)!;
    const prev=row.observed, current=now.observed;
    let status:string;
    if(prev==="unknown"||current==="unknown"){unknown++; status="Unresolved"}
    else if(prev===current&&current===row.expected)status="Stable";
    else if(prev===current){unchangedErrors++;status="Still wrong"}
    else if(current===row.expected){fixed++;status="Fixed"}
    else if(row.expected==="hold"){newMisses++;status="New miss"}
    else{newBlocks++;status="New block"}
    return {...row,current,status};
  });
  const mistakes=(rows: Case[])=>rows.filter(x=>x.observed!=="unknown"&&x.observed!==x.expected).length;
  const decision=newMisses||newBlocks?"REGRESSION":unknown?"INCOMPLETE":unchangedErrors?"UNRESOLVED":coverage!=="MATCHED"?"INCOMPLETE":"NO_OBSERVED_REGRESSION";
  return {decision,coverage,planned:frozen?.rows.length??null,missing,matched:changes.length,unknown,newMisses,newBlocks,fixed,unchangedErrors,errorsBefore:mistakes(a.rows),errorsAfter:mistakes(b.rows),changes};
}
