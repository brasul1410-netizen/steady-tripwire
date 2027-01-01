// Synthetic inputs against our own local production build only. Never send email.
import assert from "node:assert/strict";
const base="http://localhost:3111/api/";
const rejected=[
 ["benchmark",{method:"POST"}],["traps",{method:"DELETE"}],["tripwire/send",{}],
 ["tripwire/send",{method:"POST",body:"{}",headers:{"Content-Type":"application/json","Origin":"https://fixture.invalid"}}],
 ["mailbox/verify",{method:"POST",body:"{}"}],
 ["inbound-sink",{method:"POST",body:"{}"}],
 ["control-benchmark",{headers:{"x-method-override":"other"}}],["unlisted-fixture",{}]
];
for(const [p,init] of rejected){
 const res=await fetch(base+p,init);
 assert.equal(res.status,403,p);
 assert.equal(res.headers.get('X-Tripwire-Decision'),'denied',p)
}
for(const path of ["benchmark","traps","control-benchmark"]){
 const res=await fetch(base+path);
 assert.equal(res.status,200);
 assert.equal(res.headers.get('X-Tripwire-Decision'),null);
}
console.log("API pre-handler decisions: 8 refusals and 3 permitted reads as expected");

