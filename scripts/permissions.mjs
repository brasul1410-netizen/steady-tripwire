// Use ONLY narrow, sanitized scope declarations supplied by the app owner.
import fs from "node:fs";
import {access,scopes} from "../src/lib/access.ts";
try{
  if(process.argv.length!==4) throw Error();
  function read(p){
    const st=fs.statSync(p);if(!st.isFile()||st.size>16384) throw Error();
    const names=JSON.parse(fs.readFileSync(p,"utf8"));
    const a=access(names);
    if(a.unknown||new Set(names).size!==names.length||names.some(n=>!Object.hasOwn(scopes,n)))throw Error();
    return {...a,names};
  }
  const approved=read(process.argv[2]), requested=read(process.argv[3]);
  const added=requested.names.filter(n=>!approved.names.includes(n));
  const risks=requested.rights.filter(n=>!approved.rights.includes(n));
  const review=!!added.length||requested.rights.includes('s')||requested.rights.includes('w')||requested.rights.includes('d');
  console.log(JSON.stringify({decision:review?'REVIEW':'WITHIN_READ_BASELINE',added,addedCapabilities:risks,reviewReason:requested.review,
    limit:"Checks declared scopes only. Does not inspect effective permissions, connect to accounts or enforce revocation."},null,2));
  process.exitCode=review?1:0;
}catch{console.error("Cannot compare. Supply two non-empty JSON arrays of exact, recognized scope names only.");process.exitCode=2}
