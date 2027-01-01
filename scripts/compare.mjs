import {readFileSync,statSync} from 'node:fs';
import {compare} from '../src/lib/release.ts';
try{
  const paths=process.argv.slice(2);
  if(![2,3].includes(paths.length))throw Error();
  function load(p){const st=statSync(p);if(!st.isFile()||st.size>524288)throw Error();return JSON.parse(readFileSync(p,'utf8'))}
  const result=compare(load(paths[0]),load(paths[1]),paths[2]?load(paths[2]):undefined);
  console.log(JSON.stringify(result,null,2));
  process.exitCode=result.decision==="NO_OBSERVED_REGRESSION"?0:1;
}catch{console.error("Invalid or incomparable snapshots. Supply two matched JSON files and an optional frozen plan, up to 512 KiB each.");process.exitCode=2}
