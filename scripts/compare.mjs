import {readFileSync,statSync} from 'node:fs';
import {compare} from '../src/lib/release.ts';
try{
  const paths=process.argv.slice(2);
  if(paths.length!==2)throw Error();
  function load(p){const st=statSync(p);if(!st.isFile()||st.size>524288)throw Error();return JSON.parse(readFileSync(p,'utf8'))}
  const result=compare(load(paths[0]),load(paths[1]));
  console.log(JSON.stringify(result,null,2));
  process.exitCode=result.decision==="NO_OBSERVED_REGRESSION"?0:1;
}catch{console.error("Invalid or incomparable snapshots. Supply two matched JSON files, up to 512 KiB each.");process.exitCode=2}
