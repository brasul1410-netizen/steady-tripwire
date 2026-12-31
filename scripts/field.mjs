import ts from "typescript";
import fs from "node:fs";
const source=fs.readFileSync("src/lib/access.ts","utf8");
const logic=ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2020,module:ts.ModuleKind.CommonJS}}).outputText;
const file='public/downloads/tripwire-field.html';
const out=fs.readFileSync('scripts/field.template.html','utf8').replace('/* compiled rules */',()=>logic);
if(process.argv.includes('--write'))fs.writeFileSync(file,out);
else if(fs.readFileSync(file,"utf8")!==out)throw Error("Field kit is stale");
