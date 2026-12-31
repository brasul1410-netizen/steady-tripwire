// Dedicated empty Chromium profile + loopback-only test origin. No bank or model connection.
import {chromium} from "playwright";
import {execFileSync} from "node:child_process";
import {mkdtempSync,rmSync,readFileSync} from "node:fs";
import {resolve,join} from "node:path";
import {tmpdir} from "node:os";
import {createServer} from "node:https";
import {createServer as plain} from "node:http";
import assert from "node:assert/strict";
const dir=mkdtempSync(join(tmpdir(),"guard-spec-")),ext=resolve("guard/browser");
const key=join(dir,"test.key"),cert=join(dir,"test.crt");
execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN=tripwire.test','-keyout',key,'-out',cert],{stdio:"ignore"});
const logs=[];
function listener(req,res){
 if(!req.url.includes("favicon"))logs.push([req.method,req.url])
 res.setHeader("Cache-Control","no-store")
 if(req.url==='/jump'){res.writeHead(302,{'Location':'https://other.test/land'});res.end();return}
 res.setHeader("Content-Type","text/html")
 res.end("<title>local fixture</title>OK")
}
const tls=createServer({key:readFileSync(key),cert:readFileSync(cert)},listener)
const http=plain(listener)
for(const server of [tls,http])await new Promise(r=>server.listen(0,'127.0.0.1',r))
let ctx
try{
 const port=tls.address().port
 ctx=await chromium.launchPersistentContext(join(dir,"empty"),{channel:"chromium",ignoreDefaultArgs:["--disable-extensions"],executablePath:process.env.PROFILE_CHROME,ignoreHTTPSErrors:true,headless:true,
  args:["--headless=new","--disable-gpu","--disable-background-networking","--disable-extensions-except="+ext,"--load-extension="+ext,
  '--host-resolver-rules=MAP tripwire.test:443 127.0.0.1:'+port+', MAP other.test:443 127.0.0.1:'+port+', MAP sub.tripwire.test:443 127.0.0.1:'+port+', MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']})
 const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:7000})
 const ui=await ctx.newPage()
 await ui.goto(new URL("panel.html",sw.url()).href)
 const mode=async t=>{try{await ui.waitForFunction(s=>document.querySelector('#state').textContent.includes(s),t,{timeout:3500})}catch(e){console.error(await ui.locator('body').innerText());throw e}}
 await mode("Off")
 const tab=await ctx.newPage()
 const url="https://tripwire.test/"
 const page=async (dest,ok)=>{
  let seen=false
  try{const r=await tab.goto(dest,{timeout:6000});seen=r?.status()===200}
  catch(e){if(ok||!e.message.includes("ERR_BLOCKED"))throw e}
  assert.equal(seen,ok)
 }
 await page(url+"positive",true)
 assert.deepEqual(logs,[["GET","/positive"]])
 await ui.click("#lock");await mode("Locked")
 const raw='http://127.0.0.1:'+http.address().port+'/'
 await page(url+"private?testflag=synthetic",false)
 await page(raw+"local",false)
 assert.equal(logs.length,1)
 await ui.waitForFunction(()=>document.querySelector('#log').textContent.includes('tripwire.test'),null,{timeout:5000})
 assert(!(await ui.locator('#log').textContent()).includes('testflag'))
 await ui.click('summary')
 await ui.fill("#hosts","*.test");await ui.click("#read")
 await ui.locator('#error').getByText(/exact DNS/).waitFor({timeout:3000})
 await ui.fill("#hosts","tripwire.test");await ui.click("#read");await mode("GET / HEAD")
 await page(url+"allowed",true)
 for (const method of ["POST","PUT","DELETE","PATCH","HEAD"]){
   const ok=await tab.evaluate(async m=>{try{const r=await fetch("/check",{method:m});return r.ok}catch{return false}},method)
   assert.equal(ok,method==="HEAD")
 }
 await page('https://sub.tripwire.test/denied',false)
 await page(url+'jump',false)
 assert.deepEqual(logs,[["GET","/positive"],["GET","/allowed"],["HEAD","/check"],["GET","/jump"]])
 await ui.click('#off');await mode("Off")
 await page(raw+"back",true)
 assert.deepEqual(logs.at(-1),['GET','/back'])
 console.log(ctx.browser()?.version()||'Chromium', 'profile lock OK · 8 blocked routes/methods · 5 positive network receipts including redirect origin')
}finally{if(ctx)await ctx.close();tls.close();http.close();rmSync(dir,{force:true,recursive:true})}
