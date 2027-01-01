import {chromium} from "playwright";
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import assert from "node:assert/strict";
import {readFileSync,mkdtempSync,realpathSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined});
const widths=[320,375,768,1024,1440,1920];
async function visit(width){
 const proc=spawn('python',['-u','-c',
 'import tripwire as g, tempfile\nd=tempfile.TemporaryDirectory()\ns=g.Console(d.name)\nprint(s.link)\ns.serve_forever()'],{cwd:"guard"});
 let bridge;
 const context=await browser.newContext({viewport:{width,height:900}});
 const p=await context.newPage();p.setDefaultTimeout(6000)
 try{
  const url=(await createInterface({input:proc.stdout})[Symbol.asyncIterator]().next()).value;
  const pageErrors=[], foreign=[];
  p.on('pageerror',e=>pageErrors.push(e.message))
  p.on('request',r=>{if(r.url().startsWith('http')&&new URL(r.url()).origin!==new URL(url).origin)foreign.push('foreign')})
  await p.goto(url)
  const text=async id=>p.locator('#'+id).textContent();
  const click=async id=>p.locator('#'+id).click()
  const seen=async (selector,t)=>p.waitForFunction(([s,t])=>document.querySelector(s)?.textContent.includes(t),[selector,t])
  await seen('#mode','Paused')
  assert.equal(new URL(p.url()).hash,'')
  await seen('#mcp','mcpServers')
  const config=JSON.parse(await text('mcp')).mcpServers.tripwire
  bridge=spawn(config.command,config.args)
  const stream=createInterface({input:bridge.stdout})[Symbol.asyncIterator]()
  let id=0;
  const rpc=async (method,params={},notify=false)=>{
    bridge.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params,...(notify?{}:{id:++id})})+'\n')
    if(!notify)return JSON.parse((await stream.next()).value).result
  }
  await rpc('initialize',{protocolVersion:'2025-11-25'})
  await rpc('notifications/initialized',{},true)
  const call=async (name,args)=>JSON.parse((await rpc('tools/call',{name,arguments:args})).content[0].text)
  await seen('#summary','One MCP')
  await click('arm');await seen('#mode','Review on')
  await p.locator('#body').fill('email@example.org')
  await click('pin');await seen('#notice','sensitive')
  await p.locator('#pick').setInputFiles({name:'fake-notes.txt',mimeType:'text/plain',buffer:Buffer.from('Synthetic excerpt\nDon’t share this line')})
  await p.waitForFunction(()=>document.querySelector('#body').value.includes('Synthetic excerpt'))
  await p.locator('#body').fill('Synthetic excerpt')
  await click('pin');await seen('#files','fake-notes.txt')
  await click('preview');await seen('#prediction','DENY')
  assert((await text('prediction')).includes('ASK'))
  for(const choice of ['reject','approve']){
   const f=call('request_excerpt',{slot:'brief'})
   await p.waitForSelector('#decision:visible')
   assert.equal(await text('excerpt'),'Synthetic excerpt')
   await click(choice)
   const value=await f;
   if(choice==='reject')assert.equal(value.status,'DENY')
   else assert.equal(value.untrustedExcerpt,'Synthetic excerpt')
   await p.waitForSelector('#decision',{state:'hidden'})
  }
  assert.equal((await call('request_excerpt',{slot:'brief'})).status,'DENY')
  await call('stage_draft',{text:'<b>Fictional draft</b>'})
  await seen('#draft','Fictional draft');assert.equal(await p.locator('#draft b').count(),0)
  await click('discard');await seen('#draft','No draft')
  const downloaded=p.waitForEvent('download');await click('export')
  const log=readFileSync(await (await downloaded).path(),'utf8')
  assert(log.includes('RELEASE')&&!/Synthetic excerpt|fake-notes|Fictional draft/.test(log))
  if(process.platform==='linux'){
   const folder=realpathSync(mkdtempSync(tmpdir()+'/guard-folder-'))
   try{
    writeFileSync(folder+'/outside.txt','local only')
    await p.locator('#folderPanel summary').click()
    await p.fill('#privateDir',folder)
    await click('watchDir');await seen('#alarmState','watching')
    readFileSync(folder+'/outside.txt')
    await seen('#mode','Paused');await seen('#bell','outside.txt')
    await click('arm');await seen('#notice','Auto-pause')
    await click('stopDir');await seen('#alarmState','idle')
    await click('arm');await seen('#mode','Review on')
   }finally{rmSync(folder,{recursive:true,force:true})}
  }
  await click('stop');await seen('#mode','Stopped')
  assert.equal((await call('scope',{})).status,'DENY')
  assert.deepEqual(foreign,[]);assert.deepEqual(pageErrors,[])
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1))
  console.log('console + stdio + approvals + receipts + revocation OK',width)
 }finally{bridge?.kill();proc.kill();await context.close()}
}
try{for(let i=0;i<widths.length;i+=2)await Promise.all(widths.slice(i,i+2).map(visit))}finally{await browser.close()}
