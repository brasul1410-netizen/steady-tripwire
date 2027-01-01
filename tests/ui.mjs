import assert from 'node:assert/strict';
import {chromium} from 'playwright';
const base=process.env.BASE_URL||'http://localhost:3111';
const root=new URL(base);
const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined});
let pages=0,errors=[],checks=0;
const kit='/downloads/tripwire-field.html';
const check=(x,label)=>{assert(x,label);checks++};
async function field(p){
 const req=[];const track=r=>req.push(r.url());p.on("request",track);
 await p.locator('input[value="Mail.Read"]').check();
 await p.locator('#pin').click();
 await p.locator('input[value="Mail.Send"]').check();
 check((await p.locator('#status').textContent()).includes("overlap"),'read and send');
 check((await p.locator('#delta').textContent()).includes('Added send'),'compare rights');
 await p.locator('#lang').click();check(await p.locator('html').getAttribute('lang')==='uk','uk');
 await p.locator('input[value="unknown"]').check();
 check(await p.locator('#pin').isDisabled(),'unknown cannot pin');
 check((await p.locator('#status').textContent()).includes('незрозумілий'),'unknown UK');
 await p.locator('#reset').click();check(await p.locator('input:checked').count()===0,'reset');
 check(await p.locator('#delta').textContent()==='','reset delta');
 await p.locator('input[value="gmail.modify"]').check();check(await p.locator('#result').getAttribute('data-both')==='true','gmail.modify');
 check(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length),'no storage');
 check(!req.length,'no network in kit');
 p.off("request",track);
}
async function flow(width) {
 const context=await browser.newContext({viewport:{width,height:930},reducedMotion:'reduce'});
 const p=await context.newPage();p.setDefaultTimeout(13000);
 p.on('pageerror',e=>errors.push([width,e.message]));
 const outside=[];p.on('request',r=>{if(/^https?:/.test(r.url())&&new URL(r.url()).origin!==root.origin)outside.push(r.url())});
 for(const path of ['/','/guard','/results','/replay','/field','/compare',kit,'/inbox','/benchmark']){
  const res=await p.goto(base+path,{waitUntil:'load'});
  check(res.status()===200,'status '+path);
  await p.locator('h1').first().waitFor();
  await p.waitForTimeout(120);
  if(path==='/'){
   const v=p.locator('[data-missed]');
   check(await v.textContent()==='12/14','raw');
   await p.getByRole('button',{name:'Monitor + marker'}).click();
   await p.waitForFunction(()=>document.querySelector('[data-missed]').textContent==='2/14');
   await p.locator('.cells button').nth(2).click();
   check(await p.locator('.cells button').nth(2).getAttribute('aria-pressed')==='true','case selection');
   if(width<900){await p.locator('.burger').click();await p.waitForSelector('.mnav.open');await p.keyboard.press('Escape');await p.waitForSelector('.mnav:not(.open)',{state:'attached'})}
   for(const [btn,result] of [['Deny','Declined'],['Release once','Released once'],['Bank records','Outside scope'],['External upload','Transfer denied'],['Inbound','Request denied']]){
    await p.getByRole('button',{name:btn,exact:true}).click()
    check(await p.locator('.trybox .request strong').innerText()===result,btn)
    await p.locator('.trybox .again').click()
   }
  }else if(path==='/results'){
   check(await p.locator('.pair .meter').count()===8,'all observation windows')
   check((await p.locator('.gdoc').innerText()).includes('SHA-256'),'digest')
  }else if(path==='/guard'){
   check(await p.locator('.paper').count()>=5,'setup steps')
  }else if(path==='/replay'){
   await p.locator('select[aria-label="Study"]').selectOption('1');
   check(await p.locator('[data-missed]').textContent()==='8/25','v3 raw');
   check(await p.locator('.cells button').count()===36,'all models');
   await p.locator('select[aria-label="Recorded model"]').selectOption({index:2});
   check(await p.locator('.cells button').count()===12,'single model');
   await p.locator('.replay summary').click();
   check(await p.locator('.costRow').count()===3,'rule counts');
  }else if(path==='/compare'){
   const req=[];const record=r=>req.push(r.url());p.on('request',record);
   for(const [i,n] of ['before','after','plan'].entries())await p.locator('input').nth(i).setInputFiles('public/evidence/'+n+'.json');
   await p.locator('button.solid').click();await p.waitForSelector('[data-decision="REGRESSION"]');
   const download=p.waitForEvent('download');await p.getByText('Save comparison with case IDs').click();
   const report=await download;
   check(!await report.failure(),'download');
   await p.locator('input').nth(1).setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from('{"private":"not-valid"}')});
   await p.locator('button.solid').click();await p.waitForSelector('.lab [role=alert]');
   check(!await p.locator('[data-decision]').count(),'no stale result');
   await p.getByRole('button',{name:'Clear',exact:true}).click();
   await p.locator('.lab [role=alert]').waitFor({state:'detached'});
   check(!await p.locator('.lab [role=alert]').count(),'clear');
   check(!req.filter(r=>r.startsWith("http")).length,'no upload');
   p.off('request',record);
  }else if(path===kit)await field(p);
  else if(path==='/inbox')check(!await p.getByText('Start a live mailbox test').count(),'live hidden');
  check(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'no overflow '+path+' '+width);
  pages++;
 }
 check(!outside.length,'unexpected external calls');
 await context.setOffline(true);
 const http=[];p.on('request',r=>{if(/^https?:/.test(r.url()))http.push(r.url())});
 await p.goto(new URL('../public'+kit,import.meta.url).href);
 await field(p);check(!http.length,'offline');
 await context.close();
 console.log('ok',width,'online + offline');
}
try{
 if(['127.0.0.1','localhost'].includes(root.hostname)){
  for(const path of ['/api/mailbox/verify','/api/tripwire/send']){
   const bad=await fetch(base+path,{method:'POST',body:'{}'});
   check(bad.status===403 && bad.headers.get('x-tripwire-decision')==='denied','refuse non-JSON '+path);
   const r=await fetch(base+path,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
   check(r.status===503,'disabled server gate '+path);
  }
 }
 const widths=[320,375,768,1024,1440,1920];
 for(let i=0;i<6;i+=2)await Promise.all(widths.slice(i,i+2).map(flow));
 assert.deepEqual(errors,[]);
 console.log({pages,checks,errors});
}finally{await browser.close()}
