// Only the extension's own panel can change the policy. No content script or external API.
const dnr=chrome.declarativeNetRequest;
const mutex=async f=>navigator.locks.request('tripwire-profile',f);
async function badge(t,c){
 await chrome.action.setBadgeBackgroundColor({color:c});
 await chrome.action.setBadgeText({text:t});
}
async function policy(){
 const rules=await dnr.getDynamicRules();
 return {armed:rules.some(r=>r.id===1), hosts:rules.filter(r=>r.id>=10).sort((a,b)=>a.id-b.id).map(r=>r.condition.urlFilter.slice(9,-1))};
}
function clean(host){
 const d=host.trim().toLowerCase();
 if(d.length>253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d))throw Error("Enter only exact DNS host names. No paths, addresses, ports or wildcards.");
 return d;
}
async function change(mode,text){
 if(!['lock','read','off'].includes(mode))throw Error("Invalid policy");
 const allow=mode==="read"?[...new Set(text.split(/\s+/).filter(Boolean).map(clean))]:[];
 if(allow.length>8 || (mode==="read"&&!allow.length))throw Error('Use 1–8 exact HTTPS hosts.');
 const rules=mode==="off"?[]:[{id:1,priority:1,action:{type:'block'},condition:{
   regexFilter:'^(https?|wss?)://',resourceTypes:Object.values(dnr.ResourceType)
 }}];
 allow.forEach((host,i)=>rules.push({id:10+i,priority:2,action:{type:'allow'},
  condition:{urlFilter:'|https://'+host+'/',requestMethods:['get','head'],resourceTypes:Object.values(dnr.ResourceType)}}));
 await dnr.updateDynamicRules({removeRuleIds:(await dnr.getDynamicRules()).map(x=>x.id),addRules:rules});
 await chrome.storage.session.set({hits:[]});
 await badge(mode==="off"?"OFF":mode==="lock"?"LOCK":"GET",mode==="off"?"#637281":"#066754");
 return policy();
}
chrome.runtime.onMessage.addListener((m,s,send)=>{
 if(s.id!==chrome.runtime.id||s.url!==chrome.runtime.getURL('panel.html'))return;
 mutex(async()=>{
  if(m.op==='clear')await chrome.storage.session.set({hits:[]});
  else if(m.op!=='state')await change(m.op,m.text);
  let {hits=[]}=await chrome.storage.session.get("hits");
  send({...await policy(),hits,debug:!!dnr.onRuleMatchedDebug});
 }).catch(e=>send({error:e.message}));
 return true;
});
dnr.onRuleMatchedDebug?.addListener(({rule,request})=>{
 if(rule.ruleId!==1)return;
 // Keep only destination, resource class and method. Do not read/store paths, parameters or bodies.
 let host;try{host=new URL(request.url).hostname}catch{return}
 mutex(async()=>{
  if(!(await policy()).armed)return;
  const {hits=[]}=await chrome.storage.session.get("hits");
  hits.unshift({at:Date.now(),host,method:request.method,type:request.type});
  await chrome.storage.session.set({hits:hits.slice(0,60)});
  await badge('!', '#bc4224');
 });
});
async function restore(){const p=await policy();await badge(!p.armed?'OFF':p.hosts.length?'GET':'LOCK',p.armed?'#066754':'#637281')}
chrome.runtime.onStartup.addListener(restore);
chrome.runtime.onInstalled.addListener(restore);

