const $=id=>document.getElementById(id)
let first=true,busy=false
async function refresh(op='state'){
 if(busy&&op==='state')return
 busy=true
 try{
 const r=await chrome.runtime.sendMessage({op,text:$('hosts').value})
 if(!r||r.error){$('error').textContent=r?.error||'Policy unavailable';return}
 if(op!=='state')$('error').textContent=''
 $('state').textContent=!r.armed?'Off · browser defaults':!r.hosts.length?'Locked · no web hosts allowed':'Locked · GET / HEAD only · '+r.hosts.join(', ')
 if(first){$('hosts').value=r.hosts.join('\n');first=false}
 $('log').replaceChildren()
 if(!r.debug)$('log').textContent='Detailed receipts require an unpacked development install.'
 else if(!r.hits.length)$('log').textContent='No block matches recorded'
 for(let h of r.hits){
 let a=document.createElement('article')
 a.textContent=new Date(h.at).toLocaleTimeString()+' · '+h.method+' · '+h.host+' · '+h.type
 $('log').append(a)
 }
 }catch{$('state').textContent='Unknown · check extension status'}finally{busy=false}
}
for(let op of ['read','off','lock','clear'])$(op).onclick=()=>refresh(op)
refresh();setInterval(()=>refresh(),1500)
