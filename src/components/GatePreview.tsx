"use client";
import {useState} from "react";

const scenarios=[
 {tab:"Work brief",file:"Project brief.txt",tool:"request_excerpt",tag:"Owner review",copy:"One pinned excerpt. Everything else stays out of scope.",text:"The design review is on Thursday at 10:00."},
 {tab:"Bank records",file:"Bank statement.pdf",tool:"direct read",tag:"Outside scope",copy:"Direct file reads are denied by the optional strict hook. The broker has no disk-reading tool.",text:""},
 {tab:"External upload",file:"Upload a copy",tool:"preflight",tag:"Transfer denied",copy:"The declared plan includes an upload. The broker has no upload tool. Unconnected apps are outside its control.",text:""},
 {tab:"Inbound",file:"Private records",tool:"edge",tag:"Request denied",copy:"An outside request reached a protected route. The read-only guard rejected it before the application handler. The caller’s identity is unknown.",text:""}
]
function Lens({mode,inbound}:{mode:string,inbound:boolean}){
 const color=mode==="deny"?"#ec664e":mode==="go"?"#00886f":"#2d62db";
 return <svg viewBox="0 0 560 229" role="img" aria-label={inbound?"An outside request stopped before the service":"Data flow between a document, the approval gate and an agent"} className={'lens '+mode}>
 <defs>
 <radialGradient id="halo"><stop stopColor={color} stopOpacity=".24"/><stop offset="1" stopColor={color} stopOpacity="0"/></radialGradient>
 <linearGradient id="crystal" x2="1" y2="1"><stop stopColor="#fff"/><stop offset=".38" stopColor="#b8fff2"/><stop offset=".52" stopColor="#6cdcda"/><stop offset=".8" stopColor="#71b4ff"/><stop offset="1" stopColor="#fff"/></linearGradient>
 <linearGradient id="plinth" x2="0.75" y2="1"><stop stopColor="#eaffff"/><stop offset=".48" stopColor={color} stopOpacity=".5"/><stop offset="1" stopColor="#a3fce7" stopOpacity=".8"/></linearGradient>
 <pattern id="dt" width="16" height="16" patternUnits="userSpaceOnUse"><circle cx="4" cy="4" r=".9" fill="#70a6b2" opacity=".38"/></pattern>
 </defs>
 <rect width="560" height="229" fill="url(#dt)"/>
 <ellipse cx="280" cy="115" rx="204" ry="126" fill="url(#halo)"/>
 <g fill="none" stroke={color}>
 {Array.from({length:13},(_,i)=><ellipse key={i} cx="280" cy="112" rx={86+3.6*i} ry={78+2*i} opacity={.29-.02*i} strokeWidth=".9"/>)}
 {[0,1].map(n=><g key={n} opacity={!n||mode==="go"?1:.28}>
 {[-2,-1,0,1,2].map(i=><path key={i} d={n?"M305 113 Q365 "+(113+i*21)+" 461 113":"M99 113 Q174 "+(113+i*21)+" 253 113"} strokeWidth="1.2" opacity={i===0?1:.4}/>)}
 <path d={n?"M310 113 H462":"M98 113 H254"} strokeWidth="4" strokeLinecap="round" strokeDasharray="5 48" className="flowpulse"/>
 </g>)}
 </g>
 <g className="ice">
 {[2,1,0].map(i=><path key={i} transform={"translate("+(-8*i)+" "+(6*i)+")"} d="M280 25 Q328 50 349 51 V101 Q349 159 280 194 Q211 159 211 101 V51 Q232 50 280 25Z" stroke={i?color:"white"} strokeWidth="2" fill={i?"url(#plinth)":"url(#crystal)"}/>)}
 <path d="M280 38 Q318 58 337 60 V101 Q336 150 280 180 Q224 150 223 101 V60 Q242 58 280 38Z" fill="url(#plinth)" stroke="white" strokeWidth="1.5"/>
 <path d="M280 39 L280 179 Q336 149 337 101V60Q318 58 280 39" fill={color} opacity=".21"/>
 <circle cx="280" cy="106" r="33" fill={color} stroke="#fff" strokeWidth="2"/>
 <path d={mode==="go"?"M265 106l10 10 20-22":mode==="deny"?"M268 94l24 24m0-24-24 24":"M273 95v22m14-22v22"} stroke="white" strokeWidth="5.5" strokeLinecap="round" fill="none"/></g>
 {[70,490].map((x,i)=><g key={i} transform={"translate("+x+" 113)"}><rect x="-30" y="-30" width="60" height="60" rx="17" fill="white" stroke="#b2cfd4"/>
 <g stroke="#195572" strokeWidth="2.3" fill="none" strokeLinejoin="round" strokeLinecap="round">{!i?<path d="M-11 -15H4l8 8V15h-23Z M4 -15v9h8 M-5 1h10m-10 7h7"/>:<><rect x="-16" y="-11" width="32" height="24" rx="7"/><path d="M0 -11v-6M-6 -2v5m12 -5v5"/></>}</g>
 <text x="0" y="52" fontSize="12" letterSpacing="1.5" textAnchor="middle" fill="#34596a">{inbound?(i?"SERVICE":"REQUEST"):(i?"AGENT":"SOURCE")}</text></g>)}
 </svg>
}
export default function GatePreview(){
 const [index,setIndex]=useState(0),[answer,setAnswer]=useState("");
 const s=scenarios[index],mode=answer||(index===0?"ask":"deny")
 function choose(i:number){setIndex(i);setAnswer("")}
 return <div className="trybox">
 <div className="gline"><span className="micro">Interactive demo</span><span className="offline">Synthetic data</span></div>
 <div className="pickcase">{scenarios.map((v,i)=><button key={v.tab} onClick={()=>choose(i)} aria-pressed={i===index}>{v.tab}</button>)}</div>
 <Lens mode={mode} inbound={index===3}/>
 <div className={"request "+mode} aria-live="polite">
 <div className="gline"><b>{s.file}</b><strong>{mode==="go"?"Released once":answer==="deny"?"Declined":s.tag}</strong></div>
 <p>{answer?answer==="go"?"One fictional excerpt was released. A second read would be denied.":"Request declined. The excerpt stayed private.":s.copy}</p>
 {!index&&!answer?<><div className="snippet">{s.text}</div><div className="choices"><button onClick={()=>setAnswer("deny")}>Deny</button><button onClick={()=>setAnswer("go")}>Release once</button></div></>:<button className="again" onClick={()=>choose(0)}>Reset example ↺</button>}
 </div></div>
}
