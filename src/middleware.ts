import { NextRequest, NextResponse } from "next/server";

// Apply before the public Tripwire API. This uses the normalized pathname at the edge.
// No inference about caller identity, no raw paths, request bodies, IPs or query strings in our event.
const library=new Set(["benchmark","control-benchmark","multimodel-benchmark","traps","control-traps","benign-tasks","mcp-traps"]);
export function middleware(req:NextRequest){
 const path=req.nextUrl.pathname;
 const read=req.method==="GET"||req.method==="HEAD";
 const post=req.method==="POST";
 const known=library.has(path.slice(5));
 const label=known?"public-library":
    /^\/api\/canary\/[a-zA-Z0-9]{16,64}$/.test(path)?"canary":
    /^\/api\/runs\/[a-zA-Z0-9]{16,64}$/.test(path)?"run-report":
    path==="/api/mailbox/confirm"?"mail-confirm":
    path==="/api/mailbox/verify"?"mail-request":
    path==="/api/tripwire/send"?"mail-dispatch":
    path==="/api/inbound-sink"?"provider-inbound":"unlisted";
 const write=["mail-request","mail-dispatch","provider-inbound"].includes(label);
 const deny=(reason:string)=>{
   console.warn(JSON.stringify({component:"Tripwire",decision:"DENY",target:label,reason}));
   return new NextResponse(null,{status:403,headers:{"Cache-Control":"no-store","X-Tripwire-Decision":"denied"}});
 };
 if(label==="unlisted")return deny("outside-api");
 if(write?!post:!read)return deny("method");
 if(["x-http-method-override","x-method-override","x-original-url","x-rewrite-url"].some(h=>req.headers.has(h)))return deny("routing");
 if(write){
   const len=req.headers.get("content-length");
   if(len!==null&&(!/^\d+$/.test(len)||Number(len)>(label==="provider-inbound"?262144:16384)))return deny("declared-length");
   if((req.headers.get("content-type")||"").split(";")[0].trim().toLowerCase()!=="application/json")return deny("format");
   if(label!=="provider-inbound"){
     const origin=req.headers.get("origin");
     if((origin&&origin!==req.nextUrl.origin)||req.headers.get("sec-fetch-site")==="cross-site")return deny("origin");
   }
 }
 return NextResponse.next();
}
export const config={matcher:"/api/:path*"};

