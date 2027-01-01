"""Opt-in inbound guard for dedicated, read-only public WSGI endpoints.
Place outside the application. Use only behind a trusted web server with request limits.
"""
import ipaddress, re, threading, time
from collections import deque
from types import MappingProxyType

class PublicBoundary:
    def __init__(self, app, public, protected, limit=60, clock=time.monotonic):
        if (not public or set(public)&set(protected) or type(limit)!=int or not 1<=limit<=5000
            or any(not re.fullmatch(r"/(?:[\w-]+(?:/[\w-]+)*)?",p,flags=re.ASCII)
                   or not re.fullmatch(r"[A-Za-z0-9 _-]{1,48}",label)
                   for p,label in {**public,**protected}.items())):
            raise ValueError("Use distinct, explicitly named public and private routes")
        self.app=app
        self.public=MappingProxyType(dict(public))
        self.labels=MappingProxyType({**public,**protected})
        self.limit=limit
        self.clock=clock
        self.mutex=threading.Lock()
        self.buckets={}
        self.log=deque(maxlen=150)
        self.window=None
        self.sequence=0

    def events(self):
        with self.mutex:
            return [dict(e) for e in self.log]

    def decide(self, env):
        route=env.get("PATH_INFO","")
        verb=env.get("REQUEST_METHOD","")
        label=self.labels.get(route,"unlisted")
        # A server-supplied peer only. Never trust forwarding headers from the caller.
        try:peer=ipaddress.ip_address(env.get("REMOTE_ADDR","")).compressed
        except ValueError:peer=None
        with self.mutex:
            epoch=int(self.clock()//60)
            if epoch!=self.window:
                self.buckets.clear()
                self.window=epoch
            reason=""
            if peer is None:
                reason="unknown peer"
            elif peer not in self.buckets and len(self.buckets)>=4096:
                reason="capacity"
            else:
                count,hits=self.buckets.get(peer,(0,0))
                if hits>=3:reason="repeated denied requests"
                elif count>=self.limit:reason="request budget"
                elif route not in self.public:reason="closed target"
                elif verb not in ("GET","HEAD"):reason="method"
                elif env.get("QUERY_STRING") or env.get("CONTENT_LENGTH","") not in ("","0") or env.get("HTTP_TRANSFER_ENCODING"):
                    reason="unexpected input"
                elif any(env.get(k) for k in ("HTTP_X_HTTP_METHOD_OVERRIDE","HTTP_X_METHOD_OVERRIDE","HTTP_X_ORIGINAL_URL","HTTP_X_REWRITE_URL","HTTP_UPGRADE")):
                    reason="unexpected routing"
                self.buckets[peer]=(count+1,hits+bool(reason))
            if reason:
                self.sequence+=1
                self.log.append(dict(seq=self.sequence,at=time.time(),source="inbound",action=verb if verb in
                      ("GET","HEAD","POST","PUT","DELETE","PATCH") else "other",target=label,reason=reason,status="DENY"))
                return False
            return True

    def __call__(self,env,start):
        if not self.decide(env):
            start("403 Forbidden",[("Cache-Control","no-store"),("Content-Length","0")])
            return [b""]
        return self.app(env,start)

