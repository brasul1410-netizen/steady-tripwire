"""In-process and real HTTP checks against our own loopback-only fixture."""
import http.client,json,threading
from wsgiref.simple_server import make_server,WSGIRequestHandler
from edge import PublicBoundary

class Quiet(WSGIRequestHandler):
    def log_message(self,*args):pass

def run():
    called=[]
    def app(e,start):
        called.append(e["PATH_INFO"])
        start("200 OK",[("Content-Length","0")])
        return [b""]
    clock=[12]
    gate=PublicBoundary(app,{"/example":"public guide"},{"/fixture":"closed document"},clock=lambda:clock[0])
    with make_server("127.0.0.1",0,gate,handler_class=Quiet) as server:
        worker=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        worker.start()
        try:
            def check(method,path,status):
                conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=3)
                conn.request(method,path)
                reply=conn.getresponse()
                assert reply.status==status,(reply.status,status)
                reply.read()
                conn.close()
            check("GET","/example",200)
            check("HEAD","/example",200)
            check("GET","/fixture",403)
            check("POST","/example",403)
            check("GET","/example?test=fiction",403)
            check("GET","/example",403)
            assert gate.events()[0]["target"]=="closed document"
            assert gate.events()[-1]["reason"]=="repeated denied requests"
            assert "fiction" not in str(gate.events()) and "127.0.0.1" not in str(gate.events())
            clock[0]+=60
            check("GET","/example",200)
            assert called==["/example"]*3
        finally:
            server.shutdown();worker.join()
    cases=0
    denied=0
    for path in ("/example","/fixture","/different"):
        for method in ("GET","HEAD","POST","PUT","DELETE","PATCH"):
            for query in ("","size=0"):
                for body in ("0","23"):
                    for override in ("","modified"):
                        clock[0]+=60
                        allowed=gate.decide({"REMOTE_ADDR":"127.0.0.1","PATH_INFO":path,"REQUEST_METHOD":method,
                            "QUERY_STRING":query,"CONTENT_LENGTH":body,"HTTP_X_METHOD_OVERRIDE":override})
                        assert allowed==(path=="/example" and method in ("GET","HEAD") and not query and body=="0" and not override)
                        cases+=1
                        denied+=int(not allowed)
    assert cases==144 and denied==142
    return dict(httpPrevented=4,httpAccepted=len(called),policyCases=cases,policyDenied=denied)
if __name__=="__main__":print(json.dumps(run()))
