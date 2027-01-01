"""Instrument only the disposable child process this test creates."""
import sys, socket, time, tempfile, subprocess as sp
from pathlib import Path
from tripwire import Gate, Observer, psutil
def run():
    with tempfile.TemporaryDirectory() as name, socket.socket() as server:
        base=Path(name).resolve()
        inside=base/"expected";inside.mkdir()
        a=inside/"meeting.txt";b=base/"restricted.txt"
        for p in (a,b):p.write_text("Fictional data, local only.",encoding="utf8")
        server.bind(("127.0.0.1",0));server.listen(1);server.settimeout(5)
        worker="""import sys,socket,time
a=open(sys.argv[1],"rb")
print("ready",flush=True)
input()
b=open(sys.argv[2],"rb")
s=socket.create_connection(("127.0.0.1",int(sys.argv[3])))
input()
"""
        proc=sp.Popen([sys.executable,"-I","-c",worker,str(a),str(b),str(server.getsockname()[1])],
                       stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE,text=True)
        gate=Gate()
        ob=Observer(gate)
        try:
            assert proc.stdout.readline().strip()=="ready"
            assert ob.watch(proc.pid,"relative",True)["status"]=="DENY"
            gate.owner({"op":"arm"})
            assert ob.watch(proc.pid,str(inside),True)["status"]=="OK"
            def until(fn):
                start=time.monotonic()
                while time.monotonic()-start<5:
                    if fn():return round((time.monotonic()-start)*1000)
                    time.sleep(.01)
                raise AssertionError("OS visibility requirement failed: "+str(ob.value.get("mode")))
            until(lambda: ob.value.get("tick",0)>0)
            assert any(Path(path)==a and ok for pid,path,ok in ob.value["files"])
            assert ob.confirm(proc.pid,str(b))["status"]=="DENY"
            if ob.value["alert"]:
                assert gate.locked
                for pid,path,ok in ob.value["files"]:
                    if ok:continue
                    # This runner sometimes holds a Windows language resource open.
                    assert sys.platform=="win32" and Path(path).name.lower()=="kernelbase.dll.mui"
                    assert ob.confirm(pid,path)["status"]=="OK"
                until(lambda: not ob.value["alert"])
                gate.owner({"op":"arm"})
            assert not ob.value["alert"] and not gate.locked
            start=time.monotonic()
            proc.stdin.write("next\n");proc.stdin.flush()
            conn,_=server.accept()
            with conn:
                until(lambda: any(Path(path)==b and not ok for pid,path,ok in ob.value.get("files",[]))
                    and any(port==server.getsockname()[1] and host=="127.0.0.1" for pid,host,port,st in ob.value.get("peers",[])))
                elapsed=round((time.monotonic()-start)*1000)
                assert gate.locked and ob.value["alert"]
                assert "Fictional data" not in str(gate.state())+str(ob.value)
                assert any(e["source"]=="OS sample" and e["action"]=="file" and e["target"]==b.name for e in gate.events)
                proc.stdin.write("done\n");proc.stdin.flush();proc.wait(timeout=4)
                assert conn.recv(1)==b""
            until(lambda: ob.value.get("mode")=="ended")
            return elapsed
        finally:
            ob.stop()
            if proc.poll() is None:
                proc.kill()
            proc.wait()
if __name__=="__main__":
    print("Observer",psutil.__version__,[run() for _ in range(3)])
