"""Measure coverage using two 100-file batches, before and after the sampling switch.
Only the disposable subprocess opens the fixture files during measurement.
"""
import json,sys,time,tempfile,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"guard"))
from tripwire import Observer,Gate,FolderAlarm

fixture="""import time,sys,random,pathlib
root=pathlib.Path(sys.argv[1])
print("READY",flush=True)
for label in ('focused','normal'):
    input()
    rng=random.Random(7168)
    for i in range(100):
        with (root/f"{label}-{i}.txt").open("rb"):
            time.sleep(.04)
        time.sleep(rng.uniform(.043,.123))
    print("DONE",flush=True)
input()
"""
def check():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td).resolve()
        folder=root/"observed"
        folder.mkdir()
        (root/"expected").mkdir()
        for label in ("focused","normal"):
            for i in range(100):
                (folder/f"{label}-{i}.txt").write_text("Temporary fixture",encoding="utf8")
        gate=Gate()
        gate2=Gate()
        ob=Observer(gate)
        alarm=FolderAlarm(gate2)
        p=subprocess.Popen([sys.executable,"-I","-c",fixture,str(folder)],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        results={}
        try:
            assert p.stdout.readline().strip()=="READY"
            assert ob.watch(p.pid,str(root/"expected"),False)["status"]=="OK"
            linux=sys.platform.startswith("linux")
            if linux:assert alarm.watch(str(folder))["status"]=="OK"
            for focus,label in [(True,"focused"),(False,"normal")]:
                deadline=time.monotonic()+75
                while ob.value.get("focused") is not focus:
                    assert time.monotonic()<deadline
                    time.sleep(.02)
                samples=ob.value["tick"]
                p.stdin.write("go\n")
                p.stdin.flush()
                assert p.stdout.readline().strip()=="DONE"
                time.sleep(.6)
                assert ob.value.get("focused") is focus
                wanted={f"{label}-{i}.txt" for i in range(100)}
                def found(g,kind):
                    with g.cv:
                        return len(wanted & {e["target"] for e in g.events if e["action"]==kind})
                results[label]={"opens":100,"holdMs":40,"samples":ob.value["tick"]-samples,
                                "byProcess":found(gate,"file"),"byFolder":found(gate2,"opened") if linux else None}
                if linux:assert results[label]["byFolder"]==100
            p.stdin.write("end\n")
            p.stdin.flush()
            assert p.wait(timeout=5)==0
            print("Transient coverage",json.dumps(results),flush=True)
        finally:
            ob.stop()
            alarm.stop()
            if p.poll() is None:p.kill()
            p.wait()
if __name__=="__main__":check()
