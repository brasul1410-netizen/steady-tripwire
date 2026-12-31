"""Capture window demonstration: observe 32 temporary file opens with known lifetimes."""
import tempfile,sys,subprocess as sp,time,json
from pathlib import Path
from tripwire import Gate,Observer,FolderAlarm

def exercise():
    with tempfile.TemporaryDirectory() as name:
        d=Path(name)
        (d/"normal").mkdir()
        for i in range(32):
            (d/f"signal-{i}.txt").write_text("Synthetic",encoding="utf8")
        # Offsets vary between events. No external process or user file is involved.
        child="""import time,sys,pathlib
print('ready',flush=True)
input()
for i in range(32):
    with (pathlib.Path(sys.argv[1])/f'signal-{i}.txt').open('rb') as f:
        time.sleep([0.04,0.12,0.35,1][i%4])
    time.sleep(.11+(i%5)*.021)
time.sleep(.75)
"""
        g=Gate()
        obs=Observer(g)
        alarm=FolderAlarm(g)
        linux=sys.platform.startswith("linux")
        p=sp.Popen([sys.executable,"-I","-c",child,name],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        try:
            assert p.stdout.readline().strip()=="ready"
            assert obs.watch(p.pid,str(d/"normal"),False)["status"]=="OK"
            if linux:
                assert alarm.watch(str(d.resolve()))["status"]=="OK"
                g.owner({"op":"arm"})
            p.stdin.write("start\n");p.stdin.flush()
            assert p.wait(timeout=40)==0
            seen={e["target"] for e in g.events if e["action"]=="file"}
            def group(matches):
                return {str(ms):sum(f"signal-{i}.txt" in matches for i in range(k,32,4)) for k,ms in enumerate([40,120,350,1000])}
            opened={e["target"] for e in g.events if e["action"]=="opened"}
            if linux:
                assert g.locked and alarm.value["alert"] and len(opened)==32
            return {"process":group(seen),"folder":group(opened) if linux else None}
        finally:
            alarm.stop()
            obs.stop()
            if p.poll() is None:p.kill()
            p.wait()
if __name__=="__main__":
    print(json.dumps(exercise()))

