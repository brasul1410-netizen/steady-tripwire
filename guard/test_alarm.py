"""Linux folder-level signal. Only private temporary files created by this test."""
import sys, time, tempfile, subprocess, json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tripwire import Gate, FolderAlarm

def wait_for(f):
    start=time.monotonic()
    while time.monotonic()-start<4:
        if f():return
        time.sleep(.005)
    raise AssertionError("expected folder state missing")

def verify():
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp).resolve()
        folder=root/"guarded"
        folder.mkdir()
        sub=folder/"sub";sub.mkdir()
        (sub/"not-watched").write_text("test")
        (root/"outside").write_text("test")
        for i in range(100):
            (folder/f"brief-{i}").write_text("Synthetic",encoding="utf8")
        g=Gate()
        alarm=FolderAlarm(g)
        try:
            assert alarm.watch("no")["status"]=="DENY"
            assert alarm.watch(str(folder))["status"]=="OK"
            assert g.owner(dict(op="pin",slot="brief",name="fiction.txt",text="local only"))["status"]=="OK"
            g.owner({"op":"arm"})
            (sub/"not-watched").read_bytes()
            (root/"outside").read_bytes()
            time.sleep(.08)
            assert not g.locked and not alarm.value["count"]
            with ThreadPoolExecutor(1) as pool:
                task=pool.submit(g.invoke,"request_excerpt",{"slot":"brief"})
                wait_for(lambda:g.pending)
                decision=g.pending["id"]
                subprocess.run([sys.executable,"-I","-c",
                 'import sys,pathlib\nfor i in range(100): (pathlib.Path(sys.argv[1])/f"brief-{i}").open("rb").close()',str(folder)],
                 check=True,timeout=8)
                wait_for(lambda:alarm.value["count"]>=100)
                seen={e["target"] for e in g.events if e["action"]=="opened"}
                assert seen=={f"brief-{i}" for i in range(100)}
                assert g.locked and not g.released and task.result(timeout=2)["status"]=="DENY"
                assert g.owner(dict(op="approve",id=decision))["status"]=="DENY"
            alarm.stop()
            assert alarm.watch(str(folder))["status"]=="OK"
            g.owner({"op":"arm"})
            folder.rename(root/"renamed")
            wait_for(lambda:alarm.value["mode"]=="lost")
            assert g.locked
            return dict(distinctOpens=len(seen),cancelledPending=True,pausedOnMove=True)
        finally:
            alarm.stop()
if __name__=="__main__":
    if not sys.platform.startswith("linux"):raise SystemExit("Linux only")
    print(json.dumps(verify()))
