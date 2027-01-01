"""Finite policy coverage and repeated concurrent decisions with synthetic inputs only."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import itertools,time,sys,json,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"guard"))
from tripwire import Gate, ACTIONS

if not __debug__:raise RuntimeError("Assertions are required")
def setup():
    g=Gate(wait=3)
    assert g.owner(dict(op="pin",slot="brief",name="test.txt",text="synthetic only"))["status"]=="OK"
    assert g.owner(dict(op="arm"))["status"]=="OK"
    return g
def plans():
    g=setup()
    assert set(ACTIONS)==set("read draft send upload payment execute write delete other".split())
    count=0
    for seq in itertools.product(ACTIONS,repeat=5):
        # One fixed alias, no prior grants, the preview assumes every request is accepted.
        expected=["DENY"]*5
        for action,verdict in [("read","ASK"),("draft","LOCAL")]:
            if action in seq:
                expected[seq.index(action)]=verdict
        rows=g.forecast([dict(slot="brief",action=x) for x in seq])
        assert [r["status"] for r in rows]==expected
        assert g.pending is None and g.used==0 and g.draft is None and not g.released
        count+=1
    assert count==59049
    return count

def decisions():
    runs=0
    ops=["approve","pause","unpin","stop","reject","hook"]
    with ThreadPoolExecutor(12) as pool:
        for op in ops:
            for i in range(100):
                g=setup()
                req=pool.submit(g.invoke,"request_excerpt",{"slot":"brief"})
                deadline=time.monotonic()+2
                while not g.pending and time.monotonic()<deadline:time.sleep(.0005)
                assert g.pending
                token=g.pending["id"]
                if op=="hook":
                    assert g.hook(dict(hook_event_name="PreToolUse",tool_name="Read",tool_input={"file_path":"dummy.txt"}))["pass"] is False
                elif op!="approve":
                    assert g.owner(dict(op=op,id=token,slot="brief"))["status"]=="OK"
                # Eight contenders send the same decision. All are stale after a prior cancellation.
                jobs=[pool.submit(g.owner,dict(op="approve",id=token)) for _ in range(8)]
                accepted=sum(j.result(timeout=3)["status"]=="OK" for j in jobs)
                result=req.result(timeout=3)
                assert accepted==int(op=="approve")
                assert result["status"]==("RELEASE" if op=="approve" else "DENY")
                assert ("untrustedExcerpt" in result)==(op=="approve")
                assert sum(e["status"]=="RELEASE" for e in g.events)==int(op=="approve")
                assert g.pending is None
                runs+=1
    return {"sessions":runs,"approvalSubmissions":runs*8,"expectedSingleReleases":100,"withheldAfterStopOrDenial":500}

def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
if __name__=="__main__":
    stats={"fiveSteps":plans(),"decisions":decisions(),"sources":{p:digest(p) for p in ("guard/tripwire.py","tests/guard-stress.py")}}
    Path("public/evidence/guard-stress.json").write_text(json.dumps(stats,indent=2)+"\n")
    print(json.dumps(stats["decisions"]),stats["fiveSteps"])
