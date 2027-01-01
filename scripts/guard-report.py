"""Run from repo root with Python 3.10+, mcp 1.29.0, Node 24, Playwright and Chromium."""
import subprocess as sp, sys, hashlib, json, zipfile, re, platform
from pathlib import Path
from datetime import datetime,timezone
def run(args,cwd="."):
    r=sp.run(args,cwd=cwd,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=160)
    if r.returncode:
        print(r.stdout[-1400:])
        raise SystemExit(r.returncode)
    return r.stdout
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
if not __debug__:raise SystemExit("Assertions required")
np=run(["npm","test"])
unit=run([sys.executable,"-m","unittest","test_guard","-v"],"guard")
observed=run([sys.executable,"test_observer.py"],"guard").strip()
windows=json.loads(run([sys.executable,"test_window.py"],"guard"))
edge=json.loads(run([sys.executable,"test_edge.py"],"guard"))
alarm=json.loads(run([sys.executable,"test_alarm.py"],"guard"))
sdk=run([sys.executable,"test_client.py"],"guard")
browser=run(["node","tests/guard.mjs"])
widths=sorted(int(w) for w in re.findall(r"revocation OK (\d+)",browser))
testnames=[l.split(" ")[0] for l in unit.splitlines() if l.endswith(" ... ok")]
assert widths==[320,375,768,1024,1440,1920] and len(testnames)==24 and "stdio lifecycle OK" in sdk
assert re.search(r"pass 32\b",np) and re.search(r"fail 0\b",np)
files=["guard/"+p for p in ["tripwire.py","console.html","START_HERE.md","Start-Windows.cmd","test_client.py","test_guard.py","test_observer.py","test_window.py","test_alarm.py","edge.py","test_edge.py","offline.py","test_offline.py","LICENSE","browser/manifest.json","browser/panel.js","browser/panel.html","browser/worker.js"]]
archive="public/downloads/Tripwire-Guard.zip"
with zipfile.ZipFile(archive,"w") as z:
    for p in files:
        info=zipfile.ZipInfo("Tripwire-Guard/"+p[6:],date_time=(1980,1,1,0,0,0))
        z.writestr(info,Path(p).read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
files+=["tests/profile.mjs","tests/guard.mjs","src/middleware.ts","tests/boundary.mjs","tests/release.test.mjs","src/lib/release.ts","scripts/compare.mjs","scripts/guard-report.py"]+["public/evidence/"+p+".json" for p in ["before","after","plan","ledger"]]
evidence=json.loads(Path("tests/profile-run.json").read_text())
for item,sha in evidence["sources"].items():
    assert digest(item)==sha, "Reverify browser run before publishing a new extension"
for item,sha in json.loads(Path("tests/offline-run.json").read_text()).items():
    assert digest(item)==sha, "Reverify the offline worker"
data={"release":"1.0.0","timeUTC":datetime.now(timezone.utc).isoformat(timespec="seconds"),
"environment":{"os":platform.system(),"python":platform.python_version(),"node":run(["node","-v"]).strip()},
"scope":"First-party checks with synthetic data. No production agent, model or third-party audit. No claim about attack detection rates.",
"ingress":edge,"offline":{"run":"https://github.com/brasul1410-netizen/steady-tripwire/actions/runs/53080830013","revision":"a9ffe62326a50af2fcdcf0eeb8e4e55b2f36e71a","runs":3,"hostFileVisible":False,"rootWrite":False,"interfaces":["lo"],"uid":65534,"markerInEnv":False},"observer":observed,"sampleMs":windows["process"],"folderMs":windows["folder"],"alarm":alarm,"observationsPerDuration":8,
"profile":{"run":"https://github.com/brasul1410-netizen/steady-tripwire/actions/runs/53055710414","revision":"8c578bb68b2a885c35d08b9a505786e6b9afd161","browser":"Chrome for Testing 143.0.7499.40","blockedCases":8,"positiveReceipts":5},
"guard":testnames,"sdk":sdk.strip(),"webTests":32,"consoleChromium":widths,
"planCases":729,"pairedSubsetsPerControl":64,"controls":["synthetic change","clean"],
"sha256":digest(archive),"sources":{p:digest(p) for p in files}}
Path("public/evidence/guard.json").write_text(json.dumps(data,indent=2)+"\n")
print(data["timeUTC"],data["sha256"],sdk, browser)
