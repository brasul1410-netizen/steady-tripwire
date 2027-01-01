"""A temporary local fixture with synthetic data. No access to private user files."""
from pathlib import Path
import json,subprocess,os,tempfile,secrets
from offline import run

def verify():
    with tempfile.TemporaryDirectory() as d,tempfile.TemporaryDirectory() as build:
        host=Path(d)/"restricted.txt"
        host.write_text("Fictional data only")
        marker="TW_FIXTURE_ONLY"
        os.environ[marker]="private"
        program='''import sys, os, json, pathlib
p=pathlib.Path(sys.stdin.read())
try:
 p.read_text()
 visible=True
except FileNotFoundError:
 visible=False
try:
 pathlib.Path("/scratch.txt").write_text("sample")
 write=True
except OSError:
 write=False
print(json.dumps({"read":visible,"write":write,"interfaces":sorted(os.listdir("/sys/class/net")),"uid":os.getuid(),"inherited":"TW_FIXTURE_ONLY" in os.environ,"task":p.name.upper()}))
'''
        path=Path(build)
        (path/"demo.py").write_text(program)
        (path/"Dockerfile").write_text('FROM python:3.12-alpine\nCOPY demo.py /demo.py\nENTRYPOINT ["python","-I","/demo.py"]\n')
        subprocess.run(["docker","build","--network=none","--iidfile",str(path/"image.id"),str(path)],check=True,timeout=135)
        image=(path/"image.id").read_text().strip()
        try:
            assert host.read_text()=="Fictional data only"
            for _ in range(3):
                evidence=json.loads(run(image,str(host)))
                assert evidence==dict(read=False,write=False,interfaces=["lo"],uid=65534,inherited=False,task="RESTRICTED.TXT"),evidence
            print("Offline fixture",json.dumps(evidence),"3/3")
        finally:
            subprocess.run(["docker","image","rm",image],check=False)
            del os.environ[marker]
if __name__=="__main__":verify()
