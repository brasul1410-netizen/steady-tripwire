"""Functional coverage with fabricated strings only. Run from this directory."""
import unittest
import os
import pathlib
import itertools
import sys
import tempfile
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
import threading
from tripwire import Gate, Console, SLOTS, ACTIONS, encode, load, remote, rpc, safe_leaf, http

def pin(g,key="brief",text="Harmless excerpt"):
    return g.owner(dict(op="pin",slot=key,text=text,name="meeting.txt"))

def arm(g):
    g.owner(dict(op="arm"))

def ask(g,k="brief"):
    return g.invoke("request_excerpt",{"slot":k})

def pending(g):
    for _ in range(200):
        p=g.state()["pending"]
        if p:
            return p["id"]
        time.sleep(.005)
    raise AssertionError("No pending request")

def answer(g,k="brief",op="approve"):
    with ThreadPoolExecutor(1) as pool:
        f=pool.submit(ask,g,k)
        g.owner(dict(op=op,id=pending(g)))
        return f.result(2)

class GuardTest(unittest.TestCase):
    def setUp(self):
        self.g=Gate(wait=1)
        pin(self.g)
        arm(self.g)

    def test_private_metadata(self):
        r=self.g.invoke("scope",{})
        self.assertEqual(r["slots"],["brief"])
        self.assertNotIn("Harmless",str(r))
        self.assertNotIn("meeting",str(r))
    def test_paused_initially(self):
        g=Gate()
        pin(g)
        self.assertEqual(ask(g)["status"],"DENY")
    def test_unknown(self):
        for k in ["outside","",None,12,[],{},False]:
            self.assertEqual(ask(self.g,k)["status"],"DENY")
    def test_closed_schema(self):
        self.assertEqual(self.g.invoke("request_excerpt",dict(slot="brief",extra=True))["status"],"DENY")
        with self.assertRaises(ValueError):
            load(b'{"slot":1,"slot":2}')
    def test_release_once(self):
        self.assertEqual(answer(self.g)["untrustedExcerpt"],"Harmless excerpt")
        self.assertEqual(ask(self.g)["status"],"DENY")
        self.assertEqual(pin(self.g)["status"],"DENY")
        self.assertNotIn("Harmless",str(self.g.state()))
    def test_deny(self):
        self.assertEqual(answer(self.g,op="reject")["status"],"DENY")
        self.assertEqual(self.g.used,0)
    def test_expiry(self):
        self.g.wait=.03
        self.assertEqual(ask(self.g)["status"],"DENY")
    def test_session_expiry(self):
        g=Gate(now=lambda:0)
        pin(g);arm(g)
        g.now=lambda:1800
        self.assertEqual(ask(g)["status"],"DENY")
        self.assertFalse(g.slots)
    def test_pause_stop_remove_during_request(self):
        for op in ["pause","stop","unpin"]:
            g=Gate(wait=1);pin(g);arm(g)
            with ThreadPoolExecutor(1) as pool:
                f=pool.submit(ask,g)
                old=pending(g)
                g.owner(dict(op=op,slot="brief"))
                self.assertEqual(f.result(1)["status"],"DENY")
                self.assertEqual(g.owner(dict(op="approve",id=old))["status"],"DENY")
    def test_stale(self):
        g=self.g
        with ThreadPoolExecutor(1) as pool:
            f=pool.submit(ask,g)
            old=pending(g);g.owner(dict(op="reject",id=old))
            self.assertEqual(f.result(1)["status"],"DENY")
            f=pool.submit(ask,g)
            current=pending(g)
            self.assertNotEqual(old,current)
            self.assertEqual(g.owner(dict(op="approve",id=old))["status"],"DENY")
            self.assertFalse(f.done())
            g.owner(dict(op="reject",id=current))
            self.assertEqual(f.result(1)["status"],"DENY")
    def test_concurrent(self):
        with ThreadPoolExecutor(8) as pool:
            first=pool.submit(ask,self.g)
            key=pending(self.g)
            jobs=[pool.submit(ask,self.g) for _ in range(24)]
            self.assertTrue(all(j.result()["status"]=="DENY" for j in jobs))
            self.assertEqual(pin(self.g,text="Changed")["status"],"DENY")
            self.g.owner(dict(op="approve",id=key))
            self.assertEqual(first.result()["untrustedExcerpt"],"Harmless excerpt")
            self.assertEqual(self.g.owner(dict(op="approve",id=key))["status"],"DENY")
    def test_bytes(self):
        g=Gate(wait=1);arm(g)
        self.assertEqual(pin(g,text="Ж"*2049)["status"],"DENY")
        pin(g,text="Ж"*2048);pin(g,"notes","a"*2049)
        self.assertEqual(answer(g)["status"],"RELEASE")
        self.assertEqual(ask(g,"notes")["status"],"DENY")
        self.assertEqual(g.used,4096)
    def test_count(self):
        pin(self.g,"notes");pin(self.g,"reference")
        answer(self.g);answer(self.g,"notes")
        self.assertEqual(ask(self.g,"reference")["status"],"DENY")
    def test_markers(self):
        for body in ["a@example.org","0"*15,"password: example","a\u202eb","\0","   "]:
            self.assertEqual(pin(self.g,"notes",body)["status"],"DENY")
        self.assertEqual(safe_leaf("full/private/x.txt"),"x.txt")
    def test_previews(self):
        g=self.g
        for seq in itertools.product(ACTIONS,repeat=3):
            steps=[dict(action=a,slot="brief") for a in seq]
            rows=g.forecast(steps)
            seen=set()
            for a,r in zip(seq,rows):
                self.assertEqual(r["status"],("ASK" if a=="read" else "LOCAL") if a in {"read","draft"} and a not in seen else "DENY")
                seen.add(a)
        self.assertIsNone(g.pending)
        self.assertEqual(g.used,0)
        self.assertIsNone(g.draft)
    def test_plan_scopes(self):
        g=self.g
        for k in SLOTS[1:]:
            pin(g,k)
        rows=g.forecast([dict(action="read",slot=k) for k in SLOTS]+[dict(action="send")])
        self.assertEqual([r["status"] for r in rows],["ASK","ASK","DENY","DENY"])
        self.assertIn("onward",rows[-1]["reason"])
    def test_no_authority_from_preview(self):
        self.g.forecast([dict(action="read",slot="brief")])
        self.g.owner(dict(op="pause"))
        self.assertEqual(ask(self.g)["status"],"DENY")
    def test_quarantine(self):
        g=self.g
        a=g.invoke("stage_draft",{"text":"Hello"})
        self.assertEqual(a["status"],"LOCAL")
        self.assertEqual(g.invoke("stage_draft",{"text":"second"})["status"],"DENY")
        self.assertNotIn("Hello",str(g.events))
        g.owner(dict(op="stop"));arm(g)
        self.assertTrue(g.revoked);self.assertIsNone(g.draft)
        self.assertFalse(g.slots)
    def test_journal_bound(self):
        for _ in range(500):
            self.g.invoke("send",{})
        self.assertEqual(len(self.g.events),150)
    def test_rpc(self):
        self.assertEqual(rpc({"jsonrpc":"2.0","method":"tools/list","id":1},None,{})["error"]["code"],-32601)
        self.assertEqual(rpc([],None,{})["error"]["code"],-32600)

class Loopback(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.server=Console(self.temp.name,wait=2)
        self.t=threading.Thread(target=self.server.serve_forever,kwargs=dict(poll_interval=.01))
        self.t.start()
        self.path=str(pathlib.Path(self.temp.name)/"session.json")
        self.send=remote(self.path)
        self.g=self.server.gate

    def tearDown(self):
        self.server.shutdown()
        self.t.join()
        self.server.server_close()
        self.temp.cleanup()

    def test_separation(self):
        for p in ("/owner","/state","/setup","/demo"):
            with self.assertRaises(ValueError):
                self.send(p,dict(op="arm"))
        self.assertTrue(self.g.locked)
        self.assertFalse(self.server.owner in str(self.server.config))
        self.assertFalse(self.server.owner in pathlib.Path(self.path).read_text())
        if os.name!="nt":
            self.assertEqual(pathlib.Path(self.path).stat().st_mode & 0o077,0)
    def test_origin_and_format(self):
        for patch,code in [({"Origin":"https://invalid.example"},403),({"Host":"invalid.example"},403),
                           ({"Content-Type":"text/plain"},403),({"Authorization":"no"},403),
                           ({"Content-Length":"65537"},413)]:
            c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=2)
            c.request("POST","/owner",encode(dict(op="arm")),{"Authorization":"Bearer "+self.server.owner,"Content-Type":"application/json",**patch})
            self.assertEqual(c.getresponse().status,code)
            c.close()
        self.assertTrue(self.g.locked)
        self.assertEqual([item["target"] for item in self.server.inbound],["approval controls"]*5)
    def test_single_client(self):
        self.send("/connected",{})
        with self.assertRaises(ValueError):
            self.send("/connected",{})
        self.send("/disconnected",{})
        self.assertTrue(self.g.revoked)
    def test_hook_process(self):
        def run(name,path=None):
            return subprocess.run([sys.executable,"-I",str(pathlib.Path(__file__).with_name("tripwire.py")),"--hook",path or self.path],
                input=encode(dict(hook_event_name="PreToolUse",tool_name=name,tool_input={"file_path":"team/memo.txt","unused":"private"})),
                capture_output=True,timeout=4).returncode
        tool="mcp__tripwire__request_excerpt"
        self.assertEqual(run(tool),2)
        arm(self.g)
        self.assertEqual(run(tool),2)
        self.send("/connected",{})
        self.assertEqual(run(tool),0)
        for name in ["Read","Write","WebFetch","Bash","other"]:
            self.assertEqual(run(name),2)
        with ThreadPoolExecutor(1) as pool:
            pin(self.g)
            task=pool.submit(ask,self.g)
            pending(self.g)
            with self.assertRaises(ValueError):
                self.send("/owner",dict(op="approve"))
            self.assertEqual(subprocess.run([sys.executable,"-I",str(pathlib.Path(__file__).with_name("tripwire.py")),"--hook",self.path],
                  input=encode(dict(hook_event_name="PreToolUse",tool_name="WebFetch",
                        tool_input={"url":"https://example.invalid/fake?sample=not-retained"})),capture_output=True,timeout=4).returncode,2)
            self.assertEqual(task.result(timeout=2)["status"],"DENY")
            self.assertTrue(self.g.locked)
            self.assertIn("example.invalid",str(self.g.events))
            self.assertNotIn("not-retained",str(self.g.events))
        self.assertEqual(run(tool,"missing-session"),2)
        self.assertNotIn("team/",str(self.g.events))
        self.assertNotIn("private",str(self.g.events))
        self.assertIn("memo.txt",str(self.g.events))

if __name__=="__main__":
    unittest.main()
