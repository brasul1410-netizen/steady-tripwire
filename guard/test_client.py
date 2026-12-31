"""One genuine stdio SDK connection and a temporary console, with synthetic data."""
import asyncio
import tempfile
import threading
import json
from importlib.metadata import version
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from tripwire import Console

async def run():
    with tempfile.TemporaryDirectory() as d, Console(d,wait=4) as s:
        thread=threading.Thread(target=s.serve_forever,daemon=True)
        thread.start()
        params=StdioServerParameters(**s.config["mcp"]["mcpServers"]["tripwire"])
        g=s.gate
        async with stdio_client(params) as (r,w), ClientSession(r,w) as client:
            await client.initialize()
            tools=await client.list_tools()
            assert {t.name for t in tools.tools}=={"scope","preflight","request_excerpt","stage_draft"}
            async def call(name,**kw):
                v=await client.call_tool(name,kw)
                return json.loads(v.content[0].text)
            assert (await call("request_excerpt",slot="brief"))["status"]=="DENY"
            g.owner(dict(op="arm"))
            g.owner(dict(op="pin",slot="brief",name="Example.txt",text="Thursday meeting"))
            scope=await call("scope")
            assert scope["slots"]==["brief"] and "Example" not in str(scope)
            rows=(await call("preflight",steps=[dict(action="read",slot="brief"),dict(action="upload")]))["steps"]
            assert [x["status"] for x in rows]==["ASK","DENY"]
            assert (await call("request_excerpt",slot="notes"))["status"]=="DENY"
            for op in ["reject","approve"]:
                task=asyncio.create_task(call("request_excerpt",slot="brief"))
                for _ in range(100):
                    if g.pending:
                        break
                    await asyncio.sleep(.01)
                assert g.pending and not task.done()
                g.owner(dict(op=op,id=g.pending["id"]))
                v=await task
                if op=="reject":
                    assert v["status"]=="DENY" and "Thursday" not in str(v)
                else:
                    assert v["untrustedExcerpt"]=="Thursday meeting"
            assert (await call("request_excerpt",slot="brief"))["status"]=="DENY"
            assert (await call("stage_draft",text="Unsent."))["status"]=="LOCAL"
            assert g.draft=="Unsent."
            g.owner(dict(op="stop"))
            assert (await call("scope"))["status"]=="DENY"
        s.shutdown()
        thread.join()
        print("MCP SDK",version("mcp"),"stdio lifecycle OK. 4 tools. No model involved.")
if __name__=="__main__":
    asyncio.run(run())
