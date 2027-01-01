"""Run a reviewed, local text-processing image with no network or file shares.
No pulling, daemon selection by input, shell interpolation or forwarding host environment.
Requires a trusted local Docker Engine with Linux containers. Opt-in CLI only.
"""
import json, os, pathlib, re, secrets, shutil, subprocess, sys, tempfile, threading
from contextlib import suppress

def run(image, text, timeout=60):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}",image):
        raise ValueError("Use the exact ID of a trusted local image")
    if not text.strip() or len(text.encode())>4096 or "\0" in text:
        raise ValueError("Use 1–4096 bytes of non-sensitive UTF-8 text")
    docker=shutil.which("docker")
    if not docker or pathlib.Path(docker).suffix.lower() in (".bat",".cmd"):
        raise RuntimeError("Local Docker Engine required")
    name="tripwire-"+secrets.token_hex(16)
    endpoint="npipe:////./pipe/docker_engine" if os.name=="nt" else "unix:///var/run/docker.sock"
    env={k:os.environ[k] for k in ("SystemRoot","WINDIR","TEMP","TMP","PATH") if k in os.environ}
    with tempfile.TemporaryDirectory() as tmp:
        base=[docker,"--config",tmp,"--host",endpoint]
        inspect=subprocess.run(base+["image","inspect",image],env=env,cwd=tmp,check=True,
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
        desc=json.loads(inspect.stdout)[0]
        if desc["Id"]!=image or desc["Os"]!="linux" or desc["Config"].get("Volumes"):
            raise ValueError("Use a Linux image without declared volumes")
        args=["run","-i","--name",name,"--rm","--pull=never","--network=none",
              "--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
              "--user=65534:65534","--pids-limit=64","--memory=512m","--cpus=1",
              "--log-driver=none","--ipc=none","--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
              image]
        data=bytearray()
        full=threading.Event()
        with subprocess.Popen(base+args,env=env,cwd=tmp,stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
            def copy():
                try:
                    chunk=proc.stdout.read(65537)
                    data.extend(chunk)
                    if len(chunk)>65536:
                        full.set()
                        proc.kill()
                except OSError:
                    full.set()
            t=threading.Thread(target=copy,daemon=True)
            t.start()
            try:
                proc.stdin.write(text.encode())
                proc.stdin.close()
                code=proc.wait(timeout=timeout)
                t.join(2)
                if full.is_set() or code or t.is_alive():
                    raise RuntimeError("Output too large or isolated task failed")
                return data.decode("utf8")
            finally:
                if proc.poll() is None:
                    proc.kill()
                if proc.returncode or proc.poll() is None or full.is_set():
                    with suppress(Exception):
                        subprocess.run(base+["rm","--force",name],cwd=tmp,env=env,timeout=12,
                                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

if __name__=="__main__":
    if len(sys.argv)!=2:
        sys.exit("Usage: python -I offline.py sha256:FULL_LOCAL_IMAGE_ID  (text via stdin)")
    try:
        answer=run(sys.argv[1],sys.stdin.buffer.read(4097).decode("utf8"))
        # Terminal-safe JSON. Do not execute, render as HTML, or open URLs in output.
        print(json.dumps({"untrustedDraft":answer},ensure_ascii=True))
    except Exception:
        sys.exit("Offline task refused or failed. No unrestricted retry. Check the local daemon for a stopped task.")

