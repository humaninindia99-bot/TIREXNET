import os, json, base64, getpass, subprocess, sys
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

REPO = "HRMPMADEUA/HRMP-AETHER"
BRANCH = "main"
FILES = [
".github/workflows/build-windows.yml",
"windows/THIRD_PARTY_NOTICES.md",
"windows/docs/ENGINES.md",
"windows/scripts/engines.lock.json",
"windows/scripts/fetch-engines.ps1",
"windows/tests/TIREXNET.Tests/EngineLockTests.cs"
]

ROOT = Path.home() / "HRMP-AETHER"
os.chdir(ROOT)
token = getpass.getpass("GitHub Token: ").strip()
if not token: sys.exit("Token missing")

def api(method, path, data=None, missing_ok=False):
    req = Request("https://api.github.com"+path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={"Authorization":"Bearer "+token,
        "Accept":"application/vnd.github+json",
        "X-GitHub-Api-Version":"2022-11-28"})
    try:
        with urlopen(req, timeout=60) as r:
            b=r.read()
            return json.loads(b) if b else {}
    except HTTPError as e:
        if missing_ok and e.code == 404:
            return None
        raise RuntimeError(f"GitHub {e.code}: {e.read().decode(errors='replace')}")

def git(*args):
    return subprocess.run(["git",*args],cwd=ROOT,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE)

ref=api("GET",f"/repos/{REPO}/git/ref/heads/{BRANCH}")
parent=ref["object"]["sha"]
base=api("GET",f"/repos/{REPO}/git/commits/{parent}")["tree"]["sha"]
entries=[]

for path in FILES:
    status=git("status","--porcelain","--",path).stdout.decode().strip()
    if not status: continue
    f=ROOT/path
    if not f.is_file(): raise RuntimeError("Missing local file: "+path)

    old=git("show",f"HEAD:{path}")
    baseline=old.stdout if old.returncode==0 else None

    remote=api("GET",f"/repos/{REPO}/contents/{path}?ref={BRANCH}",missing_ok=True)
    remote_data=base64.b64decode(remote["content"]) if remote else None
    if remote_data != baseline:
        raise RuntimeError("CONFLICT on GitHub: "+path+"; no commit made")

    blob=api("POST",f"/repos/{REPO}/git/blobs",{
        "content":base64.b64encode(f.read_bytes()).decode(),
        "encoding":"base64"})
    idx=git("ls-files","--stage","--",path).stdout.decode().strip()
    mode=idx.split()[0] if idx else "100644"
    entries.append({"path":path,"mode":mode,"type":"blob","sha":blob["sha"]})
    print("[READY]",path)

if not entries: sys.exit("No V11 modified files found.")

tree=api("POST",f"/repos/{REPO}/git/trees",{"base_tree":base,"tree":entries})
commit=api("POST",f"/repos/{REPO}/git/commits",{
    "message":"TIREXNET Windows V11 integration [skip ci]",
    "tree":tree["sha"],"parents":[parent]})

latest=api("GET",f"/repos/{REPO}/git/ref/heads/{BRANCH}")
if latest["object"]["sha"]!=parent:
    raise RuntimeError("main changed; refusing to overwrite")

api("PATCH",f"/repos/{REPO}/git/refs/heads/{BRANCH}",
    {"sha":commit["sha"],"force":False})
print("\nSUCCESS:",commit["sha"])
print("https://github.com/"+REPO+"/commit/"+commit["sha"])
