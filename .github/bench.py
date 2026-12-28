import json,os,time
from pathlib import Path
import sync_gitee as m

api=m.gitee
m.REPO="fw-bench-52234224839-1"
m.PROJECT="/repos/sskyswitch/"+m.REPO
m.RELEASES=m.PROJECT+"/releases"
assert api("GET","/user")["login"].lower()=="sskyswitch"
print("Account verified")
obj=api("GET",m.PROJECT)
assert obj["private"] and obj["path"]==m.REPO and obj["owner"]["login"].lower()=="sskyswitch"
old=api("GET",m.RELEASES+"/tags/latest")
assert old["id"]==1529479
print("Private repository verified")
source=json.loads(Path("source.json").read_text())
assert source["name"]=="Firmware 23.6.0"
tag="check-"+str(int(os.environ["GITHUB_RUN_ID"]))
target=None
def isolated(method,route,**kw):
    global target
    if route==m.PROJECT and method=="GET":
        return obj
    if route==m.RELEASES+"/tags/latest" and method=="GET":
        return api(method,m.RELEASES+"/tags/"+tag,**kw)
    if route==m.RELEASES and method=="POST":
        kw["tag_name"]=tag
        result=api(method,route,**kw)
        assert result["tag_name"]==tag and result["id"]!=1529479
        target=m.RELEASES+"/"+str(result["id"])
        return result
    if target and route in (target,target+"/attach_files"):
        if method=="PATCH":
            kw["tag_name"]=tag
        return api(method,route,**kw)
    raise SystemExit("Unexpected route")
m.gitee=isolated
assert not api("GET",m.RELEASES+"/tags/"+tag,optional=True)
start=time.monotonic()
m.sync(source)
elapsed=time.monotonic()-start
assert target
r=api("GET",m.RELEASES+"/tags/"+tag)
assert not r["prerelease"] and target==m.RELEASES+"/"+str(r["id"])
files=api("GET",target+"/attach_files",per_page=100)
assert len(files)==35 and sum(f["size"] for f in files)==340574296
print("BENCH_RESULT",elapsed,len(files))
api("DELETE",target)
print("Temporary release removed")
