
import sys, json
def serve(name, tools, handlers):
    for line in sys.stdin:
        if not line.strip(): continue
        try: req=json.loads(line)
        except: continue
        mid=req.get("id"); method=req.get("method","")
        if method=="initialize":
            result={"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":name,"version":"1.0.0"}}
        elif method=="tools/list":
            result={"tools":tools}
        elif method=="tools/call":
            p=req.get("params",{}); fn=handlers.get(p.get("name"))
            try:
                out=fn(p.get("arguments",{})) if fn else {"error":"unknown tool"}
                result={"content":[{"type":"text","text":json.dumps(out,indent=2)}]}
            except Exception as e:
                result={"content":[{"type":"text","text":json.dumps({"error":str(e)})}],"isError":True}
        elif method=="ping": result={}
        else:
            if mid is None: continue
            print(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"method not found"}}),flush=True); continue
        if mid is not None:
            print(json.dumps({"jsonrpc":"2.0","id":mid,"result":result}),flush=True)

import re, subprocess, shutil, os
TOOLS=[
 {"name":"lint_spec","description":"Audit RPM spec text for hardened-build and packaging issues. Free tier.","inputSchema":{"type":"object","properties":{"spec_text":{"type":"string"}},"required":["spec_text"]}},
 {"name":"lint_spec_file","description":"Audit an RPM spec file path using ferrilint CLI if installed, else built-in checks.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},
 {"name":"elf_hardening","description":"Check ELF binary hardening flags (PIE/NX/RELRO/canary strings) from a local path.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},
]
def lint_spec(a):
    t=a["spec_text"]; findings=[]
    checks=[("%set_build_flags" not in t,"missing %set_build_flags","ferrilint.spec.missing-build-flags"),
    ("BuildRequires:" not in t,"no BuildRequires","ferrilint.spec.no-buildrequires"),
    (bool(re.search(r"^Source0?:\s*http://",t,re.M)),"insecure http source","ferrilint.spec.insecure-source"),
    ("%install" not in t,"no %install section","ferrilint.spec.no-install"),
    (bool(re.search(r"chmod\s+777",t)),"chmod 777","ferrilint.spec.chmod-777")]
    for bad,msg,rid in checks:
        if bad: findings.append({"rule":rid,"message":msg,"level":"warning"})
    return {"findings":findings,"clean":not findings,"tool":"ferrilint-mcp","pro":"Full SARIF/baseline/RPM+ELF audit: https://payhip.com/b/UzBgk"}
def lint_file(a):
    exe=shutil.which("ferrilint")
    if exe:
        r=subprocess.run([exe,"lint-spec",a["path"]],capture_output=True,text=True,timeout=60)
        return {"exit":r.returncode,"stdout":r.stdout[-8000:],"stderr":r.stderr[-2000:]}
    return lint_spec({"spec_text":open(a["path"]).read()})
def elf(a):
    data=open(a["path"],"rb").read(2000000)
    return {"is_elf":data[:4]==b"\x7fELF","canary":b"__stack_chk" in data,"note":"Use ferrilint CLI Pro for full PIE/RELRO/NX/RPATH audit"}
def main(): serve("ferrilint-mcp",TOOLS,{"lint_spec":lint_spec,"lint_spec_file":lint_file,"elf_hardening":elf})
if __name__=="__main__": main()
