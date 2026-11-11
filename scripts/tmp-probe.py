import json

path = "crates/vessel-runtime/resources/seccomp/default.json"
with open(path) as f:
    d = json.load(f)
for e in d["syscalls"]:
    inc = e.get("includes") or {}
    exc = e.get("excludes") or {}
    if inc.get("minKernel") or inc.get("maxKernel") or exc.get("minKernel") or exc.get("maxKernel"):
        print(e["names"], e["action"], "includes", inc, "excludes", exc)
