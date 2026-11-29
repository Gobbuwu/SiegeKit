# usage: decisions.py RUN_DIR - the prototype's per-replay decision inputs, by action name (the gate's own app)
import json, re, sys
d = sys.argv[1]
har = json.load(open(d + "/a.har"))
names = {"a1": "z1", "a2": "z2", "a3": "z3", "a4": "z4", "a5": "z5", "pref": "z6", "hidden": "z7", "a8": "z8", "b1": "y1", "b2": "y2", "b3": "y3"}
act = {}
for e in har["log"]["entries"]:
    h = {x["name"].lower(): x["value"] for x in e["request"]["headers"]}
    if "next-action" in h:
        t = (e["request"].get("postData") or {}).get("text", "")
        fs = [re.sub(r"^_\d+_", "", f) for f in re.findall(r'name="([^"]+)"', t)]
        act[h["next-action"]] = next((names[f] for f in fs if f in names), None)
try:
    lines = open(d + "/decisions.log").read().splitlines()
except OSError:
    lines = []
for ln in lines:
    a, _, rest = ln.partition(" ")
    if act.get(a):
        print("   ", act[a], re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "ID", rest)[:260])
