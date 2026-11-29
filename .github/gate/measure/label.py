# usage: label.py RUN_DIR - list write findings by action name (from the HAR's form fields)
import json, sys, re
d = sys.argv[1]
har = json.load(open(d + "/a.har"))
names = {"a1":"z1 err-page","a2":"z2 err-query","a3":"z3 revalidate-always","a4":"z4 flash-cookie","a5":"z5 same-redirect","pref":"z6 FLAW invisible+rv","hidden":"z7 FLAW invisible","a8":"z8 FLAW visible","b1":"y1 FLAW shuffled","b2":"y2 owner-only silent","b3":"y3 FLAW silent","b4":"y4 FLAW streamed-props only","b5":"y5 owner-only streamed-props",
         "name":"rename","note":"addNote FLAW","url":"setWebhook FLAW","topic":"setTopic","email":"addMember"}
act = {}
for e in har["log"]["entries"]:
    h = {x["name"].lower(): x["value"] for x in e["request"]["headers"]}
    if "next-action" in h:
        t = (e["request"].get("postData") or {}).get("text", "")
        fs = [f for f in re.findall(r'name="([^"]+)"', t) if "$ACTION" not in f and not f.isdigit()]
        fs = [re.sub(r"^_\d+_", "", f) for f in fs if re.sub(r"^_\d+_", "", f) != "workspace_id"]
        lab = next((names[f] for f in fs if f in names), None)
        if lab is None:
            lab = "archive" if e["request"]["url"].rstrip("/").count("/ws/") and not fs else ("feedback FLAW" if "/p/" in e["request"]["url"] else "other:" + ",".join(fs))
        act[h["next-action"]] = lab
if "--replays" in sys.argv:
    # One line per replay (SIEGEKIT_PROTO_HIDDEN's replay lines), by action name.
    for l in sorted(open(d + "/hidden.log").read().splitlines()):
        if l.startswith("replay "):
            m = re.search(r"action=(\S*) who=(.*?) read=(\S*) reads=(\d+) pageReads=(\d+) accepted=(\S+)", l)
            if not m:
                print("unparsed: " + l[:200]); continue
            path = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "ID", l.split(" ")[2])
            lab = act.get(m.group(1), 'action:' + m.group(1)[:8]) if m.group(1) else l.split(" ")[1] + " " + path
            print(f"{lab:28} {m.group(2) or 'none':5} read={m.group(3)} reads={m.group(4)} pageReads={m.group(5)} accepted={m.group(6)}")
    sys.exit(0)
rep = json.load(open(d + "/report/report.json"))
out = []
for f in rep["findings"]:
    m = re.search(r"Server Action ([0-9a-f]+)", f["message"])
    who = "C" if "as account C" in f["message"] else ("B" if "as account B" in f["message"] else "none")
    lab = act.get(m.group(1), "?") if m else re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "ID", f["location"]["uri"].split("://")[-1].split("/", 1)[-1])
    out.append(f'{f["severity"]:6} {f["ruleId"]:20} {lab:24} {who}')
w = [p for p in rep["plugins"] if p["id"] == "access-control-write"][0]
print(f'{w.get("requests")} requests')
print("\n".join(sorted(out)))
