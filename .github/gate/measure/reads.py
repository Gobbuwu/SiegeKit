# usage: reads.py RUN_DIR - the read check's findings and both checks' request counts
import json, re, sys
rep = json.load(open(sys.argv[1] + "/report/report.json"))
for p in rep["plugins"]:
    if p["id"] in ("access-control", "access-control-write"):
        print(f'   {p["id"]}: {p.get("requests")} requests, status {p.get("status")}')
for f in rep["findings"]:
    if f["sources"][0]["plugin"] == "access-control":
        print(f'   read {f["severity"]:6} {f["ruleId"]:24} {re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "ID", f["location"]["uri"].split("/", 3)[-1])}')
