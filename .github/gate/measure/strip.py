# usage: strip.py HAR - blank every Server Action answer body in the HAR, as
# when the browser drops them, to measure each rule without A's outcome
import json, sys
p = sys.argv[1]
h = json.load(open(p))
n = 0
for e in h["log"]["entries"]:
    if any(x["name"].lower() == "next-action" for x in e["request"]["headers"]):
        e["response"]["content"].pop("text", None)
        e["response"]["content"]["size"] = -1
        n += 1
json.dump(h, open(p, "w"))
print(n, "answer bodies removed")
