# usage: expire.py IN OUT - set expires_at in the Supabase session cookie of a "Cookie: ..." session file to 60 s ago
import sys, json, base64, re, time
line = open(sys.argv[1]).read().strip()
if not line.startswith("Cookie: "):
    sys.exit("not a Cookie: session file")
parts = [p.split("=", 1) for p in line[8:].split("; ")]
groups = {}
for n, v in parts:
    base = re.sub(r"\.\d+$", "", n)
    if v.startswith("base64-") or re.search(r"\.\d+$", n) and base in [re.sub(r"\.\d+$", "", m) for m, w in parts if w.startswith("base64-")]:
        groups.setdefault(base, []).append((n, v))
def load(chunks):
    chunks.sort(key=lambda kv: int(kv[0].rsplit(".", 1)[1]) if re.search(r"\.\d+$", kv[0]) else -1)
    val = "".join(v for _, v in chunks)[len("base64-"):]
    try:
        d = json.loads(base64.urlsafe_b64decode(val + "=" * (-len(val) % 4)))
    except ValueError:
        return None
    return d if isinstance(d, dict) and "access_token" in d else None
found = [(b, c, load(c)) for b, c in groups.items()]
found = [f for f in found if f[2] is not None]
if len(found) != 1:
    sys.exit("expected one Supabase session cookie, found %d" % len(found))
base, chunks, s = found[0]
s["expires_at"] = int(time.time()) - 60
nv = "base64-" + base64.urlsafe_b64encode(json.dumps(s, separators=(",", ":")).encode()).decode().rstrip("=")
names = {n for n, _ in chunks}
out = [f"{n}={v}" for n, v in parts if n not in names] + [f"{base}={nv}"]
open(sys.argv[2], "w").write("Cookie: " + "; ".join(out) + "\n")
print("cookie", base, "chunks", len(chunks), "new len", len(nv))
