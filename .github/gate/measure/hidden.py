# TEMPORARY (PR #99 measurement): what the page rule M1 leaves out.
# Reads SIEGEKIT_PROTO_HIDDEN's log; prints each case where something
# changed only outside what M1 compares (attributes, scripts, the RSC rows
# Next.js streams in script tags). --counts prints counts only (Porchlet).
import re, sys
counts = '--counts' in sys.argv
path = [a for a in sys.argv[1:] if a != '--counts'][0]
try:
    lines = sorted(set(open(path).read().splitlines()))
except FileNotFoundError:
    lines = []
n = {'write': 0, 'write-visible': 0, 'write-hidden-only': 0, 'write-both': 0,
     'read-same': 0, 'read-same-hidden-diff': 0, 'method-ignored': 0, 'method-ignored-hidden-diff': 0, 'undetermined': 0, 'write-changed-once-refused': 0}
show = []
for l in lines:
    kind = l.split(' ', 1)[0]
    m = re.search(r'hidden(?:Diff)?=\[(.*)\]$', l)
    hid = m.group(1) if m else ''
    if kind == 'write':
        n['write'] += 1
        vis = 'visibleChanged=true' in l
        n['write-visible'] += vis
        if hid and not vis:
            n['write-hidden-only'] += 1; show.append(l)
        if hid and vis:
            n['write-both'] += 1
        if 'changedOnce=true' in l and 'accepted=false' in l:
            n['write-changed-once-refused'] += 1; show.append(l)
    elif kind == 'undetermined':
        n[kind] += 1; show.append(l)
    elif kind in ('read-same', 'method-ignored'):
        n[kind] += 1
        if hid:
            n[kind + '-hidden-diff'] += 1; show.append(l)
print('   hidden: ' + ', '.join(f'{k} {v}' for k, v in n.items()))
if not counts:
    for l in show:
        print('   ' + l[:400])
