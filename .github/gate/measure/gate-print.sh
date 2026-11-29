#!/bin/bash
# TEMPORARY (PR #99 measurement): each access-check finding of a gate scan
# (severity, rule, the start of its message), and what the page rule M1
# leaves out (hidden.py), so two runs can be compared finding by finding.
r=$1; M=$(dirname "$0")
echo "== PROTO $(grep -v '^#' "$M/proto.env" | grep PAGE)"
jq -r '.findings[] | select(any(.sources[]?; .plugin | startswith("access-control"))) | "PROTO-FINDING \(.severity) \(.ruleId) \(.message | .[0:200])"' "$r" | sort
python3 -I "$M/hidden.py" /tmp/siegekit-hidden.log
grep -h '^write ' /tmp/siegekit-hidden.log 2>/dev/null | sed -E 's/hidden=\[.*$//; s/^/PROTO-READS /' | sort | uniq -c
rm -f /tmp/siegekit-hidden.log
