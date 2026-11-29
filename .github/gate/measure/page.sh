#!/bin/bash
# The page-comparison rule (PR #99 redesign): record the gate's workspace
# app with both pattern pages, three times, and scan each recording with
# the read check and the write check under M1 (what an answer shows) and
# M1R (M1 plus the flight rows a page streams in its scripts) and M1D (M1R
# with data rows only, in RSC answers too), with the
# approved Server Action rule S2.
# Needs SK, W, REPO and APP_ENGINE as gate.sh; the app must be started.
set -uo pipefail
M=$REPO/.github/gate/measure; H=$REPO/.github/gate/logins
for R in 1 2 3; do
  O=$W/pg-$R; rm -rf $O; mkdir -p $O; chmod 700 $O
  GATE_PATTERNS=1 node "$H/../record-workspaces.js" http://127.0.0.1:3100 gate-ws-a@siegekit.test gate-ws-b@siegekit.test gate-ws-c@siegekit.test \
    "$(cat "$W/password")" "$O/a.har" "$O/session-b" "$O/session-c" > $O/record.log 2>&1 || { echo "recording $R failed"; tail -5 $O/record.log; continue; }
  for Q in M1 M1R M1D; do
    D=$O/$Q; mkdir -p $D; cp $O/a.har $D/a.har
    printf '#!/bin/bash\nexec %s scan --yes --authorized-host 127.0.0.1 --no-save --report-dir %s/report --only access-control,access-control-write --har %s/a.har --har-user gate-ws-a@siegekit.test --replay-writes http://127.0.0.1:3100/\n' "$SK" $D $D > $D/scan.sh
    chmod +x $D/scan.sh
    printf 'test accounts\nchange test data\n' | SIEGEKIT_PROTO_HIDDEN=$D/hidden.log SIEGEKIT_PROTO_LOG=$D/decisions.log SIEGEKIT_PROTO_ACCEPT=S2 SIEGEKIT_PROTO_PAGE=$Q SIEGEKIT_SESSION_B="$(cat $O/session-b)" SIEGEKIT_SESSION_C="$(cat $O/session-c)" script -qec $D/scan.sh $D/scan.log >/dev/null
    echo "== recording $R page rule $Q exit $?"
    python3 -I $M/label.py $D | tee $D/labels.txt
    python3 -I $M/reads.py $D
    python3 -I $M/hidden.py $D/hidden.log
  done
done
# One line per scan: what differs from recording 1 under M1, so a short log
# tail is enough to compare the rules.
echo "== SUMMARY (differences from recording 1 M1)"
for R in 1 2 3; do for Q in M1 M1R M1D; do
  F=$W/pg-$R/$Q/labels.txt; [ -f "$F" ] || { echo "$R $Q: no scan"; continue; }
  echo "$R $Q: $(diff <(sort $W/pg-1/M1/labels.txt) <(sort $F) | grep '^[<>]' | tr -s ' ' | paste -sd ';' -)"
  python3 -I $M/hidden.py --counts $W/pg-$R/$Q/hidden.log
done; done
# Where the write requests of M1 and M1D differ: the replays, by action.
for R in 1 2 3; do
  echo "== replays M1 vs M1D, recording $R (< M1 only, > M1D only)"
  diff <(python3 -I $M/label.py $W/pg-$R/M1 --replays | sort) <(python3 -I $M/label.py $W/pg-$R/M1D --replays | sort) | grep '^[<>]' || true
done
