#!/bin/bash
# Record the gate's workspace app (with the patterns page) and scan it under
# each prototype rule, with C fresh, with C's session expired, and with
# every Server Action answer body removed from the HAR (strip).
# Needs SK, W, REPO and APP_ENGINE as gate.sh; the app must be started.
set -uo pipefail
M=$REPO/.github/gate/measure; H=$REPO/.github/gate/logins
for P in S0 S2 S2L; do for X in none c strip; do
  O=$W/m-$P-$X; rm -rf $O; mkdir -p $O; chmod 700 $O
  GATE_PATTERNS=1 node "$H/../record-workspaces.js" http://127.0.0.1:3100 gate-ws-a@siegekit.test gate-ws-b@siegekit.test gate-ws-c@siegekit.test \
    "$(cat "$W/password")" "$O/a.har" "$O/session-b" "$O/session-c" > $O/record.log 2>&1 || { echo "$P $X: recording failed"; tail -5 $O/record.log; continue; }
  [ $X = c ] && python3 -I $M/expire.py $O/session-c $O/session-c >/dev/null
  echo "   recorded Server Actions with no answer body: $(jq '[.log.entries[] | select(any(.request.headers[]; (.name | ascii_downcase) == "next-action")) | select((.response.content.text // "") == "")] | length' "$O/a.har")"
  [ $X = strip ] && python3 -I $M/strip.py $O/a.har >/dev/null
  printf '#!/bin/bash\nexec %s scan --yes --authorized-host 127.0.0.1 --no-save --report-dir %s/report --only access-control-write --har %s/a.har --har-user gate-ws-a@siegekit.test --replay-writes http://127.0.0.1:3100/\n' "$SK" $O $O > $O/scan.sh
  chmod +x $O/scan.sh
  printf 'test accounts\nchange test data\n' | SIEGEKIT_PROTO_LOG=$O/decisions.log SIEGEKIT_PROTO_ACCEPT=$P SIEGEKIT_SESSION_B="$(cat $O/session-b)" SIEGEKIT_SESSION_C="$(cat $O/session-c)" script -qec $O/scan.sh $O/scan.log >/dev/null
  echo "== $P C=$X exit $?"
  python3 -I $M/label.py $O
  python3 -I $M/decisions.py $O
done; done
