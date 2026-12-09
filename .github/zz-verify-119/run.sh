#!/bin/bash
# TEMPORARY (issue #119, removed before merge): record Porchlet (a public
# checkout at $PORCHLET, read only) with its R3 recorder and scan it with
# access-control and access-control-write, dumping every write replay's
# decision inputs. Prints counts only; everything else goes in a blob only
# the thread's private key opens.
set -uo pipefail
D=$REPO/.github/zz-verify-119; mkdir -p "$W/private-out"; chmod 700 "$W/private-out"
for X in $(seq 1 "${REPEATS:-2}"); do
  O=$W/p-$X; rm -rf "$O"; mkdir -p "$O/private"; chmod 700 "$O/private"
  (cd "$PORCHLET" && scripts/e2e/make-admin.sh) > "$O/make-admin.log" 2>&1 || { echo "repeat $X: make-admin failed"; continue; }
  (cd "$PORCHLET" && R3_OUT="$O/private" npx playwright test -c scripts/siegekit/r3.playwright.config.ts > "$O/record.log" 2>&1) ||
    { echo "repeat $X: recording failed at $(grep -o 'r3-record.spec.ts:[0-9]*:[0-9]*' "$O/record.log" | tail -1)"; cp "$O/record.log" "$W/private-out/record-fail-$X.log"; continue; }
  printf '#!/bin/bash\nexec %s scan --no-save --fail-on info --only access-control,access-control-write --har %s/private/a.har --har-user %s --replay-writes --report-dir %s/report http://127.0.0.1:3000/\n' "$SK" "$O" "$(jq -r .a "$O/private/accounts.json")" "$O" > "$O/scan.sh"
  chmod +x "$O/scan.sh"
  printf 'test accounts\nchange test data\n' | SIEGEKIT_ZZ_DUMP="$O/dump.json" SIEGEKIT_SESSION_B="$(cat "$O/private/session-b.txt")" SIEGEKIT_SESSION_C="$(cat "$O/private/session-c.txt")" script -qec "$O/scan.sh" "$O/scan.log" >/dev/null
  echo "== repeat $X exit $?"
  jq -r '.plugins[] | "  \(.id): \(.status), \(.findings) finding(s), \(.requests) requests"' "$O/report/report.json"
  jq -r '"  undetermined replays: \([.[] | select(.judge == 2)] | length), refuted: \([.[] | select(.refutedBy != "")] | length), not sent: \([.[] | select(.notSent != "")] | length), gone: \([.[] | select(.gone)] | length)"' "$O/dump.json"
  jq -r '.plugins[] | select(.id | startswith("access")) | "  \(.id) gaps by cause: \([.gaps[]?.cause] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' "$O/report/report.json"
  mkdir -p "$W/private-out/$X"; cp "$O/report/report.json" "$O/dump.json" "$O/scan.log" "$O/private/a.har" "$W/private-out/$X/"
done 2>&1 | tee "$W/summary.txt"
(cd "$W" && tar czf private-out.tgz private-out && openssl rand -hex 32 > k && openssl enc -aes-256-cbc -pbkdf2 -pass file:k -in private-out.tgz -out private-out.enc && openssl pkeyutl -encrypt -pubin -inkey "$D/pub.pem" -pkeyopt rsa_padding_mode:oaep -in k -out k.enc && rm -f k private-out.tgz)
echo "PRIVATE-KEY-BLOB $(base64 -w0 "$W/k.enc")"
echo "PRIVATE-DATA-BLOB $(base64 -w0 "$W/private-out.enc")"
echo "== SUMMARY"; cat "$W/summary.txt"
