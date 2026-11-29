#!/bin/bash
# Record Porchlet (a public checkout at $PORCHLET, read only) and scan it under
# each prototype rule, with C fresh, with C's session expired and with every
# Server Action answer body removed from the HAR (strip). Prints
# counts only: Porchlet's own findings are never printed in a public log.
set -uo pipefail
M=$REPO/.github/gate/measure
for P in S0 S2 S2L; do for X in none c strip; do
  O=$W/p-$P-$X; rm -rf "$O"; mkdir -p "$O/private"; chmod 700 "$O/private"
  (cd $PORCHLET && scripts/e2e/make-admin.sh >/dev/null 2>&1) || { echo "$P $X: make-admin failed"; continue; }
  (cd $PORCHLET && R2_OUT="$O/private" npx playwright test -c scripts/siegekit/playwright.config.ts > "$O/record.log" 2>&1) || { echo "$P $X: recording failed"; continue; }
  [ $X = c ] && python3 -I $M/expire.py $O/private/session-c.txt $O/private/session-c.txt >/dev/null
  echo "   recorded Server Actions with no answer body: $(jq '[.log.entries[] | select(any(.request.headers[]; (.name | ascii_downcase) == "next-action")) | select((.response.content.text // "") == "")] | length' "$O/private/a.har") of $(jq '[.log.entries[] | select(any(.request.headers[]; (.name | ascii_downcase) == "next-action"))] | length' "$O/private/a.har")"
  [ $X = strip ] && python3 -I $M/strip.py $O/private/a.har >/dev/null
  printf '#!/bin/bash\nexec %s scan --no-save --fail-on info --only access-control,access-control-write --har %s/private/a.har --har-user %s --replay-writes --report-dir %s/report http://127.0.0.1:3000/\n' "$SK" "$O" "$(jq -r .a "$O/private/accounts.json")" "$O" > "$O/scan.sh"
  chmod +x "$O/scan.sh"
  printf 'test accounts\nchange test data\n' | SIEGEKIT_PROTO_LOG="$O/private/decisions.log" SIEGEKIT_PROTO_ACCEPT=$P SIEGEKIT_SESSION_B="$(cat "$O/private/session-b.txt")" SIEGEKIT_SESSION_C="$(cat "$O/private/session-c.txt")" script -qec "$O/scan.sh" "$O/scan.log" >/dev/null
  echo "== $P C=$X exit $?"
  jq -r '.plugins[] | "  \(.id): \(.status), \(.findings) finding(s), \(.requests) requests"' "$O/report/report.json"
  mkdir -p "$W/private-out/$P-$X"; cp "$O/report/report.json" "$O/private/decisions.log" "$W/private-out/$P-$X/" 2>/dev/null
done; done
# Porchlet's findings and decisions, readable only with the thread's private
# key: the public log shows ciphertext only.
(cd "$W" && tar czf private-out.tgz private-out && openssl rand -hex 32 > k && openssl enc -aes-256-cbc -pbkdf2 -pass file:k -in private-out.tgz -out private-out.enc && openssl pkeyutl -encrypt -pubin -inkey "$M/private-pub.pem" -pkeyopt rsa_padding_mode:oaep -in k -out k.enc && rm -f k private-out.tgz)
echo "PRIVATE-KEY-BLOB $(base64 -w0 "$W/k.enc")"
echo "PRIVATE-DATA-BLOB $(base64 -w0 "$W/private-out.enc")"
