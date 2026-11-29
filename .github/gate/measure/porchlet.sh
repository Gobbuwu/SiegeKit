#!/bin/bash
# Record Porchlet (a public checkout at $PORCHLET, read only) afresh and scan
# it under each page-comparison rule (M1 = what an answer shows, M1R = M1
# plus the flight rows a page streams in its scripts, M1D = M1R with data
# rows only, in RSC answers too), three times each, with the approved
# Server Action rule S2. Prints
# counts only: Porchlet's own findings are never printed in a public log.
set -uo pipefail
M=$REPO/.github/gate/measure; mkdir -p "$W"
P=S2
main() {
for Q in M1 M1R M1D; do for X in 1 2 3; do
  O=$W/p-$Q-$X; rm -rf "$O"; mkdir -p "$O/private"; chmod 700 "$O/private"
  (cd $PORCHLET && scripts/e2e/make-admin.sh >/dev/null 2>&1) || { echo "$P $Q $X: make-admin failed"; continue; }
  (cd $PORCHLET && R2_OUT="$O/private" npx playwright test -c scripts/siegekit/playwright.config.ts > "$O/record.log" 2>&1) || { echo "$P $Q $X: recording failed at $(grep -o 'r2-record.spec.ts:[0-9]*' "$O/record.log" | head -1)"; mkdir -p "$W/private-out/fail-$Q-$X"; cp "$O/record.log" "$W/private-out/fail-$Q-$X/"; continue; }
  echo "   recorded Server Actions with no answer body: $(jq '[.log.entries[] | select(any(.request.headers[]; (.name | ascii_downcase) == "next-action")) | select((.response.content.text // "") == "")] | length' "$O/private/a.har") of $(jq '[.log.entries[] | select(any(.request.headers[]; (.name | ascii_downcase) == "next-action"))] | length' "$O/private/a.har")"
  printf '#!/bin/bash\nexec %s scan --no-save --fail-on info --only access-control,access-control-write --har %s/private/a.har --har-user %s --replay-writes --report-dir %s/report http://127.0.0.1:3000/\n' "$SK" "$O" "$(jq -r .a "$O/private/accounts.json")" "$O" > "$O/scan.sh"
  chmod +x "$O/scan.sh"
  printf 'test accounts\nchange test data\n' | SIEGEKIT_PROTO_HIDDEN="$O/private/hidden.log" SIEGEKIT_PROTO_LOG="$O/private/decisions.log" SIEGEKIT_PROTO_ACCEPT=$P SIEGEKIT_PROTO_PAGE=$Q SIEGEKIT_SESSION_B="$(cat "$O/private/session-b.txt")" SIEGEKIT_SESSION_C="$(cat "$O/private/session-c.txt")" script -qec "$O/scan.sh" "$O/scan.log" >/dev/null
  echo "== $P $Q repeat $X exit $?"
  jq -r '.plugins[] | "  \(.id): \(.status), \(.findings) finding(s), \(.requests) requests"' "$O/report/report.json"
  python3 -I "$M/hidden.py" --counts "$O/private/hidden.log"
  mkdir -p "$W/private-out/$Q-$X"; cp "$O/report/report.json" "$O/private/decisions.log" "$O/private/hidden.log" "$W/private-out/$Q-$X/" 2>/dev/null
done; done
}
main 2>&1 | tee "$W/summary.txt"
# Porchlet's findings and decisions, readable only with the thread's private
# key: the public log shows ciphertext only.
(cd "$W" && tar czf private-out.tgz private-out && openssl rand -hex 32 > k && openssl enc -aes-256-cbc -pbkdf2 -pass file:k -in private-out.tgz -out private-out.enc && openssl pkeyutl -encrypt -pubin -inkey "$M/private-pub.pem" -pkeyopt rsa_padding_mode:oaep -in k -out k.enc && rm -f k private-out.tgz)
echo "PRIVATE-KEY-BLOB $(base64 -w0 "$W/k.enc")"
echo "PRIVATE-DATA-BLOB $(base64 -w0 "$W/private-out.enc")"
# The counts again after the blobs, so a short log tail shows them.
echo "== SUMMARY"; cat "$W/summary.txt"
