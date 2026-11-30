#!/bin/bash
# TEMPORARY (PR #99, removed before merge): record Porchlet (a public
# checkout at $PORCHLET, read only) afresh 20 times and scan it with
# access-control and access-control-write. Prints counts only: Porchlet's
# own findings are never printed in a public log; they go in a blob only
# the thread's private key opens.
set -uo pipefail
: "${ENGINE:?podman or docker}"
D=$REPO/.github/gate/verify-porchlet; mkdir -p "$W/private-out"; chmod 700 "$W/private-out"
# Auth reads its email templates from Kong's port 8088. Its first fetch at
# start is refused (Kong is not up yet), and until a reload succeeds a
# sign-up gets no confirmation email: dropped on Docker, hung on Podman
# arm64, where the fetch can time out for tens of seconds (PR #99
# measurements, 14:55Z). The recorder signs up, so wait until a throwaway
# sign-up gets its email.
mail_ready() {
  local key t0 i addr
  t0=$(date +%s)
  key=$(sed -n 's/^NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=//p' "$PORCHLET/.env.local")
  for i in $(seq 1 12); do
    addr="ready-$i-$RANDOM$RANDOM@example.test"
    printf 'apikey: %s\n' "$key" | curl -s -o /dev/null --max-time 15 -H @- -H 'Content-Type: application/json' \
      -d "{\"email\":\"$addr\",\"password\":\"pw-$RANDOM$RANDOM$RANDOM\"}" http://127.0.0.1:54321/auth/v1/signup
    for _ in 1 2 3 4 5; do
      sleep 2
      if [ "$(curl -s --max-time 5 "http://127.0.0.1:54324/api/v1/search?query=to:%22$addr%22" | jq '.messages_count // 0')" -gt 0 ]; then
        echo "  mail ready after $(( $(date +%s) - t0 ))s ($i sign-up(s))"; return 0
      fi
    done
  done
  echo "  mail not ready after $(( $(date +%s) - t0 ))s"; return 1
}
# keep_fail saves a failed repeat's log with the Auth and Kong logs of the
# last 10 minutes and Mailpit's message count (private), and prints only
# how many Auth log lines name mail, templates or errors.
keep_fail() {
  local f=$W/private-out/fail-$1
  mkdir -p "$f"; cp "$2" "$f/"
  $ENGINE logs --since 10m supabase_auth_porchlet > "$f/auth.log" 2>&1 || true
  $ENGINE logs --since 10m supabase_kong_porchlet > "$f/kong.log" 2>&1 || true
  curl -s --max-time 5 http://127.0.0.1:54324/api/v1/messages?limit=50 > "$f/mailpit.json" || true
  echo "  auth log: $(grep -c -i -E 'mail|template|smtp' "$f/auth.log") mail or template lines, $(grep -c -i -E '"level":"(error|warning)"' "$f/auth.log") errors or warnings"
}
main() {
for X in $(seq 1 "${REPEATS:-20}"); do
  O=$W/p-$X; rm -rf "$O"; mkdir -p "$O/private"; chmod 700 "$O/private"
  # The two Podman arm64 failures of run 46330336477 (repeat 1 make-admin,
  # repeat 2 a sign-up email past 20 s) are traced here: make-admin's
  # output, the Auth and Kong logs and Mailpit's count are kept (private).
  if ! (cd "$PORCHLET" && scripts/e2e/make-admin.sh) > "$O/make-admin.log" 2>&1; then
    echo "repeat $X: make-admin failed: $(grep -v -i -E 'key|secret|jwt|token|password|eyJ|@' "$O/make-admin.log" | tail -3 | tr '\n' ' ')"
    keep_fail "$X" "$O/make-admin.log"; continue
  fi
  mail_ready || continue
  (cd "$PORCHLET" && R2_OUT="$O/private" npx playwright test -c scripts/siegekit/playwright.config.ts > "$O/record.log" 2>&1) ||
    { echo "repeat $X: recording failed at $(grep -o 'r2-record.spec.ts:[0-9]*:[0-9]*' "$O/record.log" | tail -1)"; keep_fail "$X" "$O/record.log"; continue; }
  printf '#!/bin/bash\nexec %s scan --no-save --fail-on info --only access-control,access-control-write --har %s/private/a.har --har-user %s --replay-writes --report-dir %s/report http://127.0.0.1:3000/\n' "$SK" "$O" "$(jq -r .a "$O/private/accounts.json")" "$O" > "$O/scan.sh"
  chmod +x "$O/scan.sh"
  for R in FINAL; do
    printf 'test accounts\nchange test data\n' | SIEGEKIT_SESSION_B="$(cat "$O/private/session-b.txt")" SIEGEKIT_SESSION_C="$(cat "$O/private/session-c.txt")" script -qec "$O/scan.sh" "$O/scan.log" >/dev/null
    echo "== repeat $X rule $R exit $?"
    jq -r '.plugins[] | "  \(.id): \(.status), \(.findings) finding(s), \(.requests) requests"' "$O/report/report.json"
    # Card 9: how many routes the older data rule decided (counts only).
    jq -r '.plugins[] | select(.id | startswith("access-control")) | "  \(.id) older rule: \((.result // "") | (capture("on (?<n>[0-9]+) route\\(s\\) with no ID") // {n: "0"}) | .n) route(s)"' "$O/report/report.json"
    # Fresh review round 1 of PR #105, class 1 (counts only; the routes go
    # in the private blob): controls not usable, findings only option a
    # (older rule) or only option b (undetermined) gives, reads named
    # undetermined.
    jq -r '.plugins[] | select(.id == "access-control") | (.result // "") as $r | "  class1: unusable \(($r | capture("zz-measure: (?<n>[0-9]+) control") // {n: "-"}) | .n), a-only \(($r | capture("option a only: \\[(?<l>[^]]*)\\]") // {l: ""}) | .l | if . == "" then 0 else (split(", ") | length) end), b-only \(($r | capture("option b only: \\[(?<l>[^]]*)\\]") // {l: ""}) | .l | if . == "" then 0 else (split(", ") | length) end), undetermined \(($r | capture("(?<n>[0-9]+) read\\(s\\) proved nothing") // {n: "0"}) | .n)"' "$O/report/report.json"
    mkdir -p "$W/private-out/$X-$R"; cp "$O/report/report.json" "$W/private-out/$X-$R/"
  done
done
}
main 2>&1 | tee "$W/summary.txt"
(cd "$W" && tar czf private-out.tgz private-out && openssl rand -hex 32 > k && openssl enc -aes-256-cbc -pbkdf2 -pass file:k -in private-out.tgz -out private-out.enc && openssl pkeyutl -encrypt -pubin -inkey "$D/private-pub.pem" -pkeyopt rsa_padding_mode:oaep -in k -out k.enc && rm -f k private-out.tgz)
echo "PRIVATE-KEY-BLOB $(base64 -w0 "$W/k.enc")"
echo "PRIVATE-DATA-BLOB $(base64 -w0 "$W/private-out.enc")"
# The counts again after the blobs, so a short log tail shows them.
echo "== SUMMARY"; cat "$W/summary.txt"
for R in FINAL; do
  echo "RULE $R: $(grep -c "^== repeat [0-9]* rule $R " "$W/summary.txt") scans, $(awk -v r="$R" '/^== repeat/ {on = ($5 == r)} on && /access-control[a-z-]*: ran, [0-9]* finding/ {s += $3} END {print s + 0}' "$W/summary.txt") findings"
done
echo "TOTAL: $(grep -c '^== repeat' "$W/summary.txt") scans, $(grep -o 'access-control[a-z-]*: ran, [0-9]* finding' "$W/summary.txt" | awk '{s+=$3} END {print s+0}') findings, $(cat "$W"/private-out/diag-*/*.json 2>/dev/null | grep -c '"Kind"') diagnostics, $(grep -c 'recording failed\|make-admin failed' "$W/summary.txt") failed"
