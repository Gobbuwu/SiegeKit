#!/bin/bash
# TEMPORARY (PR #99 measurement): restart Porchlet's stack and app from
# cold five times and record once right after each start. Podman arm64's
# first two recordings failed in run 46264299866 (later ones passed) and a
# Podman amd64 start failed on port 54322 in run 46253839390; neither has
# a known cause. Prints timings and failure points only; a failed
# recording's log goes in the private blob.
set -uo pipefail
M=$REPO/.github/gate/measure; mkdir -p "$W/private-out"; chmod 700 "$W/private-out"
cd "$PORCHLET"
case "${DOCKER_HOST:-}" in *podman*) E=podman;; *) E=docker;; esac
for X in 1 2 3 4 5; do
  fuser -k 3000/tcp >/dev/null 2>&1; sleep 1
  npx supabase stop --no-backup >/dev/null 2>&1
  T0=$(date +%s)
  if ! npx supabase start --debug -x realtime,storage-api,imgproxy,postgres-meta,studio,edge-runtime,logflare,vector,supavisor > "$W/sb-$X.log" 2>&1; then
    echo "cold $X: supabase start failed after $(( $(date +%s) - T0 ))s"
    grep -v -i -E 'key|secret|jwt|token|password|eyJ' "$W/sb-$X.log" | grep -i -E '5432|start|retry|in use|error|stop|creat' | tail -30
    sudo ss -tanpH 'sport >= :54320 and sport <= :54329'; podman ps -a 2>/dev/null; pgrep -a rootlessport
    continue
  fi
  echo "cold $X: stack up in $(( $(date +%s) - T0 ))s"
  scripts/e2e/write-env.sh > /dev/null
  nohup npx next start -p 3000 > "$W/app-$X.log" 2>&1 &
  for _ in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:3000/login && break; sleep 2; done
  echo "cold $X: app up $(( $(date +%s) - T0 ))s after start; auth health $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:54321/auth/v1/health), mail $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:54324/)"
  scripts/e2e/make-admin.sh > /dev/null 2>&1 || { echo "cold $X: make-admin failed"; continue; }
  # Auth reads the email templates from Kong's port 8088 (failed cycles: refused at start, then
  # timed out at sign-up). Can Auth reach it now?
  echo "cold $X: auth->kong:8088 $($E exec supabase_auth_porchlet sh -c 'wget -T 3 -q -O /dev/null http://supabase_kong_porchlet:8088/email/confirmation.html && echo ok || echo fail' 2>&1 | tail -1)"
  O=$W/cr-$X; mkdir -p "$O"; chmod 700 "$O"; T1=$(date +%s)
  tmpl() { $E logs --since "$T0" supabase_auth_porchlet 2>&1 | grep templatemailer_template_body_http_error | grep -c -- "$1"; }
  if R2_OUT="$O" npx playwright test -c scripts/siegekit/playwright.config.ts > "$W/rec-$X.log" 2>&1; then
    echo "cold $X: recorded in $(( $(date +%s) - T1 ))s; template errors refused $(tmpl refused), timeout $(tmpl deadline)"
  else
    echo "cold $X: recording failed at $(grep -o 'r2-record.spec.ts:[0-9]*' "$W/rec-$X.log" | head -1) after $(( $(date +%s) - T1 ))s; template errors refused $(tmpl refused), timeout $(tmpl deadline)"
    F=$W/private-out/cold-$X; mkdir -p "$F"; cp "$W/rec-$X.log" "$W/app-$X.log" "$F/"
    find scripts/siegekit e2e -path '*test-results*' -name error-context.md -exec cp {} "$F/" \; 2>/dev/null
    for C in auth inbucket kong; do $E logs --since "$T0" "supabase_${C}_porchlet" 2>&1 | grep -v -i -E 'key|secret|jwt|token|password|eyJ' | tail -80 > "$F/$C.log"; done
  fi
done
(cd "$W" && tar czf private-out.tgz private-out && openssl rand -hex 32 > k && openssl enc -aes-256-cbc -pbkdf2 -pass file:k -in private-out.tgz -out private-out.enc && openssl pkeyutl -encrypt -pubin -inkey "$M/private-pub.pem" -pkeyopt rsa_padding_mode:oaep -in k -out k.enc && rm -f k private-out.tgz)
echo "PRIVATE-KEY-BLOB $(base64 -w0 "$W/k.enc")"
echo "PRIVATE-DATA-BLOB $(base64 -w0 "$W/private-out.enc")"
