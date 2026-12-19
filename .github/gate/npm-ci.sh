#!/bin/sh
# npm-ci.sh wraps npm ci with bounded backoff retries on transient
# registry HTTP 5xx/network errors (M2 Known gaps).
set -u

n=1
while :; do
  status=0
  npm ci "$@" || status=$?
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  if [ "$n" -ge 4 ]; then
    echo "::error::npm ci $* failed after $n attempts (exit $status)" >&2
    exit "$status"
  fi
  wait_s=$((n * 2))
  echo "::warning::npm ci $* failed (attempt $n, exit $status); retrying in ${wait_s}s" >&2
  sleep "$wait_s"
  n=$((n + 1))
done
