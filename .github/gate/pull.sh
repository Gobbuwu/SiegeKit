#!/bin/sh
# pull.sh ENGINE NAME@sha256:DIGEST pulls a gate app's pinned image and
# prints the reference it pulled; NAME has no registry (ADR 0081). Docker
# Hub and mirror.gcr.io can each answer 429 to anonymous pulls or fail for a
# moment (a dropped connection, a token request that timed out), so the
# digest is tried at both, in 3 rounds 20 s apart. The digest decides what
# runs, whichever registry answered.
set -u
e=$1 img=$2
case $img in *[!a-z0-9._/@:-]*) echo "pull.sh: $img must be NAME@sha256:DIGEST, without a registry" >&2; exit 2 ;; esac
if ! printf '%s\n' "$img" | grep -Eqx '[a-z0-9_-]+(/[a-z0-9._-]+)+@sha256:[a-f0-9]{64}'; then
  echo "pull.sh: $img must be NAME@sha256:DIGEST, without a registry" >&2
  exit 2
fi
for round in 1 2 3; do
  for reg in docker.io mirror.gcr.io; do
    if out=$("$e" pull -q "$reg/$img" 2>&1); then
      echo "$reg/$img"
      exit 0
    fi
    # A blob download's signed URL loses its query (ADR 0081).
    echo "pull $reg/$img, round $round of 3: $(printf '%s\n' "$out" | tail -n 1 | sed -E 's#([Hh][Tt][Tt][Pp][Ss]?://[^ "?]*)\?[^ "]*#\1?(query not shown)#g')" >&2
  done
  if [ "$round" != 3 ]; then sleep 20; fi
done
exit 1
