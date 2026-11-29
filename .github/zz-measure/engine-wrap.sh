#!/bin/bash
# Measurement wrapper (error-handling audit 2026-11-29); never merged.
# Installed first on PATH as "docker" or "podman". SiegeKit runs engine
# commands with a minimal environment, so the mode is read from a file:
# /tmp/zz-stall holds "", "inspect", "pull", "relay" or "rmrelay".
real="/usr/bin/$(basename "$0")"
mode="$(cat /tmp/zz-stall 2>/dev/null)"
echo "$(date +%s.%N) $mode: $*" >> /tmp/zz-engine.log
stall() { echo "$(date +%s.%N) STALL $*" >> /tmp/zz-engine.log; exec sleep infinity; }
case "$mode" in
  inspect) [ "$1" = image ] && [ "$2" = inspect ] && stall "$@" ;;
  pull)    [ "$1" = pull ] && stall "$@" ;;
  relay)   [ "$1" = run ] && [[ " $* " == *" siegekit-relay-"* ]] && stall "$@" ;;
  rmrelay) [ "$1" = rm ] && [[ " $* " == *" siegekit-relay-"* ]] && stall "$@" ;;
esac
exec "$real" "$@"
