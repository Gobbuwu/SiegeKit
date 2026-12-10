#!/usr/bin/env bash
# CI OSV-Scanner check of SiegeKit's own repository (ADR 0008, ADR 0080, ADR 0097).
#
# Runs the pinned OSV-Scanner OCI image via $SIEGEKIT_ENGINE (podman or docker)
# against two copies of the tracked working tree, mirroring .github/self-scan.sh:
#   deps      everything except the gate's test targets (blocking: any advisory fails);
#   fixtures  the gate's test targets alone (non-blocking warnings on GitHub).
# Linux only (GNU find), like CI's self-scan.
set -euo pipefail

IMG="ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde"
WANT_VERSION="2.7.1"

engine="${SIEGEKIT_ENGINE:-}"
if [ "$engine" != "podman" ] && [ "$engine" != "docker" ]; then
	echo "osv-scan: SIEGEKIT_ENGINE must be podman or docker, got '$engine'" >&2
	exit 2
fi

extra=()
if [ "$engine" = "podman" ]; then
	# Match Docker's read-only rootfs without implicit writable /run or /var/tmp (ADR 0039).
	extra=(--read-only-tmpfs=false)
fi

# Explicit list of gate test-target folders (ADR 0080).
fixtures=(.github/gate)
# Shipped dependency files that must be in the blocking scan.
shipped=(go.mod go.sum)

cd "$(git rev-parse --show-toplevel)"

# Pull the pinned image with bounded retries on transient registry errors (ADR 0081).
pulled=0
for wait_s in 1 2 4 0; do
	if out=$("$engine" pull -q "$IMG" 2>&1); then
		pulled=1
		break
	fi
	echo "osv-scan: pull $IMG failed: $(printf '%s\n' "$out" | tail -n 1 | sed -E 's#([Hh][Tt][Tt][Pp][Ss]?://[^ "?]*)\?[^ "]*#\1?(query not shown)#g')" >&2
	if [ "$wait_s" -gt 0 ]; then
		sleep "$wait_s"
	fi
done
[ "$pulled" -eq 1 ] || { echo "osv-scan: could not pull $IMG" >&2; exit 1; }

# Verify the pinned image reports the exact expected version before scanning.
if ! ver=$("$engine" run --rm --pull=never --network=none --user 65532:65532 \
	--read-only "${extra[@]}" \
	--tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,size=64m \
	-e HOME=/tmp \
	--cap-drop=ALL --security-opt=no-new-privileges "$IMG" --version 2>&1); then
	echo "osv-scan: --version failed: $ver" >&2
	exit 1
fi
if ! printf '%s\n' "$ver" | grep -Fxq "osv-scanner version: $WANT_VERSION"; then
	echo "osv-scan: unexpected version output (want $WANT_VERSION): $ver" >&2
	exit 1
fi

# Split the tracked working tree into shipped deps and gate fixtures (ADR 0080).
rev=$(git -c user.name=osv-scan -c user.email=osv-scan@localhost stash create)
rev=${rev:-HEAD}
include=() exclude=()
for d in "${fixtures[@]}"; do
	[ -n "$(git ls-tree -r --name-only "$rev" -- "$d")" ] ||
		{ echo "osv-scan: test target $d has no tracked files; update the list in $0" >&2; exit 1; }
	include+=(":(literal)$d")
	exclude+=(":(exclude,literal)$d")
done

# $work stays 0700 (private to the invoking user); JSON output is written by
# redirecting stdout on the host so no world-writable bind mount is needed.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/deps" "$work/fixtures" "$work/out"
git archive "$rev" -- . "${exclude[@]}" | tar -x -C "$work/deps"
git archive "$rev" -- "${include[@]}" | tar -x -C "$work/fixtures"

cmp -s <(git ls-tree -r -z --name-only "$rev" | sort -z) \
	<({ (cd "$work/deps" && find . \( -type f -o -type l \) -printf '%P\0'); \
		(cd "$work/fixtures" && find . \( -type f -o -type l \) -printf '%P\0'); } | sort -z) ||
	{ echo "osv-scan: the two copies do not hold every tracked file exactly once" >&2; exit 1; }
for f in "${shipped[@]}"; do
	[ -f "$work/deps/$f" ] || { echo "osv-scan: $f is not in the blocking dependency scan" >&2; exit 1; }
done

chmod -R a+rX "$work/deps" "$work/fixtures"

run_osv() {
	local src=$1 out_file=$2
	"$engine" run --rm --pull=never --user 65532:65532 \
		--read-only "${extra[@]}" \
		--tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m \
		--tmpfs /dev/shm:rw,nosuid,nodev,noexec,size=64m \
		-e HOME=/tmp \
		--cap-drop=ALL --security-opt=no-new-privileges \
		-v "$src:/src:ro" \
		"$IMG" scan source --recursive --no-resolve --no-call-analysis=all \
		--format=json /src >"$out_file"
}

# Blocking scan on shipped files: any vulnerability (exit 1), zero lockfiles
# (exit 128), or scanner error fails CI.
deps_code=0
run_osv "$work/deps" "$work/out/deps.json" || deps_code=$?
echo "osv-scan deps: exit code $deps_code"
[ -s "$work/out/deps.json" ] || { echo "osv-scan deps: missing report" >&2; exit 1; }
if [ "$deps_code" -ne 0 ]; then
	jq . "$work/out/deps.json" || true
	exit 1
fi
jq -e 'type == "object" and has("results") and ((.results | type == "array") or .results == null) and ([.results[]?.packages[]?.groups[]?] | length == 0)' "$work/out/deps.json" >/dev/null ||
	{ echo "osv-scan deps: invalid or non-empty report on exit 0" >&2; jq . "$work/out/deps.json" || true; exit 1; }

# Non-blocking scan on gate test fixtures: exit 0 (clean) or 1 (vulns found) allowed;
# any other exit code (including 128 no-lockfiles) fails CI.
fix_code=0
run_osv "$work/fixtures" "$work/out/fixtures.json" || fix_code=$?
echo "osv-scan fixtures: exit code $fix_code"
[ -s "$work/out/fixtures.json" ] || { echo "osv-scan fixtures: missing report" >&2; exit 1; }
if [ "$fix_code" -ne 0 ] && [ "$fix_code" -ne 1 ]; then
	echo "osv-scan fixtures: scanner failed with exit code $fix_code" >&2
	exit 1
fi
jq -e 'type == "object" and has("results") and ((.results | type == "array") or .results == null)' "$work/out/fixtures.json" >/dev/null ||
	{ echo "osv-scan fixtures: invalid JSON report" >&2; exit 1; }

n=$(jq '[.results[]?.packages[]?.groups[]?] | length' "$work/out/fixtures.json")
if [ "$fix_code" -eq 1 ] && [ "$n" -eq 0 ]; then
	echo "osv-scan fixtures: exit 1 but 0 advisory groups parsed" >&2
	exit 1
fi
echo "osv-scan: $n advisory group(s) in the gate's test targets (not failing; ADR 0080)"
if [ "$n" -gt 0 ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
	jq -r 'def d: gsub("%";"%25") | gsub("\r";"%0D") | gsub("\n";"%0A");
		def p: d | gsub(":";"%3A") | gsub(",";"%2C");
		.results[]? as $r |
		(($r.source.path // "") | ltrimstr("/src/")) as $path |
		$r.packages[]? as $pkg |
		$pkg.groups[]? as $g |
		($g.ids[0] // "unknown") as $id |
		(($pkg.package.name // "unknown") + "@" + ($pkg.package.version // $pkg.package.commit // "unknown")) as $coord |
		"::warning file=\($path | p),line=1,title=\("test target advisory " + $id | p)::\($coord + " (" + $id + ") (never shipped, does not fail CI; ADR 0080)" | d)"' \
		"$work/out/fixtures.json"
fi
