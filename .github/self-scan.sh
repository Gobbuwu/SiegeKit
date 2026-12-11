#!/usr/bin/env bash
# SiegeKit's scan of its own repository (ADR 0080), run by CI's "Scan
# SiegeKit itself" step on Linux and by hand the same way:
#
#   .github/self-scan.sh SIEGEKIT OUTDIR
#
# It takes no scan flags, so none can widen or narrow a scan; set
# SIEGEKIT_CA_FILE or SIEGEKIT_PROXY for a network that needs them.
#
# Three scans, three reports under OUTDIR:
#   code      every check outside the sca family, on the whole working tree;
#   deps      the sca family (Trivy, OSV-Scanner, Syft, Grype), on everything except the test targets below;
#   fixtures  the sca family, on the test targets alone.
# Any finding in code or deps fails (owner decision, 2026-11-19). Findings
# in fixtures are printed (as warnings on GitHub) and never fail: their
# packages pin what the gate tests against and are never part of SiegeKit,
# and advisory data changes every day, so they would otherwise
# break every branch with no change to SiegeKit (ADR 0059, PR #110). Each of
# the three runs must still be complete, so a broken scan always fails.
# SCA scans the tracked files as they are in the working tree (git stash
# create), not untracked ones.
# Linux only (GNU realpath and find), like CI's self-scan.
set -euo pipefail

# Test targets: folders whose dependency files belong to the gate's test
# apps. An explicit list, so nothing that ships can be left out by matching
# a pattern; a change to it is reviewed like code (ADR 0080).
fixtures=(.github/gate)
# Files that ship and must be in the blocking SCA scan.
shipped=(go.mod go.sum)

[ "$#" -eq 2 ] || { echo "usage: $0 SIEGEKIT OUTDIR" >&2; exit 2; }
bin=$(realpath "$1") out=$(realpath -m "$2")
cd "$(git rev-parse --show-toplevel)"

# A stash commit is only made when tracked files changed; it needs an
# author, which CI's checkout does not set, and no ref is created.
rev=$(git -c user.name=self-scan -c user.email=self-scan@localhost stash create)
rev=${rev:-HEAD}
include=() exclude=()
for d in "${fixtures[@]}"; do
	[ -n "$(git ls-tree -r --name-only "$rev" -- "$d")" ] ||
		{ echo "self-scan: test target $d has no tracked files; update the list in $0" >&2; exit 1; }
	include+=(":(literal)$d")
	exclude+=(":(exclude,literal)$d")
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/deps" "$work/fixtures"
git archive "$rev" -- . "${exclude[@]}" | tar -x -C "$work/deps"
git archive "$rev" -- "${include[@]}" | tar -x -C "$work/fixtures"

# The two copies together hold every tracked file exactly once, and what
# ships is in the blocking one.
cmp -s <(git ls-tree -r -z --name-only "$rev" | sort -z) \
	<({ (cd "$work/deps" && find . \( -type f -o -type l \) -printf '%P\0'); \
		(cd "$work/fixtures" && find . \( -type f -o -type l \) -printf '%P\0'); } | sort -z) ||
	{ echo "self-scan: the two copies do not hold every tracked file exactly once" >&2; exit 1; }
for f in "${shipped[@]}"; do
	[ -f "$work/deps/$f" ] || { echo "self-scan: $f is not in the blocking dependency scan" >&2; exit 1; }
done

# scan NAME DIR FLAGS...: runs one scan, prints its findings, and fails
# unless every selected check ran (or had no files of its language) and the
# exit code is 0, or 3 (findings) for the fixtures. Exit 3 wins over 4
# (incomplete), so the report is checked too.
scan() {
	local name=$1 dir=$2 code=0
	shift 2
	"$bin" scan --yes --fail-on info --no-save --report-dir "$out/$name" "$@" "$dir" || code=$?
	echo "self-scan $name: exit code $code"
	jq '.findings[] | {ruleId, severity, uri: .location.uri, line: .location.startLine}' "$out/$name/report.json"
	jq -e '[.plugins[] | select(.status != "ran" and (.status != "skipped" or .cause != "no-files"))] | length == 0' "$out/$name/report.json" >/dev/null ||
		{ echo "self-scan $name: a check did not run to the end" >&2; return 1; }
	[ "$code" -eq 0 ] || { [ "$name" = fixtures ] && [ "$code" -eq 3 ]; } ||
		{ echo "self-scan $name: failed" >&2; return 1; }
}

# --update refreshes SCA databases once; the fixtures scan uses the same data.
scan deps "$work/deps" --update --only sca
scan code . --skip sca
scan fixtures "$work/fixtures" --only sca
for r in deps fixtures; do
	for id in trivy osv-scanner syft grype; do
		jq -e --arg id "$id" '[.plugins[] | select(.id == $id and .status == "ran")] | length == 1' "$out/$r/report.json" >/dev/null ||
			{ echo "self-scan $r: $id did not run" >&2; exit 1; }
	done
	[ -s "$out/$r/sbom.cdx.json" ] && jq -e '.bomFormat == "CycloneDX"' "$out/$r/sbom.cdx.json" >/dev/null ||
		{ echo "self-scan $r: sbom.cdx.json missing or invalid CycloneDX" >&2; exit 1; }
done

# Fixture advisories as GitHub warnings, with the workflow command's
# escaping, so advisory text cannot start a command of its own.
n=$(jq '.findings | length' "$out/fixtures/report.json")
echo "self-scan: $n advisories in the gate's test targets (not failing; ADR 0080)"
if [ "$n" -gt 0 ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
	jq -r 'def d: gsub("%";"%25") | gsub("\r";"%0D") | gsub("\n";"%0A");
		def p: d | gsub(":";"%3A") | gsub(",";"%2C");
		.findings[] | "::warning file=\(.location.uri | p),line=\(.location.startLine // 1),title=\("test target advisory " + .ruleId | p)::\(.severity + ": " + .title + " (never shipped, does not fail CI; ADR 0080)" | d)"' \
		"$out/fixtures/report.json"
fi
