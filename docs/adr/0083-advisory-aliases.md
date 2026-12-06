# 0083. An advisory is matched by any of its IDs

- Status: Accepted (coordinator, full control of 2026-12-01; plan approved 2026-12-05 22:00Z: aliases from the scanner's output, no alias data in answer files, the "since last run" comparison fixed too, aliases shown in report.json and the HTML report, aliases validated as untrusted)
- Date: 2026-12-05
- Amends: [0039](0039-known-answers-and-engine-parity.md) (how a known answer is met), [0013](0013-run-storage.md) (how a finding is matched with the previous run)
- Related: [0063](0063-repo-gitleaks-rules-supabase-keys-trivy-dev-deps.md) (Trivy's JSON report), threat model T7
- Serves: DoD 5: End to end (the real-repository gate), DoD 2: Root causes first

## Context

Every gate job for pallets/flask failed on 2026-12-05 (job 145839229432, arm64; the same on main and every PR) with `FAIL trivy: missed GHSA-6q48-6c7w-9gw2 uv.lock:1`, while the run reported `CVE-2026-144304 uv.lock:1`. The other 51 trivy findings were unchanged.

Cause, from the sources and a run:

- osv.dev gave the certifi advisory GHSA-6q48-6c7w-9gw2 the aliases `CVE-2026-144304` and `PYSEC-2026-4320` (api.osv.dev, `modified` 2026-12-03T18:11:06Z).
- Trivy's database makes a CVE the primary ID once an advisory has one and keeps the advisory's other IDs as `VendorIDs` (trivy-db v0.0.0-20261012084708-cbebf2ecd6df, the version Trivy 0.76.2 pins, `pkg/vulnsrc/osv/osv.go` `groupVulnIDs`), and Trivy copies them into its JSON report (`pkg/detector/library/driver.go:131`).
- Measured through SiegeKit (development sandbox, linux/amd64, Docker 29.9.3 rootful, cgroup v1; `siegekit update --only trivy`, database of 2026-12-05 19:07Z; flask at its pinned commit): Trivy reports `CVE-2026-144304` with `VendorIDs: ["GHSA-6q48-6c7w-9gw2"]`; 51 of the 52 findings carry VendorIDs, all GHSA.

So any comparison keyed by one ID, the tool's primary ID of the day, sees the issue vanish and another appear. Two places did that: the known answers (the gate), and the comparison with the previous run that people see (`store.Compare`, by fingerprint, whose dependency key is `advisory:<ID>`), which showed the same certifi issue as New and the old one as Fixed.

## Decision

1. Aliases come from the scanner's own output. `internal/trivy` keeps `VendorIDs` as `Finding.Aliases` (report.json `aliases`; the HTML report shows "Also known as"). They are untrusted tool output (T7): only IDs matching `^[A-Za-z][A-Za-z0-9]{0,19}-[A-Za-z0-9._:-]{1,64}$` are kept, without the primary ID or repeats, sorted, at most 32 (`findings.MaxAliases`, after a sort, so the cost stays near-linear); `FuzzTrivy` checks this. When deduplication merges two findings of the same ID (one advisory in two packages at one place, as in `uv.lock`, where every package is on line 1), the merged finding keeps both findings' aliases. A dropped alias can only make a match fail, never pass. The fingerprint stays the primary ID's, so deduplication and SARIF are unchanged.
2. A known answer is met when its recorded ID, at the same place, is the run's primary ID or one of that finding's aliases. A run's finding is new (exact checks) only when none of its IDs is in the answer. The same holds for `byRule`, `unstable` and `notMetYet`. Answer files keep the ID they were recorded with; nothing is backfilled.
3. The comparison with the previous run matches a dependency finding by its fingerprint or by the fingerprint it has under any of its aliases (`Finding.MatchKeys`). A report saved before this change has no aliases, but the new run carries the old ID as an alias, so the rename is still matched.
4. A missed answer (not a `byRule` one, which has no place) names what the run reports at the same place (`missed CVE-1 uv.lock:1; at the same place the run reports GHSA-x or PYSEC-y`), so the one-line fix to the answer is plain.

## What happens when the alias data changes

- An advisory gets a new ID (today's case): the old ID stays among the aliases, so the answer is met.
- A CVE is dropped from an advisory whose answer was recorded under its GHSA: the GHSA is the primary ID again, so the answer is met.
- **Accepted limitation (coordinator, 2026-12-05 22:01Z):** a CVE dropped from an advisory whose answer was recorded under that CVE. Trivy then reports the GHSA with no CVE alias, so the gate fails with the line of decision 4. Most answers are recorded under a CVE (all fixtures on 2026-12-05: 3,971 CVE, 112 GHSA, 13 NSWG, 2 GO). How often a CVE is dropped from a GHSA advisory was not measured. Recording each answer's aliases in the answer files would cover it, at about 4,100 more entries over 13 fixtures; the matcher can take that later without change to its rule.
- An advisory withdrawn, or merged into one with no ID in common: the answer is missed. That is a real data change for a person to review.

## Alternatives considered

- A pinned alias file in the repository: goes stale the same way the answers did, so it moves the re-recording instead of removing it.
- Asking osv.dev during the gate: online, not deterministic, rate-limited, and not what the scan saw.
- Re-recording flask's answer under the CVE: fixes this instance only; the next renamed advisory breaks the gate again.

## Verification

- Unit tests: `TestAliases` and `FuzzTrivy` (trivy), `TestCompareAliases`, `TestAliasesInNotMetYetAndByRule`, `TestObserveAliasesOnlyOfOwnID` (knownanswers, including the flask case and the accepted limitation), `TestCompareRenamedAdvisory` (store), `TestDedupeMergesAliases` and `TestSortAliasesCaps` (findings), `TestMissedByRuleNamesNoPlace`.
- Through SiegeKit (environment above): the new binary's flask report meets the trivy answer, which still names `GHSA-6q48-6c7w-9gw2`; the old binary's report fails with `missed GHSA-6q48-6c7w-9gw2 uv.lock:1; at the same place the run reports CVE-2026-144304`.
- The PR's gate run: every repository job on both engines and both chips, flask included with its answer unchanged.
