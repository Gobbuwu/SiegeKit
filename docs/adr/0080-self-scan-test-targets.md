# 0080. The self-scan fails on SiegeKit's code and shipped dependencies, not on the gate's test targets

- Status: Accepted (coordinator, full control of 2026-12-01; plan approved 2026-12-02 02:39Z with two conditions: the test targets are an explicit list, and a check that a shipped file is in the blocking scan)
- Date: 2026-12-02
- Amends: [0059](0059-storage-write-known-answers.md) (Consequences: the fixture's advisories no longer fail CI)
- Related: threat model T33

## Context

CI's step "Scan SiegeKit itself" ran `siegekit scan --fail-on info .` on the whole repository, and any finding failed the four required Linux `Test` jobs (owner decision, 2026-11-19). Of the checks it runs, only Trivy uses data that changes without a change to SiegeKit: its advisory database is downloaded at each run (`--update`; `plugins/trivy/plugin.json` is the only manifest with a `data` block, and every plugin that scans a repository has `"network": "none"`, read from `plugins/*/plugin.json` on 2026-12-02). So a new advisory in any lockfile of the repository fails every branch at once.

The repository's only lockfiles other than `go.mod`/`go.sum` are the gate's test apps: `.github/gate/package-lock.json`, `.github/gate/logins/package-lock.json` and `.github/gate/storage/package-lock.json` (firebase-tools and its ~690 packages, ADR 0059). They pin what the gate tests against; none of it is built into SiegeKit or its releases. This broke `main` twice:

- 2026-12-01: CVE-2026-137199 on cross-spawn 7.0.6, fixed by raising the package (PR #110).
- 2026-12-02: CVE-2026-140252 (tar 7.5.23, fixed only in 8.0.0, outside its dependents' ranges) and CVE-2026-140001 and CVE-2026-140002 (websocket-driver 0.8.0). CI run [46794155817](https://github.com/Gobbuwu/SiegeKit/actions/runs/46794155817) on `main` (d29911c): all four Linux `Test` jobs exit 3 on these three findings, all in `.github/gate/storage/package-lock.json`. PRs #102 and #105 were blocked behind it.

Raising each package fixes one instance; the next advisory breaks `main` again, and some (tar) have no fix inside the pinned tools' ranges.

## Decision

1. **The self-scan is three scans, in one script** (`.github/self-scan.sh`, run by CI and by hand: `CLAUDE.md`):
   - `code`: every check but Trivy, on the whole working tree. Bandit, gosec, Checkov, Gitleaks (tree and history) and SiegeKit's own checks (`backend-rules`, `dotenv-gitignore`, `weak-passwords`) still read the gate's scripts and files, and their results only change with the repository or a pinned tool.
   - `deps`: Trivy, on a copy of the tracked files without the test targets.
   - `fixtures`: Trivy, on a copy of the test targets alone, with the same database (`--update` runs once, in `deps`).
   A finding in `code` or `deps` fails CI, as before. A finding in `fixtures` is printed and, on GitHub, shown as a warning annotation on the lockfile line; it never fails CI.
2. **The test targets are an explicit list** in the script (`fixtures=(.github/gate)`), matched as literal paths (`:(literal)`), not a pattern such as `testdata`, so a shipped file cannot leave the blocking scan by its name. Changing the list is a code change, reviewed in its PR.
3. **The split is checked on every run**, before any scan: each listed folder has tracked files (a renamed folder fails, so the list cannot go stale); the two copies hold every tracked file exactly once (compared with `git ls-tree`); and `go.mod` and `go.sum`, which ship, are in the `deps` copy.
4. **Every scan must be complete.** Each report must show every selected check ran, or had no files of its language; `deps` and `fixtures` must show Trivy ran; exit codes other than 0 (and 3 for `fixtures`) fail. So a broken fixture scan fails CI rather than hiding advisories. CI checks each report's engine, Go version and architecture, as before.
5. **The script takes no scan flags.** Extra `--only`, `--skip` or `--fail-on` flags would override its own (the last flag wins). A network that needs a CA file or proxy uses `SIEGEKIT_CA_FILE` and `SIEGEKIT_PROXY`.
6. Trivy scans the tracked files as they are in the working tree (`git stash create`, with a fixed author because CI's checkout sets none; no ref is created; with no change it is `HEAD`), not untracked files. The script needs GNU tools (`realpath -m`, `find -printf`), as on CI's Linux runners; elsewhere it stops with an error before scanning.
7. Warning text is escaped as GitHub's workflow commands require (`%`, CR and LF in the message; also `:` and `,` in properties), so advisory text from Trivy's database cannot start a workflow command of its own.

## Evidence

Locally, Claude's sandbox, linux/amd64, Docker 29.9.3 rootful, cgroup v1, SiegeKit built with Go 1.26.0, Trivy 0.76.2 at its pinned digest with its database of 2026-12-02:

| Claim | Backed by |
|---|---|
| The three advisories come from the test targets only | `fixtures` scan: exit 3, exactly CVE-2026-140252 (`.github/gate/storage/package-lock.json:7792`), CVE-2026-140001 and CVE-2026-140002 (`:8220`), the three of CI run 46794155817; `deps` scan of the rest: exit 0, Trivy `ran`. |
| The script passes on today's `main` tree and shows the advisories as warnings | Full script (with `bandit,gosec` also skipped in `code`, because GHCR is blocked in this sandbox): `deps` 0, `code` 0, `fixtures` 3, three `::warning file=.github/gate/storage/package-lock.json,line=…` lines, exit 0. |
| A shipped lockfile with an advisory still fails | A staged `zzplant/package-lock.json` with minimist 1.2.5: `deps` exit 3 (CVE-2021-44906 at `zzplant/package-lock.json`), script exit 1. |
| The guards fail | A list entry with no tracked files (`.github/gone`): exit 1 with its message. A copy that drops `docs/`: "the two copies do not hold every tracked file exactly once". A shipped name not in `deps`: "… is not in the blocking dependency scan". |
| Advisory text cannot inject a command | A report whose title holds `%0A`, a newline followed by `::error::` and a CR, and whose id and path hold `,` and `:`: one `::warning` line, with `%250A`, `%0A`, `%0D`, `%2C` and `%3A`. |

On CI, run [46797681923](https://github.com/Gobbuwu/SiegeKit/actions/runs/46797681923) (head 2cc88af, 2026-12-02, Go 1.27.4, cgroup v2), all four Linux `Test` jobs passed: rootless Podman 5.7.0 and Docker 29.4.2 rootful (amd64), rootless Podman 4.9.3 and Docker 28.0.4 rootful (arm64). On each: `deps` exit 0 with Trivy `ran` on the copy; `code` exit 0 with all 9 checks `ran` (bandit, gosec, checkov, gitleaks, gitleaks-history and the 3 built-in checks, 0 findings); `fixtures` exit 3 with the same 3 advisories, shown as 3 warning annotations per job (`storage/package-lock.json:7792` and `:8220`, read from the check runs' annotations). The gate workflow did not run: its path filter covers what changes scan behaviour, and this changes only how CI calls SiegeKit.

## Consequences

- A new advisory in a gate test app no longer fails any branch. It shows as a warning on every Linux `Test` job until the fixture is changed. Nothing tracks it beyond that: acting on it is a choice per advisory (its packages run only in CI, on the gate's own inputs).
- SiegeKit's own dependencies (`go.mod`, `go.sum`, and any lockfile added outside `.github/gate/`) still fail CI on a new advisory, as they should. `govulncheck` also checks the Go modules, as before.
- A shipped dependency put under `.github/gate/` would only warn. The list, the folder's purpose (test apps) and the review checklist guard this; the script cannot tell.
- The self-scan takes two more Trivy runs, on copies of the repository (about 11 MB today): seconds, with the database already present.

## Alternatives considered

- **Raise each package when an advisory appears** (PR #110's way): fixes one instance; tar 7.5.23's fix (8.0.0) is outside the ranges firebase-tools allows, so some cannot be raised without overrides that the gate must re-prove.
- **Rename the lockfiles** so no scanner reads them (as ADR 0059 did for the open rule files): hides them from every scanner and from GitHub's dependency graph, and the gate must rename them back.
- **A pattern such as `testdata/`** for the test targets: a shipped file could match by name. The coordinator asked for an explicit list.
- **A scheduled job that opens an issue**, or **Dependabot alerts and security updates**: more moving parts, or a repository setting; the warnings show on every CI run. The coordinator chose to skip Dependabot.
- **An exclusion feature in SiegeKit** (paths a scan leaves out): every tool has its own way to leave out paths, and repository-controlled exclusions would be a new way for a scanned repository to hide findings; not needed to fix the self-scan.
