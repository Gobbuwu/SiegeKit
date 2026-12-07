# 0081. A container image pull is retried when another attempt can change the answer

- Status: Accepted (coordinator, full control of 2026-12-01; plan approved 2026-12-02 06:27Z with conditions: match engine words case-insensitively, cover both engines' real wording, one fresh reviewer because the gate changes)
- Date: 2026-12-02
- Amends: [0016](0016-dependency-consent.md) (how an agreed image is downloaded)
- Amended by: [0086](0086-pull-progress-limit.md) (item 3: a pull with no progress for 5 minutes is ended and repeated)
- Related: [0079](0079-download-retry.md) (the same rule for pinned files), [0066](0066-go-module-download.md) 7A (the pull-limit hint), threat model T10

## Context

SiegeKit pulled each image once (`sandbox.Engine.Pull`, `docker|podman pull --quiet IMAGE@sha256:...`, called by `deps.Install`). One failed request failed the pull, and every check that needs the image was reported "not run - could not install". The same happened in CI to images the gate starts itself. Evidence:

- SiegeKit's own pull, PR #110 gate run 46758733494, job 143041326984 ("Scan gin-gonic/gin (docker)", ubuntu-26.04): `could not install gosec 2.30.0 container image: download failed: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr.io/v2/securego/gosec/blobs/sha256:c012...": EOF`.
- The gate's own app start, PR #102 gate run 46807226647 attempt 1, job 143208185667 ("Scan OWASP Juice Shop by URL (podman)"; the app runs on Docker): step `docker run -d --name juice-shop ...` failed with `failed to authorize: failed to fetch oauth token: Post "https://auth.docker.io/token": net/http: TLS handshake timeout`. The job was re-run to pass. Eight app image starts in `gate.yml` (six steps) pulled with no retry; the storage and logins gate scripts already had their own retry (`pull()`, Docker Hub then mirror.gcr.io, 3 rounds 20 s apart).
- A second #102 re-run (firebase, docker, arm64) was reported by the coordinator; its log was not found (the Actions API answered 502 for that attempt's job list), so its cause is unverified.

What the engines print, measured on 2026-12-02 in the development sandbox (linux/amd64, rootful, cgroup v1) with Docker 29.9.3 and Podman 4.9.3, pulling an absent digest and an absent repository from Docker Hub and GHCR, and from a local registry that drops every connection or answers 500, 429, 401, 403 or 404:

| Case | Docker 29.9.3 | Podman 4.9.3 |
| --- | --- | --- |
| Absent digest | `...: not found` | `...: manifest unknown` |
| Absent or private repository | `pull access denied for NAME, repository does not exist or may require 'docker login'` | `requested access to the resource is denied` |
| 401 | `...: 401 Unauthorized` | `unauthorized: MESSAGE` |
| 403 | `error from registry: MESSAGE` (the registry's own text) | `denied: MESSAGE` |
| 429 | `...: 429 Too Many Requests` | `Failed, retrying in 1s ... (1/3) ... toomanyrequests: MESSAGE`: Podman retries it itself; against a registry that always answered 429 it was still retrying after 200 s (measured twice), so its final line was not seen |
| 500 | `...: 500 Internal Server Error` | `received unexpected HTTP status: 500 Internal Server Error` |
| Dropped connection | `...: EOF` | `...: EOF` (after Podman's own retries, about 3 s) |

Docker made several requests per pull (HTTPS, then HTTP for a local registry); Podman 4.9 retries some errors itself ("Failed, retrying in 1s ... (1/3)").

## Decision

1. `Engine.Pull` repeats the whole `pull`, with the same digest-pinned reference, unless the engine's output says another attempt cannot change the answer (`pullFinal`): `not found`, `manifest unknown`, `unauthorized`, `denied`, a pull limit (`toomanyrequests`, `429 too many requests`, `pull rate limit`, as the hint of ADR 0066 7A already matched), or `no space left on device`. The engine's output is read once (`pullAnswer`), for the repeat, the pull-limit hint and the message alike. Words are matched case-insensitively in the engine's last line only (its error; a warning before it, such as Docker's `WARNING: Error loading config file: ...: permission denied`, does not decide it), after the image's own repository path is taken out, so a repository named like one of the words does not decide it. Every other failure is repeated: a wrong repeat costs 7 s of waits plus 3 more pulls, a missed one costs every check that needs the image (the same trade as ADR 0079).
2. A pull limit is not repeated (measured for Docker's `429 Too Many Requests` line; Podman's final line for a 429 was not seen, so for Podman this is unverified): Docker Hub's limit is counted per hour (measured 2026-11-24, ADR 0066), and each repeat would spend more of it. The existing hint says how to sign in or set a mirror.
3. At most 4 attempts, waiting 1, 2 and 4 s: ADR 0079's shape. A cancel (Ctrl+C) before a pull, during one or during a wait ends it at once and is not repeated. A pull keeps no time limit of its own (ADR 0076: the person can stop it, a fixed limit would cut real downloads on a slow link).
4. The error keeps the engine's last line, adds "(attempt N of 4)" after more than one attempt, and keeps the pull-limit hint. Every engine error line (`lastLine`, which every engine error in `internal/sandbox` goes through) shows `http` and `https` URLs, in any case, without their query (the regular expression's limits are in `TestLastLineHidesURLQueries`): a failed GHCR blob download printed its signed redirect, `https://pkg-containers.githubusercontent.com/...?se=...&sig=...` (development sandbox, 2026-12-02, bandit 1.9.4 image, GHCR blobs blocked there), and that went into the report. This was so before this change; the rule is ADR 0079's for files.
5. The digest still decides what is installed: the reference is checked against `reImage` before the first attempt and is the same on every attempt, and the engine checks the digest. A repeat cannot install other bytes.
6. CI: one `.github/gate/pull.sh ENGINE NAME@sha256:DIGEST` pulls every image the gate starts (the eight app image starts in `gate.yml` and both gate scripts' `pull()`), keeping the scripts' rule: Docker Hub, then mirror.gcr.io, 3 rounds 20 s apart, and the failing registry's last line in the log, URL queries hidden. It retries everything, because its images are fixed and known to exist; the mirror covers Docker Hub's pull limit, which SiegeKit's own pull leaves to the person.

## Verification

- Unit tests (`internal/sandbox`): `TestPullFinal` takes every measured line above (Podman's 429 as its retry warning, its final line not seen), as printed and in upper case, the gosec EOF and token timeout from CI, and that EOF after Docker's config-file warning (fresh review); transient ones are repeated, final ones are not; a repository named `denied-not-found` does not make an EOF final. `TestPullRetries` (a fake engine that answers in turn): EOF then success (2 pulls), three different transient errors then success (4), always EOF (4, "EOF (attempt 4 of 4)"), not found (1), 429 (1, hint kept), EOF then manifest unknown (2, "attempt 2 of 4"), a failure with no output (repeated). `TestPullStops`: a cancel during the wait ends it after 1 pull, one before the start makes no pull, and one during a pull (an engine that sleeps) stops it with no second pull.
- Real engines (container tests, development sandbox, rootful, cgroup v1): `TestHasImageAndPull` now checks an absent digest on Docker Hub fails without a repeat; `TestPullRetriesRealEngine` pulls from a local listener that drops every connection and gets "(attempt 4 of 4)" on Docker 29.9.3 (1.8 s with test waits) and Podman 4.9.3 (12.2 s: Podman's own retries add about 3 s per attempt). CI run 46827422193 (head 57a35d2, cgroup v2): both pass on Docker 29.4.2 rootful amd64, Docker 28.0.4 rootful arm64, Podman 5.7.0 rootless amd64 and Podman 4.9.3 rootless arm64.
- `TestLastLineHidesURLQueries` (quoted, unquoted, upper-case scheme, JSON with a fragment, a query longer than the 300-byte cut) and `TestPullLimitHint` (Podman's 429 retry warning before a final EOF gives no hint, second fresh review).
- `TestPullHidesSignedURL`: that signed URL in a failed pull's error is shown without its query on every attempt.
- `.github/gate/pull.sh`: pulled a pinned Alpine from Docker Hub and refused an unpinned `alpine:3` (development sandbox, Docker 29.9.3). The gate runs it in every job that starts an app.

Accepted as unverified by the coordinator, by name (2026-12-02 08:30Z): Podman's final error line for a 429 (so that Podman does not repeat a pull limit); GHCR's and Docker Hub's real 403 texts; the cause of PR #102's re-run gate job (firebase, Docker, arm64).

## Consequences

- A dropped connection, a timed-out token request or a 5xx during a first scan no longer leaves checks "not run".
- An image that is really missing, refused or rate-limited fails at once, as before.
- Podman 4.9's own retry of a 429 lasted over 200 s against a registry that always answered 429 (measured; Podman's behaviour, before this change too). The person can stop it; SiegeKit's pull has no time limit of its own (ADR 0076).
- With Podman, its own retries come on top: a lasting outage now costs about 4 times Podman's own retry time plus 7 s.
- A registry that stays down costs each image its own 4 attempts (about 7 s plus 4 failed pulls each); there is no stop across images. SiegeKit pulls at most one image per plugin, one at a time (`deps.Install`).
- A 403 whose registry text has none of the words (Docker prints only the registry's message) is repeated 3 times: 7 s of waits plus 3 more pulls.
- The gate no longer needs a re-run for a registry blip on any image it starts.

## Alternatives considered

- Repeat only listed transient errors (EOF, timeout, reset, 5xx). Rejected: transient errors come from many layers (TLS, token endpoint, blob CDN, containerd, Podman) with many texts, so a list misses some; the final cases are few and were measured on both engines.
- Engine retry flags (`podman pull --retry`, Docker's `max-download-attempts`). Rejected: Podman's flag depends on its version, and Docker's is daemon configuration the person owns; neither covers the token timeout above.
- Repeat a pull limit after its `Retry-After`. Not now: Docker Hub's window is an hour; the hint is the answer (same gap as ADR 0079's).
