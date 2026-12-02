# 0079. A pinned file's download is retried when GitHub's answer can change

- Status: Accepted (coordinator, delegated decisions 2026-11-29; plan approved 2026-12-01 05:23Z; thread sweep only: not an owner-review path)
- Date: 2026-12-01
- Amends: [0024](0024-pinned-file-downloads.md) (how a pinned file is downloaded)
- Related: threat model T23

## Context

From 2026-12-01 03:21Z GitHub's release download of the pinned ffuf v2.3.0 files intermittently failed with status 618, which is not an HTTP status. It failed CI's required `Test (ubuntu-24.04-arm, docker)` twice (runs 46566546470 and 46580461917, `TestPinnedImageVersions`) and two real-repo gate jobs (run 46580461922: ffuf "not run - could not install"). A person's first scan fails the same way: ffuf is reported not run.

Measured from a cloud sandbox on 2026-12-01 (05:19Z to 06:30Z, Go 1.26.0 linux/amd64, through the sandbox's HTTPS proxy over HTTP/1.1):

- The answer is `618 jwt:expired`, from Varnish on `release-assets.githubusercontent.com` (`X-Cache: MISS`, `Retry-After: 0`, an HTML page "Error 618 jwt:expired", "Error 54113").
- 610 downloads with a plain Go client: 3 answered 618 on the first attempt, on 3 different cache nodes; one of those nodes also served 200s. Of the 10 follow-up requests made after those 618s (immediately, then after 1, 2, 4 and 8 s), 9 got 200 with the right SHA-256 and 1 got 618.
- The cause: github.com answers the release URL with a 302 to the asset host whose query holds a signed token with `nbf` equal to the redirect's `Date` and `exp` 300 s later. github.com serves that redirect from a cache: the redirect's `Date` was up to 320 s old over 1,420 requests, 494 s in another 60 and 430 s in another 500, although it says `Cache-Control: no-cache` and every answer has its own `X-GitHub-Request-Id` (so the cache is not the sandbox's proxy; CI runners, with no proxy, also got redirects up to 470.6 s old). In the sandbox, all 4 redirects older than 300 s that were recorded (307.8, 320.7, 341.4 and 429.9 s) got 618, and no younger one did. Whether a request gets a stale copy depends on which cached copy answers it, so the next request usually gets a fresh one.
- On CI the reason text is missing (`618 ` in the errors) and the same rule is not confirmed: in the measurement below, 2 redirects older than 300 s (379.9 s on ubuntu-latest, 470.6 s on macos-latest) were answered 200, and no 618 came in 2,550 CI downloads between 05:30Z and 06:29Z. Why is unknown (not measured: the token's claims on CI, HTTP/2 framing). The decision below does not depend on it: it retries any answer other than 200, 403 and 404. Both open points (no reason text on CI; CI redirects older than 300 s answered 200) were accepted by the owner by name as unverified on 2026-12-01 22:15Z.

The fix of the cause is GitHub's; SiegeKit can only make its download survive it.

## Decision

1. `files.Fetch` repeats the whole request, starting again from the pinned URL so github.com answers with a redirect again, when another attempt can change the answer: a transport or body-read error, or any status other than 200, 403 and 404.
2. It never repeats: a redirect the client refused (wrong host or scheme, too many), a cancelled or timed-out download, a 403 or 404, or bytes whose size or SHA-256 differ from the pin. The pin still decides what is installed; a retry cannot install other bytes.
3. At most 4 attempts, waiting 1, 2 and 4 s between them: curl `--retry`'s default shape ("it first waits one second and then for all forthcoming retries it doubles the waiting time", <https://everything.curl.dev/usingcurl/downloads/retry>). No jitter: SiegeKit downloads one file at a time (the loop in `internal/deps/deps.go` that calls `FetchFile`).
4. One 30-minute limit (`DownloadTimeout`) covers the whole download, every attempt and wait included; it was per request. The worst case stays 30 minutes.
5. An error keeps the final status and the host that answered, plus "attempt N of 4" after more than one attempt. Errors never show a redirect's URL, whose query holds a signed token. This also covers the refusal message and transport errors, which showed the full URL before (a test checks the token is absent). Fetch follows redirects itself (at most 5, each checked against the allowed hosts) through the client's transport, because Go's `http.Client` parses a `Location` header before its redirect check and quotes one it cannot parse, token included, in its error (`net/http/client.go`; a test with a malformed `Location` shows the token on `main` and not here). The host check also no longer depends on the caller's client.

## Verification

- Unit tests (`internal/files`, `TestFetchRetries`, `TestFetchRetryStops`, an httptest server): 618 then 200 (2 requests, installed), 618 three times (4 requests, installed), always 618 (4 requests, "618 ... from github.com (attempt 4 of 4)"), 500 then 200, a dropped connection, a body cut short, always dropped, 403 and 404 not retried, 618 after a redirect names the redirect's host and not its token, a refused redirect is not retried and does not show the token, wrong bytes after a retry are refused, a cancel during the wait or the request stops at once. A malformed `Location` (retried, its token not shown) and a redirect loop (6 requests, "more than 5 redirects", not retried) are covered too. All except the existing 404 case fail on `main`'s code and pass here.
- Through `files.Fetch` against GitHub, sandbox (2026-12-01 05:49Z to 06:30Z, 500 downloads, 3 s apart): 2 got 618 on the first attempt (redirects 341.4 s and 429.9 s old), both installed on the second attempt; 0 failed.
- Through `files.Fetch` on CI (temporary workflow, removed before merge): run 46583320629 (250 plain downloads on each of ubuntu-latest amd64, ubuntu-24.04-arm and macos-latest arm64) and run 46585483084 (600 on each, 4 s apart, about 40 minutes): 0 failed of 2,550 plain downloads; no 618 came, so on CI the retry was exercised only by the unit tests. The download runs in SiegeKit's own process (`deps.defaultFetchFile` calls `files.Fetch`), not in a container, so the container engine plays no part.
- Probability, with the rates measured in the sandbox (worst 1 in 14 before 05:00Z, then 3 in 610 and 2 in 500) and a next request that reached a fresh copy 11 times in 12: 4 attempts all failing is not expected in normal use; a lasting outage still fails after about 7 s more.

## Consequences

- A first scan and CI no longer fail on one 618.
- A file that is really missing (404) or refused (403) fails at once, as before.
- A 429 is retried after the fixed waits, not after its `Retry-After`, so a rate limit that lasts longer than 7 s still fails the download (M2 known gap).

## Alternatives considered

- A random query on the release URL so that github.com signs a fresh redirect every time. In the sandbox every such redirect was under 1.1 s old (60 of 60). Through `files.Fetch` on CI (run 46583320629, all three runners) github.com answered 429 after 39 or 40 such downloads in a burst, for the next 11 to 14 of them, and again in each later block of about 50 (54 to 56 of 250 failed on every runner), and plain downloads interleaved with them met the same 429 on ubuntu-latest; plain downloads are served from GitHub's cache and met no 429 otherwise. Rejected: it trades a rare 618 for rate limits and puts uncached load on GitHub.
- Retry alone was chosen; combining it with the query adds the 429s without removing a measured failure.
- No retry (as before): measured failures in CI and for a first scan.
