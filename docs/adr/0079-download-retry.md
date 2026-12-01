# 0079. A pinned file's download is retried when GitHub's answer can change

- Status: Accepted (coordinator, delegated decisions 2026-11-29; plan approved 2026-12-01 05:23Z; thread sweep only: not an owner-review path)
- Date: 2026-12-01
- Amends: [0024](0024-pinned-file-downloads.md) (how a pinned file is downloaded)
- Related: threat model T23

## Context

From 2026-12-01 03:21Z GitHub's release download of the pinned ffuf v2.3.0 files intermittently failed with status 618, which is not an HTTP status. It failed CI's required `Test (ubuntu-24.04-arm, docker)` twice (runs 46566546470 and 46580461917, `TestPinnedImageVersions`) and two real-repo gate jobs (run 46580461922: ffuf "not run - could not install"). A person's first scan fails the same way: ffuf is reported not run.

Measured from a cloud sandbox on 2026-12-01 (05:19Z to 05:31Z, Go 1.26.0 linux/amd64, through the sandbox's HTTPS proxy):

- The answer is `618 jwt:expired`, from Varnish on `release-assets.githubusercontent.com` (`X-Cache: MISS`, `Retry-After: 0`, an HTML body "Error 618 jwt:expired", "Error 54113").
- 610 downloads through a plain client: 3 answered 618 on the first attempt, on 3 different cache nodes; one of those nodes also served 200s. Of the 10 follow-up requests made after those 618s (immediately, then after 1, 2, 4 and 8 s), 9 got 200 and the right SHA-256, 1 got 618.
- Cause: github.com answers the release URL with a 302 to the asset host whose query holds a signed token with `nbf` equal to the redirect's `Date` and `exp` 300 s later. github.com serves that redirect from a cache: over 1,420 requests the redirect's `Date` was up to 320 s old, and in a second run of 60 up to 494 s, although it says `Cache-Control: no-cache` and every answer has its own `X-GitHub-Request-Id` (so not a cache in the sandbox's proxy). Both 618s that had their redirect recorded came with a redirect 307.8 s and 320.7 s old; no redirect under 300 s got a 618. So a redirect older than its token's 300 s always fails, and whether a request gets one depends on which cached copy answers it.
- CI's errors show `618 ` with no reason text. Unverified why: likely HTTP/2, which carries no reason phrase (the sandbox's proxy speaks HTTP/1.1).

The fix of the cause is GitHub's; SiegeKit can only make its download survive it.

## Decision

1. `files.Fetch` repeats the whole request, starting again from the pinned URL so github.com answers with a redirect again, when another attempt can change the answer: a transport or body-read error, or any status other than 200, 403 and 404.
2. It never repeats: a redirect the client refused (wrong host or scheme, too many), a cancelled or timed-out download, a 403 or 404, or bytes whose size or SHA-256 differ from the pin. The pin still decides what is installed; a retry cannot install other bytes.
3. At most 4 attempts, waiting 1, 2 and 4 s between them: curl `--retry`'s default shape ("it first waits one second and then for all forthcoming retries it doubles the waiting time", <https://everything.curl.dev/usingcurl/downloads/retry>). With the measured per-request failure (worst seen 1 in 14 from the sandbox on 2026-12-01 before 05:00Z, 3 in 610 after) and a next request that mostly reaches another cached copy, 4 attempts all failing is rare (see Verification). No jitter: SiegeKit downloads one file at a time.
4. One 30-minute limit (`DownloadTimeout`) covers the whole download, every attempt and wait included; it was per request. The worst case stays 30 minutes.
5. An error keeps the final status and the host that answered, plus "attempt N of 4" when there was more than one. Errors never show a redirect's URL: its query holds a signed token. This also covers the refusal message and transport errors, which showed the full URL before.

## Verification

To be filled from the CI measurement (both chips) before merge.

## Consequences

- A first scan and CI no longer fail on one 618; a lasting outage still fails, after about 7 s more.
- A file that is really missing (404) or refused (403) fails at once, as before.

## Alternatives considered

To be filled: the fresh-redirect query measured on CI.
