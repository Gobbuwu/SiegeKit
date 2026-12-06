# 0086. An image pull is ended when it stops making progress

- Status: Accepted (coordinator, full control of 2026-12-01; build plan approved 2026-12-06 18:55Z: Q1 to Q4 as recommended, Q5 left to the thread; A2 and A3 accepted by name if not verified)
- Date: 2026-12-06
- Amends: [0081](0081-image-pull-retry.md) item 3 ("a pull keeps no time limit of its own"), [0076](0076-failures-counted-and-bounded.md) (its gap "pulls have no time limit yet")
- Related: threat model T10
- Serves: DoD 1.7 (checks that finish or say so), DoD 2: Every "Unverified" and "Known gaps" line

## Context

`sandbox.Engine.Pull` ran `docker|podman pull --quiet IMAGE@sha256:...` with no limit but the person's Ctrl+C (ADR 0076 kept it so: a fixed limit would cut real downloads on a slow link; the error-handling audit of 2026-11-29 computed that a 120 s cap or a 60 s quiet limit on `--quiet` output would both cut the pinned ZAP image, 1202 MB, on a 20 Mbit/s link). A pull whose registry stops sending therefore hung the run.

Measured on 2026-12-06 in the development sandbox (Ubuntu 24.04 container, linux/amd64, cgroup v2, Docker 29.9.3 rootful with the containerd image store, Podman 4.9.3 rootful), pulling a 3-layer image (150 MB and 60 MB of random bytes) from a local `registry:2` behind a proxy that slows or stalls blob bodies; tools and logs in `pull-time-limit/measure/` in the project files:

| # | Question | Docker 29.9.3 | Podman 4.9.3 |
| --- | --- | --- | --- |
| M1 | Ends a stalled blob download itself? | No: still waiting after 420 s | No: still waiting after 420 s |
| M2 | Output through a pipe, mid-download | Nothing for 23.4 s (state changes only); `--quiet`: one line at the end | Nothing for 39.3 s (the whole download) |
| M3 | Output on a pseudo-terminal | Byte counts (`Downloading [==>  ] 67.11MB/150MB`) on stdout, new text at least every 0.3 s at 5 MB/s | Byte counts (`Copying blob ... 15.5MiB / 57.2MiB \| 3.8 MiB/s`) on stderr, at least every 0.5 s; no bars at all in a 0x0 window |
| M4 | On a pseudo-terminal during a stall | Writes nothing | Redraws the same bars, speed frozen |
| M5 | Longest time with no new progress line on a real pull (pinned ZAP image, 1.2 GB, Docker Hub; measured with timers also removed, so an upper bound for rule 2) | 8.6 s (extraction) | 10.4 s (layer commit after the last byte) |
| M6 | Engine CLI killed (SIGKILL) mid-download | The daemon dropped its connections within 2 s; the next pull completed | No process left; connections closed |
| M7 | Error line on a pseudo-terminal | Same text as through a pipe (`: not found`), plus CR | Same (`manifest unknown`), plus CR |

## Decision

1. A pull runs as `pull IMAGE` (no `--quiet`) with stdout and stderr on one pseudo-terminal (40 rows, 160 columns; stdin is `/dev/null`), opened by SiegeKit's own code with `syscall` ioctls on Linux and macOS, as `cmd/siegekit/term.go` does; no new dependency. The terminal is never the person's own, and the engine runs in a session of its own (`setsid`), with no controlling terminal: it cannot open the person's terminal through `/dev/tty`, and the terminal's Ctrl+C reaches SiegeKit, which ends the pull (fresh review of PR #124).
2. Progress is a line of that output, with control sequences and speeds (`3.8 MiB/s`, frozen or decaying in a stall) taken out, that was not seen in the last 10 seconds (M3, M4): Podman redraws a stalled bar every 0.15 s or so, so it stays seen, and a layer that starts again from 0 (a registry that ignored a resumed download's `Range`, reproduced by the fresh review of PR #124 on Docker) repeats lines last shown longer ago, which count again. A timer is progress: Docker 29 with the containerd store shows only `Extracting 3 s` while it writes a layer to disk, which can take minutes on a slow disk (first fresh review), and neither engine showed a timer in a stall. No byte counts are parsed, so a change in either engine's bar layout still counts as progress as long as the text moves.
3. A pull with no progress for 5 minutes is ended (`pullStall`): 29 times the longest honest quiet time measured (M5). A slow download is never ended, only one that stops moving.
4. A stall is repeated like a dropped connection, within ADR 0081's 4 attempts and waits (M6: the next attempt starts clean). The worst case is about 20 minutes before a clear failure, instead of never.
5. The error says which image stalled, for how long, and what the engine showed last: `download failed: IMAGE stalled: no download progress for 5m0s; the engine last showed: LINE (attempt 4 of 4): timed out`, typed `errkind.ErrTimeout`. `deps.Install` reports it as today ("could not install TOOL: ..."). It names the download, never the target.
6. The engine's error line is read from the same output with control sequences removed, so ADR 0081's words and hint apply unchanged (M7). A child of the engine that keeps the terminal open holds the pull about 6 s after the engine exits (`waitDelay`, then 1 s after the terminal is closed). A read of the terminal that fails other than at its end (EIO on Linux, EOF on macOS, SiegeKit's own Close) is named in the stall message: the engine then blocks on a full terminal and the pull ends as stalled.
7. The gate's `.github/gate/pull.sh` keeps `pull -q`: it starts the gate's own apps, not a person's run.
8. Once an image's last download attempt from a registry stalled, `deps.Install` does not try that registry's other images; each of their checks says "not downloaded, because the download of TOOL from HOST stalled". Images from other registries are still tried. A stalled registry then costs one image's attempts (about 20 minutes), not every image's (review checklist 11: repeated failures from one host stop further calls). Other failures keep ADR 0081's rule: each image is tried.
9. Where no pseudo-terminal can be opened (no `/dev/ptmx`, or none left), the pull runs as before, `pull --quiet` with no progress limit, rather than not at all.

## Consequences

- A stalled registry no longer hangs a run; every check that needed the image says why it did not run.
- Output on a terminal costs memory only for lines not seen before (at most 100,000 kept, as hashes with a time; past that they are forgotten, which can only make a stall look like progress once), the last 64 to 128 KiB of text, and a line of at most 4 KiB plus one read (32 KiB).
- If an engine printed nothing on a terminal, every pull of it would be ended after 5 quiet minutes, so a pull longer than that would fail; `TestPullStallRealEngine` checks both engines in CI for this.

## Verification

- `TestOpenPTY` (Linux and macOS): the child sees a terminal on stdout and stderr, 40 by 160.
- `TestProgressRule`, `TestProgressSeenFor` (a line seen again after 10 s counts), `TestProgressReadError` (the terminal's end is not an error; other read errors are kept), `TestProgressOutput`: recorded Docker and Podman output (moving bytes, redraws, frozen and decaying speeds, ticking extraction timers counted as progress, lines split across reads, an endless line); no control sequence is kept; the error line after bars is still final.
- `TestPullStall` (fake engine, 400 ms limit): a pull that moves for 7.5 times the limit is not ended; silent and redrawn stalls are ended 4 times and typed; stall then success; no output; an error after progress is still final. `TestPullChildHoldsTerminal`, `TestPullWithoutTerminal` (item 9). `TestInstallStopsAfterStall` (item 8; fails on the code before it).
- `TestPullStallRealEngine` (container tests, 10 s limit, a local registry over plain HTTP): a 3 MB layer at 150 kB/s (about 20 s) is pulled in one attempt (with a 5 s limit and 300 kB/s, CI's rootless Podman on amd64 once went 5 s without a new line during that pull and repeated it; the phase was not recorded, so the test now prints the engine's output when this pull is ended); a download that stalls after 1 MB is ended and the next attempt installs the image. Passed locally on Docker 29.9.3 and Podman 4.9.3 (rootful, amd64); with `--quiet` put back, the slow pull is ended on both, so the test tells the two apart. CI runs it on rootless Podman and Docker, amd64 and arm64.
- macOS with Colima (A2; GitHub's macos-15-intel runner, macOS 15.7.9, Colima VM Ubuntu 24.04 x86_64, cgroup v2, Docker CLI 29.7.2, engine 29.5.2; a temporary workflow, run 47691460425, removed before merge): `Engine.Pull` of the pinned ZAP image (1.2 GB, Docker Hub) with a 60 s limit succeeded in 8 min 27 s (attempts were not logged, so a repeat inside that time is not ruled out); a second pull of it read through a 40x160 pseudo-terminal showed 494 new progress lines in 357 s. With timers also removed, the longest time without a new line was 163 s (ending 269 s in; the phase was not logged), so on this VM a rule without timers would come within 2 times of the 5 minute limit.

## Unverified (accepted by name by the coordinator, 2026-12-06 18:55Z, unless verified in the PR)

- A2: verified for Docker's CLI with Colima on Intel macOS (see Verification); Docker Desktop is not measured (the same CLI) and stays accepted by name.
- A3: Podman's remote client (podman machine on macOS) prints progress on a terminal. If it does not, a pull there longer than 5 minutes fails as stalled.
- How long Podman's commit phase stays quiet on a slow disk (M5 is a fast machine).
- An engine version that shows a ticking timer (an ETA or elapsed time) while a download stalls would not have that stall ended (the behaviour before this ADR): not seen in Docker 29.9.3 or Podman 4.9.3.
- Known gap: with no pseudo-terminal (item 9) a stalled pull still hangs until Ctrl+C, as before.

## Alternatives considered

- A fixed time limit, or one scaled to the image size: cuts real pulls on slow links or allows hours (ZAP at a 1 Mbit/s floor: 2.7 h).
- A quiet limit on piped output: M2 shows minutes of silence during honest downloads.
- Parsing byte counts: more exact, but tied to two bar layouts; rule 2 needs no layout.
- Docker's API stream (`progressDetail`): Docker only; Podman would still need a terminal.
- The `creack/pty` library: a new dependency for about 60 lines.
- Ending a stall without a repeat: fails a whole tool on a one-off stalled connection.
