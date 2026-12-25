# 0006. Sandbox and network egress control

- Status: Accepted
- Date: 2026-11-18
- Amended by: [0014](0014-offline-tool-data.md) (network for data updates), [0015](0015-built-in-checks.md) (read-only built-in checks in-process), [0016](0016-dependency-consent.md) (images pulled only after consent), [0018](0018-egress-proxy.md) (egress proxy design), [0019](0019-egress-relay.md) (relay with no network instead of an internal network), [0038](0038-run-environment.md) (the engine is recorded), [0039](0039-known-answers-and-engine-parity.md) (the same filesystem on both engines, `SIEGEKIT_ENGINE`), [0114](0114-fuzzing-plugins.md) (`ScratchDir/repo` disposable fuzzing with `TargetDir` unmounted), [0115](0115-container-image-targets.md) (`CheckImageRef`, `PullRef`, `SaveImage`, `image.tar` read-only staging), [0116](0116-mobile-mobsf-targets.md) (offline MobSF single-shot loopback REST driver under `--network none`), [0117](0117-hashcat-cpu-plugin.md) (offline `hashcat` + `PoCL` CPU execution inside pinned Python container)

## Context

SiegeKit runs third-party tools against untrusted input: source code that may contain hostile build scripts, fuzz harnesses that crash on purpose, and web apps that return attacker-controlled content. A compromised or buggy tool must not be able to read the user's files, reach arbitrary hosts, or persist on the machine.

## Decision

Every plugin runs in its own short-lived container:

- **Engine:** Docker or Podman, detected at start (Podman first when both are installed; `SIEGEKIT_ENGINE=docker` or `podman` picks one). Both engines get the same filesystem: `noexec` on `/tmp` and `/dev/shm`, and on Podman `--read-only-tmpfs=false`, so `/run` and `/var/tmp` stay read-only as on Docker ([ADR 0039](0039-known-answers-and-engine-parity.md)). Rootless mode is recommended and shown as a warning when not used; the warning is not built yet (see the M2 plan). Every report names the engine, rootless or not, and the cgroup version ([ADR 0038](0038-run-environment.md)). On macOS the engine's Linux VM is used.
- **Filesystem:** the target is mounted read-only; only a per-run output directory is writable. No home directory, SSH keys, cloud credentials or container-engine socket are mounted.
- **Privileges:** runs as a non-root user inside the container, all Linux capabilities dropped, `no-new-privileges` set, read-only root filesystem where the tool allows it.
- **Resources:** CPU, memory and process-count limits from the manifest; wall-clock timeout enforced by SiegeKit, which kills the container on expiry.
- **Network:**
  - `network: none` plugins get no network interface at all.
  - `network: target-only` plugins are attached to an internal network whose only route out is a SiegeKit egress proxy. The proxy allows only the target addresses approved under ADR 0005 and refuses everything else, including DNS to other names and the always-blocked ranges in ADR 0005 (for example cloud metadata at `169.254.169.254`).
- **GPU:** passed through only to plugins whose manifest declares `gpu: optional` or `required`, and only when the user enables GPU use.
- **Untrusted code never runs on the host.** Building or executing the user's code for fuzzing happens inside the container.

## Consequences

- A container engine is a hard requirement. SiegeKit will check for it and explain how to install it.
- GPU pass-through depends on the user's driver and container toolkit; the hashcat plugin will fall back to CPU when it is unavailable.
- The egress proxy is security-critical code and gets its own tests, including attempts to reach non-approved addresses.

## Alternatives considered

- **Running tools directly on the host:** simplest, but a hostile repository could execute code with the user's privileges. Rejected.
- **Full virtual machines per run:** stronger isolation, much slower and heavier. May be offered later as an option for binary fuzzing.
