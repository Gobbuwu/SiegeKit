# 0004. Plugin manifest

- Status: Accepted
- Date: 2026-11-18
- Amended by: [0012](0012-manifest-file-format.md) (file is `plugin.json`; Go validator is authoritative), [0022](0022-plan-confirmation.md) (only URL scans ask before running), [0023](0023-active-web-scans.md) (`localOnly` and `run.config`), [0024](0024-pinned-file-downloads.md) (`size` and `mount` for archives and binaries), [0026](0026-nuclei.md) (`{target-base}` placeholder, `nuclei-jsonl` parser), [0027](0027-ffuf.md) (`run.wordlist`, `{wordlist}`, parser `ffuf-json`), [0028](0028-schemathesis.md) (`{openapi}`, `{target-origin}`, `run.findingsExitCodes`, parser `schemathesis-json`), [0029](0029-check-selection.md) (`--only` and `--skip` take families; `--profile quick` and `full`), [0033](0033-mobile-app-targets.md) (target kind `mobile`, when built in M3), [0047](0047-recorded-requests-to-zap.md) (`run.recordedRequests`), [0114](0114-fuzzing-plugins.md) (`family: "fuzz"` + `goModules` / `optIn`), [0115](0115-container-image-targets.md) (`targets: ["repo", "image"]`), [0116](0116-mobile-mobsf-targets.md) (`targets: ["mobile"]`), [0117](0117-hashcat-cpu-plugin.md) (`targets: ["hashfile"]` + `"hashcat-json"` parser)

## Context

Users must be able to pick any single test, a group, or everything. The scheduler must know what each test needs (target type, CPU, GPU, network) and how dangerous it is, without hard-coding knowledge of each tool in the core.

## Decision

Each plugin is described by one declarative manifest file, `plugins/<id>/plugin.yaml`, validated against [`schemas/plugin-manifest.schema.json`](../../schemas/plugin-manifest.schema.json) at build time and again at load time. A manifest that fails validation is a fatal error, never a warning.

Key fields:

| Field | Purpose |
| --- | --- |
| `id`, `name`, `version` | Identity. `id` is lowercase, stable, and used on the command line. |
| `family` | One of `sast`, `sca`, `secrets`, `iac`, `dast`, `fuzz`, `credential-audit`. |
| `mode` | `passive` (reads local files), `active` (sends traffic to a running target) or `offline` (computes on user-supplied data). |
| `destructive` | `true` if the plugin can change or delete data on the target. Destructive plugins never run in deployed mode unless the user opts in for that run (ADR 0005). |
| `targets` | Accepted target kinds: `repo`, `url`, `openapi`, `image`, `binary`, `hashfile`. |
| `tool` | Upstream name, pinned version, SPDX license id, upstream URL, and an `artifacts` list with image digest or download URL plus SHA-256 per OS/architecture. |
| `resources` | CPU threads, memory limit, GPU (`none`, `optional`, `required`), default and maximum timeout. |
| `network` | `none` or `target-only`. There is no "unrestricted" value. |
| `run` | Argument template using only named placeholders (`{target}`, `{outdir}`, ...). No shell is ever invoked. |
| `output` | Output format the parser expects (`sarif`, `json`, ...) and parser id. |

Selection on the command line:

```text
siegekit scan <target> --only sast,secrets
siegekit scan <target> --skip dast
siegekit scan <target> --profile full
siegekit plugins list
```

Before anything runs, SiegeKit prints the resolved plan (plugins, versions, mode, target, limits) and asks for confirmation.

## Consequences

- Adding a tool is mostly a manifest plus a parser, reviewed like code.
- The schema is a security boundary: for example, the absence of an "unrestricted network" value means no manifest can ask for it.
- Argument templates without a shell remove command-injection risk from target names and paths.

## Alternatives considered

- **Go code per plugin with no manifest:** harder to review, and safety properties (network, destructive) would be scattered in code.
- **Third-party plugins loaded at runtime:** deferred until after 1.0; for now all plugins ship in the repository and are reviewed.
