# Legal review packet (SiegeKit 1.0)

> Prepared for the `DoD 4` legal boundary record ([definition-of-done-1.0.md](definition-of-done-1.0.md#4-m4-10-release)). On `2026-12-26`, the project owner waived external lawyer sign-off for the free, non-commercial open-source `1.0` release (deferring external counsel review prior to any commercial offering or entity distribution) and replaced the draft review-prompt banners in [`DISCLAIMER.md`](../DISCLAIMER.md) and [`ACCEPTABLE_USE.md`](../ACCEPTABLE_USE.md) with explicit `"not legal advice"` informational notices. Sections 1–3 remain the project's technical and license boundary reference.

## 1. Architecture boundary and linked code ([ADR 0003](adr/0003-wrap-external-tools.md))

SiegeKit (`cmd/siegekit`, `cmd/siegekit-waiter`) is written in Go and licensed under [Apache License 2.0](../LICENSE).

- **Static Go binary dependencies ([`go.mod`](../go.mod), [`THIRD_PARTY.md`](../THIRD_PARTY.md)):** SiegeKit compiles only the Go standard library and one vendored third-party Go module (`go.yaml.in/yaml/v3` `v3.0.6` in `vendor/`, licensed under MIT and Apache-2.0, with `LICENSE` and `NOTICE` retained in `vendor/`). `golang.org/x/mod`, `golang.org/x/sync`, and `golang.org/x/tools` are test/build tooling dependencies only and are not linked into production binaries (`CGO_ENABLED=0`).
- **Zero linked copyleft or restricted-rule code:** SiegeKit never statically or dynamically links GPL, LGPL, AGPL, or Commons Clause code into its binary or release archives.
- **Process-isolated execution ([ADR 0003](adr/0003-wrap-external-tools.md), [ADR 0008](adr/0008-supply-chain.md), [ADR 0024](adr/0024-pinned-file-downloads.md)):** External scanners are downloaded directly by the end user (after terminal confirmation or `--yes`) from upstream publishers or pinned reproducible bundles at fixed OCI image digests and SHA-256 checksums. Each tool runs as a separate OS process inside a locked-down container (`--network none` or `target-only` via host proxy, `--read-only`, `--cap-drop=ALL`, non-root UID `65532`), and SiegeKit reads its output files (JSON, SARIF, CycloneDX JSON, or text) on the host.
- **Shipped data in SiegeKit's binary:** Two MIT-licensed [SecLists](https://github.com/danielmiessler/SecLists) wordlists (`internal/wordlists/seclists-common.txt` and `internal/checks/data/seclists-10k-most-common.txt`, full MIT text in [`internal/wordlists/SECLISTS-LICENSE`](../internal/wordlists/SECLISTS-LICENSE)), plus SiegeKit's own Apache-2.0 Opengrep JS/TS and `LLM05` rules ([`internal/opengrep/rules.yaml`](../internal/opengrep/rules.yaml)).

## 2. Legal and boundary documents

| Document | Purpose | Current state |
| --- | --- | --- |
| [`LICENSE`](../LICENSE) | Project license governing SiegeKit's code | Standard Apache License 2.0 text |
| [`DISCLAIMER.md`](../DISCLAIMER.md) | Authorized-use warning, deployed-target risk notice, Apache-2.0 warranty/liability alignment, no-guarantee statement, third-party license notice, privacy/zero-telemetry statement | Carries informational `"not legal advice"` notice (draft review-prompt banner replaced `2026-12-26`; formal counsel review deferred until any commercial offering) |
| [`ACCEPTABLE_USE.md`](../ACCEPTABLE_USE.md) | Non-contractual project policy on expected vs disallowed use, maintainer feature boundaries, community moderation, and `SiegeKit/<version>` `User-Agent` reporting | Carries informational `"not legal advice"` notice (draft review-prompt banner replaced `2026-12-26`; formal counsel review deferred until any commercial offering) |
| [`THIRD_PARTY.md`](../THIRD_PARTY.md) | Complete inventory of vendored Go library, 17 pinned OCI image rows (16 distinct digests) + Cosign provenance, pinned downloaded binaries/archives, shipped MIT data, CI-only fixtures, and excluded tools | Current through M3 (`PR #167`) |

Supporting design records referenced in the questions below:
- [ADR 0003](adr/0003-wrap-external-tools.md) (separate-process container boundary)
- [ADR 0005](adr/0005-target-authorization.md) & [ADR 0108](adr/0108-m2-10-rates-deployed-and-dropped-scanners.md) (target authorization, `--deployed` boundaries, `sqlmap` & `Nikto` exclusion)
- [ADR 0100](adr/0100-opengrep-plugin.md) & [ADR 0101](adr/0101-opengrep-community-rules.md) (`opengrep` vs `opengrep-community` Commons Clause gate)
- [ADR 0114](adr/0114-fuzzing-plugins.md) (`go-fuzz`, `atheris`, `cargo-fuzz`, `AFL++` exclusion)
- [ADR 0116](adr/0116-mobile-mobsf-targets.md) (`mobsf` `GPL-3.0-only` isolated container REST server)
- [ADR 0117](adr/0117-hashcat-cpu-plugin.md) (`hashcat` + `PoCL` reproducible CPU bundle)

## 3. Specific legal questions for review

1. **Liability, warranty, and authorization banners (`DISCLAIMER.md`, `ACCEPTABLE_USE.md`, `LICENSE`):**
   - Does `DISCLAIMER.md` preserve Sections 7 and 8 of [Apache License 2.0](../LICENSE) cleanly without introducing conflicting representations, and are its warnings on written authorization, computer-misuse laws, hosting-provider terms of service, and active-test side effects sufficient?
   - Does `ACCEPTABLE_USE.md` remain clearly a non-binding statement of project policy (so it does not add use-field restrictions incompatible with OSI-approved Apache-2.0 distribution) while establishing clear misuse and community-support boundaries?
   - Does `DISCLAIMER.md` accurately frame SiegeKit's technical target-authorization gate ([ADR 0005](adr/0005-target-authorization.md): host confirmation, proof-of-control token, `User-Agent: SiegeKit/<version>`) as an accidental-misuse safeguard rather than legal authorization?

2. **Opengrep and rule-set license handling (`opengrep` vs `opengrep-community`, [ADR 0100](adr/0100-opengrep-plugin.md), [ADR 0101](adr/0101-opengrep-community-rules.md)):**
   - **Default `opengrep` plugin (`ADR 0100`):** At runtime, the user downloads the `Opengrep v2.1.0` static Linux ELF binary (`LGPL-2.1`) and `mobsfscan 1.2.0` pure Semgrep YAML rule archive (`LGPL-3.0-or-later`), executed inside an isolated Alpine container alongside SiegeKit's own Apache-2.0 rules (`internal/opengrep/rules.yaml`) with SARIF output parsed on the host. Confirm that this container/CLI boundary avoids copyleft propagation onto SiegeKit's Apache-2.0 binary and verify whether any additional notice or license-text presentation is advisable during download or in [`THIRD_PARTY.md`](../THIRD_PARTY.md).
   - **Opt-in `opengrep-community` plugin (`ADR 0101`):** `opengrep/opengrep-rules` (pinned commit `f1d2b562b414783763fd02a6ed2736eaed622efa`) is licensed under `LGPL-2.1` subject to the **Commons Clause License Condition v1.0**. SiegeKit marks `opengrep-community` `optIn: true`, excludes it from default scans and `--only sast`, refuses download under `--yes` and non-interactive runs, and downloads it only after explicit user acceptance via `--accept-commons-clause` or typing `accept commons clause` in a terminal (`~/.local/share/siegekit/consents/opengrep-rules-commons-clause`). Confirm whether this architecture and explicit end-user acceptance gate adequately protect SiegeKit and downstream commercial users/distributors of SiegeKit from Commons Clause violations.

3. **MobSF (`mobsf` `v4.7.1`, `GPL-3.0-only`, [ADR 0116](adr/0116-mobile-mobsf-targets.md)):**
   - SiegeKit runs the official `opensecurity/mobile-security-framework-mobsf` container image (`GPL-3.0-only`) downloaded by the user, inside `--network none`, `--read-only`, listening only on container-local `127.0.0.1:8000` for an ephemeral `drive_mobsf.py` script that submits the staged archive and writes JSON output read by SiegeKit on the host. Confirm that invoking an unmodified upstream GPL-3.0 container via local HTTP REST + JSON output without linking any MobSF code does not bind SiegeKit's Apache-2.0 codebase to `GPL-3.0-only`.

4. **Excluded tools (`sqlmap`, `Nikto`, `AFL++`, [ADR 0108](adr/0108-m2-10-rates-deployed-and-dropped-scanners.md), [ADR 0114](adr/0114-fuzzing-plugins.md)):**
   - Confirm the project's exclusion rationale and [`THIRD_PARTY.md`](../THIRD_PARTY.md) descriptions for:
     - `sqlmap 1.10.12` (`GPL-2.0-or-later` with custom copyright-holder preamble asserting that executing `sqlmap` and parsing its results creates a GPL derived work);
     - `Nikto 2.6.1` (`db_tests` non-GPL restriction barring use with any software product without written permission from Chris Sullo);
     - `AFL++` (`AGPL-3.0-or-later`).

5. **Third-party attribution and reproducible bundles ([`THIRD_PARTY.md`](../THIRD_PARTY.md), [ADR 0114](adr/0114-fuzzing-plugins.md), [ADR 0117](adr/0117-hashcat-cpu-plugin.md)):**
   - Confirm notice/attribution sufficiency for the bundled SecLists wordlists (`MIT`) and for SiegeKit-hosted reproducible runtime archives (`atheris 3.1.0` Apache-2.0, `cargo-fuzz 0.13.2` MIT OR Apache-2.0, and `hashcat 8.1.0` + `PoCL 6.0` MIT alongside Debian Bookworm `ocl-icd`/`libllvm15`/`lld-15`/`libhwloc15`/`libgcc` runtime libraries built by [`tools/hashcat-bundle/build.sh`](../tools/hashcat-bundle/build.sh)), including whether source-availability links or Debian package notices should be expanded in [`THIRD_PARTY.md`](../THIRD_PARTY.md) for the bundled Bookworm shared libraries.

## 4. Owner non-commercial OSS decision and future commercial sign-off record

On `2026-12-26`, the project owner explicitly waived external lawyer review for SiegeKit's free, non-commercial open-source `1.0` release (`DoD 4`, Option A) and replaced the pre-1.0 review-prompt banners in [`DISCLAIMER.md`](../DISCLAIMER.md) and [`ACCEPTABLE_USE.md`](../ACCEPTABLE_USE.md) with plain `"not legal advice"` informational notices so no document implies an external lawyer reviewed it. External counsel review remains deferred until any commercial offering or company/entity distribution.

| Field | Value |
| --- | --- |
| `1.0` non-commercial OSS status | Owner waived external lawyer review on `2026-12-26` (no external lawyer reviewed these documents for `1.0`) |
| Shipped notice update (`2026-12-26`) | Replaced draft review-prompt banners in `DISCLAIMER.md` and `ACCEPTABLE_USE.md` with informational `"not legal advice"` notices; unmodified Apache-2.0 `LICENSE` and Section 1–3 tool boundaries preserved |
| Reviewing lawyer / firm | _Deferred (required prior to any commercial offering)_ |
| Jurisdiction(s) / bar | _Deferred (required prior to any commercial offering)_ |
| Review date | _Deferred (required prior to any commercial offering)_ |
| Git commit / tag reviewed | _Deferred (required prior to any commercial offering)_ |
| `LICENSE`, `DISCLAIMER.md`, `ACCEPTABLE_USE.md` determination | _Deferred (required prior to any commercial offering)_ |
| `THIRD_PARTY.md`, `opengrep`, `opengrep-community`, `mobsf`, and bundle attribution determination | _Deferred (required prior to any commercial offering)_ |
| Required edits before commercial distribution | _Deferred (required prior to any commercial offering)_ |
| Written counsel authorization | _Deferred (required prior to any commercial offering)_ |
