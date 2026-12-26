# SiegeKit

SiegeKit is a free, local, open-source tool that runs security tests against software you own: static code analysis, dependency and secret scanning, infrastructure-as-code checks, dynamic web/API testing, fuzzing and password-hash audits. You choose which tests to run. Everything runs on your machine.

**Status:** milestones M1 ([alpha](docs/milestones/M1.md)), M2 ([active web and API testing](docs/milestones/M2.md)), and M3 ([fuzzing and extra targets](docs/milestones/M3.md)) are signed off; milestone M4 ([1.0 release](docs/milestones/M4.md)) is in release-candidate soak (`v1.0.0-rc.1`). SiegeKit scans source directories and git history (gitleaks, `gitleaks-history`, `dotenv-gitignore`, `weak-passwords`, checkov, trivy, osv-scanner, syft, grype, bandit, gosec, opengrep, opt-in opengrep-community), running web apps/APIs on Linux and Intel macOS with Colima (ZAP crawl/passive/attack + opt-in `--zap-browser` DOM XSS, Nuclei, ffuf, Schemathesis, `access-control`, `access-control-write`, `login-throttle`, `rate-limit`, `setup-page`, `graphql`, `websocket`, `ai-endpoint`, `served-secrets`, `public-maps`, `backend-rules`, `storage-write`), container images (`siegekit scan image`), mobile archives (`siegekit scan APP.(apk|aab|ipa)` via offline MobSF), offline CPU `hashfile` audits (`hashcat`), and opt-in sandboxed fuzzing (`--fuzz`: `go-fuzz`, `atheris`, `cargo-fuzz`). See [What SiegeKit checks](docs/coverage.md) for boundaries, exclusions, and pre-release legal/soak gates.

## Quick start

You need Go 1.27 or later (or a signed release archive) and Docker or Podman. When both are installed SiegeKit uses Podman; set `SIEGEKIT_ENGINE=docker` (or `podman`) to choose. Both get the same sandbox (ADR 0039).

```sh
CGO_ENABLED=0 go build -o siegekit ./cmd/siegekit   # a static binary (needed for active tests)
./siegekit plugins list
./siegekit update                  # download vulnerability data (about 1.7 GB)
./siegekit scan path/to/your/repo
```

Nothing is downloaded without asking. Before a scan or update installs a missing tool image or tool data, SiegeKit lists it with its size and the tests that need it, says what is already installed, and asks which to install. Declined dependencies skip their tests, and the report lists them. Use `--yes` to install without asking (CI) or `--no-install` to install nothing. SiegeKit never installs Docker or Podman itself, and never uses a copy of a tool installed elsewhere on your machine (ADR 0016).

When you scan a directory, downloads are the only steps that use the network, and they run without access to your files. A URL target is resolved with DNS, and `--deployed` also fetches the proof-of-control file or DNS record. On every URL target SiegeKit sends one GET to each of 11 common OpenAPI spec paths and reports a spec served there (`public-maps`); on local targets Schemathesis uses the first one, or the spec named with `--openapi`, with `--login-url` it sends the login throttling check's POST logins itself, and with `--rate-limit-url` it sends the rate-limit check's requests (at most 50, one per second) itself. On every URL target it fetches the start page, up to 20 pages it links, the files these link and their source maps (GET only, at most 200 requests) for the served-secrets and public-maps checks; on local targets confirmed for data changes it posts each form ZAP flags for no anti-CSRF token with another site's Origin and the app's own (at most 20 forms, ADR 0088); and with `--har` it replays the recording's GET and HEAD requests itself (at most 300 requests) for the access-control check; on local targets ZAP's attack scan also attacks the recording's requests (at most 100, writes included). Run `siegekit update` at least weekly; reports say when the data is old.

The scan writes `report.html`, `report.json` and `report.sarif` to `./siegekit-report` and saves a copy of the run under `~/.local/share/siegekit/runs`. The next scan of the same target says what is new and what was fixed since then. Each tool runs in a container with no network and read-only access to your directory. Exit codes: 0 no findings at or above `--fail-on` (default high), 3 findings, 4 a check failed or timed out, 1 an error, 2 a usage error.

## Using SiegeKit with an AI coding assistant

If an AI assistant (Claude Code, Cursor, Copilot and others) works on your app, ask it to run `siegekit agents` first. That prints a guide to the commands, exit codes and `report.json`, and to a loop for fixing findings. The assistant can run scans and fix what they find. You stay in charge of what gets tested and downloaded: SiegeKit asks you before installing anything, and a deployed site needs you to type its host name in your own terminal.

## What a clean scan means

A SiegeKit run with no findings means the automated checks that ran found nothing. It does not mean your app is secure: scanners miss access-control, business-logic and design flaws. Every report shows what was and was not tested; use the [pre-deploy checklist](docs/pre-deploy-checklist.md) for the rest.

## Principles

- **Wrap proven tools, don't rewrite them.** SiegeKit orchestrates established open-source scanners and normalizes their results.
- **Only test what you own.** Active tests against a deployed host require proof of control of that host.
- **Sandboxed.** Every tool runs in its own container with limited access.
- **Local and private.** No account, no subscription, no telemetry.

## Authorized use only

Only test systems you own or have written permission to test. Testing systems without permission may be illegal where you live. SiegeKit checks ownership before active tests against deployed hosts, labels its traffic, and leaves out mass-scanning, denial-of-service and evasion features on purpose. Read the [disclaimer](DISCLAIMER.md) and [acceptable use policy](ACCEPTABLE_USE.md) before running active tests.

## Verifying a release

Every release publishes static archives (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`), `SHA256SUMS`, CycloneDX SBOM `siegekit-sbom.cdx.json`, Sigstore Cosign OIDC bundles (`*.sigstore.json`), and GitHub SLSA build provenance attestations. Verify checksums, Cosign signatures, and SLSA provenance before running downloaded archives:

```sh
sha256sum -c --ignore-missing SHA256SUMS # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
cosign verify-blob \
  --bundle siegekit_v1.0.0_linux_amd64.tar.gz.sigstore.json \
  --certificate-identity-regexp "^https://github\\.com/Gobbuwu/SiegeKit/\\.github/workflows/release\\.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  siegekit_v1.0.0_linux_amd64.tar.gz
gh attestation verify siegekit_v1.0.0_linux_amd64.tar.gz --repo Gobbuwu/SiegeKit
```

See [Release process and verification](docs/release.md) for the full procedure and reproducible-build contract.

## Documentation

- [Roadmap](docs/roadmap.md)
- [Architecture decision records](docs/adr/)
- [Threat model](docs/threat-model.md)
- [What SiegeKit checks](docs/coverage.md)
- [Standards mapping (OWASP, CWE)](docs/standards-mapping.md)
- [Pre-deploy checklist](docs/pre-deploy-checklist.md)
- [Release process and verification](docs/release.md)
- [1.0 self-audit report](docs/self-audit.md)
- [Network: proxies, TLS inspection, registry limits, Go modules](docs/network.md)
- [Scanning a preview behind its host's login (such as Vercel)](docs/protected-previews.md)
- [Third-party tools and licenses](THIRD_PARTY.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Disclaimer and authorized use](DISCLAIMER.md)
- [Acceptable use policy](ACCEPTABLE_USE.md)

## License

Apache License 2.0. See [LICENSE](LICENSE). Third-party tools that SiegeKit runs keep their own licenses; see [THIRD_PARTY.md](THIRD_PARTY.md).
