# Contributing

## Process

1. **Design first.** A change to behavior covered by an [ADR](docs/adr/) needs a new or updated ADR before code. Security-relevant changes (target authorization, sandbox, egress, downloads, reports) also update the [threat model](docs/threat-model.md).
2. **Plan, linked to the spec.** Before code, write a build plan from [the template](docs/agents/build-plan.md): settle open questions and assumptions first, then split the work into small tasks, each naming the [definition-of-done](docs/definition-of-done-1.0.md) item it serves. Every pull request and every new ADR names the items it serves, or says `DoD: none` and why.
3. **Branch and pull request.** Work on a branch; open a pull request against `main`. Direct pushes to `main` are blocked.
4. **Tests with the change.** New code comes with unit tests; a new or changed parser comes with golden files; a new plugin comes with a fixture that proves it finds what it claims.
5. **Milestone record.** Every pull request updates the record of its milestone in [docs/milestones](docs/milestones/): what it built, the decisions it records, what was verified and how, and what is still unverified or open.
6. **Review.** All checks green and the maintainer's approval before merge.

## Adding or updating a wrapped tool

- Pin an exact version and the SHA-256 or image digest for every platform.
- Record in the pull request where the checksum came from (upstream checksum file, signature, or your own verified download).
- Confirm the upstream license and update [THIRD_PARTY.md](THIRD_PARTY.md).
- Re-run the parser golden tests against the new version's real output.

## Changing the waiter

The waiter (`internal/waiter`, ADR 0067) runs inside every tool container, so SiegeKit embeds it as static Linux programs in `internal/waiterbin/bin`. After changing `internal/waiter` or `cmd/siegekit-waiter`, rebuild them with the Go release CI uses and commit the result:

```
GOTOOLCHAIN=go1.27.4 go generate ./internal/waiterbin
```

Every CI job builds them again from source and fails if a byte differs (`TestEmbeddedMatchesSource`). When CI moves to another Go release, update `waiterbin.GoVersion` and rebuild.

## Commits

- Small, focused commits with a clear message.
- Every commit carries a `Signed-off-by:` line (`git commit -s`), certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change or otherwise have the right to submit it under the project's license. The "DCO sign-off" check (`.github/workflows/dco.yml`) enforces this on every pull request.
- Sign your commits (SSH or GPG) once branch protection requires it.

## Features the project will not accept

Mass scanning, denial-of-service, detection evasion, post-exploitation and live password guessing. See the [acceptable use policy](ACCEPTABLE_USE.md) and the [threat model](docs/threat-model.md).

## Code of conduct

Everyone in project spaces follows the [Code of Conduct](CODE_OF_CONDUCT.md).
