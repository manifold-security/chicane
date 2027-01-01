# Contributing to chicane

Good first pull requests:

- A decoy pack in one YAML file ([`policies/packs/README.md`](policies/packs/README.md))
- A new check in `chicane audit-stealth` for signs that give a decoy away (`processor/stealth_audit.go`, `processor/stealth_audit_live.go`)
- A new fake company for `chicane honeypot` (`guardapp/starter_policy.go`)
- Envoy and ingress improvements, faster request handling, or a regression test for an agent attack

## Design principles

1. Keep the request path safe. Every inline stage in `processor/` must be deterministic, use bounded memory and fit well inside Envoy's `<5 ms` p99 budget. Never call the network or an LLM while handling a request.
2. Don't catch real users. Put decoys only on paths that real users and crawlers never visit. When a protected-write check can't parse a request, it must let the request through instead of breaking a production form or API.
3. Chicane must start without other services. Valkey or Redis (`REDIS_ADDR`) and scoring webhooks (`EVALUATOR_PROVIDER=webhook`) stay optional. A single `chicane serve` or `chicane proxy` has to run on its own.
4. Write policies as data. New traps and route rules go in YAML (`policies/`) where possible, validated against `policies/schema.json` and `policies/pack.schema.json`.

## Local checks

Run these before opening a pull request (CI enforces all of them):

```sh
task test               # go test -race ./...
task lint               # go vet + golangci-lint (default + integration tags) + helm lint + ruff
task helm:validate      # helm lint + multi-mode startup smoke tests on charts/chicane
task python:lint        # ruff + local lab runner unit tests
task vulncheck          # govulncheck ./...
task validate-policies  # validate all YAML policies + JSON schemas
```

If your change touches Redis/Valkey mirroring or the Envoy `ext_proc` wire format, also run:

```sh
task test:integration
```

## Commits and DCO

Use Conventional Commits (`feat:`, `fix:`, `perf:`, `docs:`, `test:`, `chore:`), one logical change per commit.

`chicane` is licensed under Apache-2.0. Under section 5 of the [LICENSE](LICENSE), any contribution you submit for inclusion is licensed under the same terms. Each commit must carry a [Developer Certificate of Origin 1.1](https://developercertificate.org/) sign-off (`git commit -s`).

## Code of conduct

Everyone who takes part in this project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
