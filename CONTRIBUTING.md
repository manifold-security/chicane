# Contributing to chicane

Thanks for considering a contribution. Great first PRs include 1-file community decoy packs (`policies/packs/`, see [`policies/packs/README.md`](policies/packs/README.md)), new live or offline giveaway checks in `chicane audit-stealth` (`processor/stealth_audit.go`, `processor/stealth_audit_live.go`), new standalone honeypot personas (`guardapp/starter_policy.go`), Envoy/ingress integration improvements, hot-path latency wins, and regression tests for agentic attack patterns.

## Design principles

1. **Hot-path safety first.** Every inline stage (`processor/`) must stay deterministic, bounded in memory, and well inside Envoy's `<5 ms` p99 budget. Never make synchronous network/LLM calls on the request path.
2. **Zero false positives on real browsers and legitimate callers.** Canary traps must live strictly on paths real users and crawlers never visit, and protected-write gates must fail open on parse ambiguity rather than breaking production forms or APIs.
3. **Zero external dependencies required to boot.** Valkey/Redis (`REDIS_ADDR`) and async scoring webhooks (`EVALUATOR_PROVIDER=webhook`) are strictly optional; single-node `chicane serve` and `chicane proxy` must run self-contained out of the box.
4. **Policies are declarative data.** New traps and route rules belong in YAML (`policies/`) validated against `policies/schema.json` and `policies/pack.schema.json` whenever possible.

## Local checks & gates

Run these before opening a pull request (CI enforces all of them):

```sh
task test               # go test -race ./...
task lint               # go vet + golangci-lint (default + integration tags) + helm lint + ruff
task helm:validate      # helm lint + multi-mode startup smoke tests on charts/chicane
task python:lint        # ruff + local lab runner unit tests
task vulncheck          # govulncheck ./...
task validate-policies  # validate all YAML policies + JSON schemas
```

If your change touches Redis/Valkey mirroring or Envoy `ext_proc` wire framing, also run:

```sh
task test:integration
```

## Commits & DCO

Use Conventional Commits (`feat:`, `fix:`, `perf:`, `docs:`, `test:`, `chore:`), one logical change per commit.

`chicane` is licensed under Apache-2.0. Under section 5 of the [LICENSE](LICENSE), any contribution you submit for inclusion is licensed under the same terms. Each commit must carry a [Developer Certificate of Origin 1.1](https://developercertificate.org/) sign-off (`git commit -s`).

## Code of conduct

Everyone participating in this project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
