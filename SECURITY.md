# Security policy

`chicane` handles untrusted HTTP and gRPC traffic. If a crafted request, header, body or policy reference can make it misbehave, report it privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Report a vulnerability** button on this repository's **Security** tab.

Do not open a public issue or pull request for a vulnerability.

Include the `chicane` version (`chicane --version`), the deployment mode (`serve`, `proxy` or `forward-auth`), and the smallest curl or gRPC request and policy YAML that reproduce the problem.

## What happens next

We acknowledge reports within 14 days and agree the disclosure with you. Details stay private until we publish a patched release. The security advisory credits you, unless you ask us not to.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope:

- Crafted HTTP/1.1, HTTP/2 or Envoy `ext_proc` gRPC traffic that causes a panic, a crash, unbounded memory or CPU use, or request smuggling
- Authentication or cryptographic bypasses in KYA v2 request signing, CDN form-proof verification, or ForwardAuth header handling
- SSRF, arbitrary file read/write, or container escape in CLI subcommands (`scaffold-decoy`, `export-intel`, `validate-policy`) or webhook egress
- Cross-session or cross-policy state confusion in memory or Valkey

Out of scope:

- Ways around the heuristic bot and agent scoring, or tuning gaps in sample YAML policies (open a normal issue instead)
- Setups that turn off the documented ingress header stripping, such as exposing `forward-auth` to untrusted networks without stripping forwarded headers
