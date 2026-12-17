# Security policy

`chicane` sits on the HTTP/gRPC edge in front of untrusted client traffic. If a crafted request, header, body, or policy reference can make it misbehave, report it privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Report a vulnerability** button on this repository's **Security** tab.

Do not open a public issue or pull request for a vulnerability.

Include the `chicane` version (`chicane --version`), deployment mode (`serve`, `proxy`, or `forward-auth`), and a minimal curl/gRPC request + policy YAML that reproduces the problem.

## What happens next

We acknowledge reports within 14 days. Disclosure is coordinated with you: details stay private until a patched release is published, and the security advisory credits you unless you ask otherwise.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope:

- Crafted HTTP/1.1, HTTP/2, or Envoy `ext_proc` gRPC traffic that causes a panic, crash, unbounded memory/CPU exhaustion, or request smuggling
- Authentication or cryptographic bypasses in KYA v2 request signing, CDN form-proof verification, or ForwardAuth header handling
- SSRF, arbitrary file read/write, or container escape in CLI subcommands (`scaffold-decoy`, `export-intel`, `validate-policy`) or webhook egress
- Cross-session or cross-policy state confusion in memory or Valkey

Out of scope:

- Evasion of heuristic bot/agent scoring or tuning gaps in sample YAML policies (open a normal issue instead)
- Misconfigurations that explicitly disable documented ingress header stripping (e.g., exposing `forward-auth` directly to untrusted networks without stripping forwarded headers)
