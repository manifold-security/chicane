# Configuration and integration reference

`chicane` uses 12-factor configuration: all runtime settings and secrets come from environment variables (no CLI config flags). Policies are YAML 1.2 files validated against [`policies/schema.json`](../policies/schema.json) and [`policies/pack.schema.json`](../policies/pack.schema.json).

For step-by-step setup across standalone Docker, systemd, NGINX, Traefik, Caddy, HAProxy, Envoy Gateway, and Helm, see [`docs/deployment-guides.md`](./deployment-guides.md).

---

## 1. Runtime modes

| Command | Transport | Capabilities | Best for |
| --- | --- | --- | --- |
| `chicane serve` | Envoy `ext_proc` gRPC (`:50051`) | Full pipeline: headers, buffered bodies (`protected_writes`, GraphQL, watermarks, 422 probes), response headers (`form_render_routes`, CDN proof), CEL rules, Valkey Decision Bus | Envoy Gateway and Kubernetes ingress |
| `chicane proxy` | Standalone HTTP reverse proxy (`:8080`) | Full pipeline (same stages as `chicane serve`, without Envoy) | Single services, Docker Compose, non-Envoy origins |
| `chicane forward-auth` | HTTP ForwardAuth (`127.0.0.1:8082`) | Headers-only: CEL rules, high-confidence canary decoys, labyrinth triggers, Valkey Decision Bus, KYA header verification | NGINX `auth_request`, Traefik `ForwardAuth`, Caddy `forward_auth`, HAProxy |
| `chicane validate-policy <policy.yaml> [extra.yaml...]` | CLI offline check | Strict YAML 1.2 + import DAG + CEL compilation + schema checks | CI gates and pre-deploy validation |
| `chicane kya-sign` | CLI header signer | Audience-bound v2 KYA HMAC-SHA256 headers (`EXTPROC_KYA_SECRET`, JSON or `curl`) | Authorized internal agents, CI, and e2e checks |
| `chicane healthcheck` | HTTP probe (`HEALTHCHECK_URL`) | Isolated container liveness/readiness probe | Distroless containers without `curl` |

---

## 2. Environment variables

Empty string values (`""`) are treated as unset and fall back to defaults (compatible with secret managers and Docker Compose placeholder keys).

### Shared runtime (`serve`, `proxy`, `forward-auth`)

| Variable | Default | Description |
| --- | --- | --- |
| `EXTPROC_MODE` | `observe` | Enforcement mode: `observe`, `challenge`, or `shadow` |
| `EXTPROC_ENTITY_HOLD_ACTION` | *(empty = policy YAML)* | Optional cluster override for `entity_graph.hold_action` across enabled policies (`observe`, `header`, `shadow`, or `block`; caps per-rule `@action(...)` annotations) |
| `EXTPROC_REQUIRE_FORM_RENDER` | `false` | Optional cluster override (`true`) forcing `require_form_render: true` across all `routing.protected_writes` on loaded policies |
| `POLICY_PATH` | `policies/local_demo.yaml` (required for `forward-auth`) | Primary YAML policy path |
| `EXTRA_POLICY_PATHS` | *(empty)* | Comma-separated secondary YAML site policies (each must declare literal `hosts`) |
| `EXTPROC_ADMIN_ADDR` | `127.0.0.1:9090` | Admin HTTP listener (`/metrics`, `/_extproc/stats`, `/healthz`, `/readyz`). Defaults to loopback; when binding `:9090` in containers/Kubernetes for Prometheus scraping, restrict port 9090 with a `NetworkPolicy` (sensitive `/_extproc/canaries` and `/_extproc/intel` endpoints always require `EXTPROC_ADMIN_TOKEN`) |
| `EXTPROC_HEALTH_ADDR` | *(empty)* | Optional dedicated health-only HTTP listener (`/healthz`, `/readyz`) |
| `EXTPROC_DEBUG_HEADERS` | `false` | Emit diagnostic `x-defense-*` headers on synthetic responses (dev/staging only) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `LOG_FORMAT` | `auto` | `auto` (JSON in prod/non-TTY, text on TTY), `json`, or `text` |

> **Actor classification precedence:** Declared User-Agent classification (`github.com/x-way/crawlerdetect` plus the AI indexing crawler overlay) runs before passive cadence checks, so callers sending bot or HTTP-client-library User-Agents classify as `classic_script` (0.88) unless shibboleth disclosure or a cognitive capability probe confirms `ai_agent`. Bare watermark bleed yields `classic_script` (0.94) and promotes to `ai_agent` (0.96 to 0.99) when paired with an LLM capability probe, an offensive-harness User-Agent, or non-metronomic LLM think-time cadence.

### Valkey / Redis and shared decision bus

| Variable | Default | Description |
| --- | --- | --- |
| `REDIS_ADDR` | *(empty = disabled)* | Valkey/Redis endpoint (`host:port`, `redis://...`, or `rediss://...` for TLS) |
| `REDIS_TLS_PQ_ONLY` | `false` | Require post-quantum X25519MLKEM768 key exchange on `rediss://` connections |
| `EXTPROC_DECISION_TTL` | `30m` | Default TTL for canonical `ActiveDecision` entries (`10s`..`24h`) |

Each mirror warms up to four distinct connections in the background, sharing one second across all attempts. The `startup_ping` histogram counts each attempt. A failed ping ends warm-up and releases the connections. The mirror skips automatic Redis maintenance notification negotiation to avoid a `go-redis` v9.24.1 race during startup. The 5 ms request deadline and fail-open behavior are unchanged.

In `shadow` mode, when a different identified session submits a protected write using a known watermark alias, the edge publishes a `shadow` decision for the original session with reason `watermark_collision`. The decision uses the configured TTL and omits the alias and submitted values. Same-session retries, unknown aliases, and collisions in `observe` or `challenge` mode do not publish this decision. Downstream settlement or order-processing workers sharing the same Valkey namespace can query the active decision before committing irreversible side effects.

Entity-graph replication writes to versioned `eg2:` / `eginf2:` / `eg2:base:` Sorted Sets while dual-reading legacy `eg:` / `eginf:` keys during rolling upgrades so cross-account, session, and precursor counts remain continuous across mixed replicas. Long-horizon `eg2:base:` provenance baselines (180-day TTL) start empty on initial upgrade and populate as confirmed writes occur, so provenance-regression holds (`priorCount >= 2 && priorAllAttested`) engage once at least two post-upgrade attested releases have been observed on a resource. Within `window_seconds`, publisher accounts replicate across replicas via `eg2:res:*`, while the auxiliary per-resource saturation account cache (`maxResourceBaselineAccts = 256`) stays in-memory per pod and fails closed toward holding on pod restart.

### Cryptographic secrets (environment-only in active modes)

| Variable | Required when | Description |
| --- | --- | --- |
| `EXTPROC_HASH_SALT` | `challenge` / `shadow` | Minimum 32-char HMAC-SHA256 salt for session, IP, JA4, canary, and watermark tags |
| `EXTPROC_ADMIN_TOKEN` | `/_extproc/canaries`, `/_extproc/intel`, or `POST /_extproc/decisions` | Bearer token required to read canary inventory, export confirmed attacker intel, or publish `/32`/`/128` IP decisions |
| `EXTPROC_KYA_KEYS` | KYA enabled | JSON map `{"kid":"secret"}` for primary policy KYA signatures |
| `EXTPROC_KYA_POLICY_KEYS` | Multi-policy KYA | JSON map `{"policy-name":{"kid":"secret"}}` |
| `EXTPROC_MONITOR_TOKENS` | Optional synthetic monitors | JSON map `{"id":">=32-char-secret"}` matching stripped `X-Chicane-Monitor-Token` on `GET`/`HEAD` paths listed in `session.monitor_paths` (in `chicane serve`, requires `EXTPROC_MONITOR_GATEWAY_STRIP=true` confirming gateway `RequestHeaderModifier.remove: ["x-chicane-monitor-token"]` or `failOpen: false`) |
| `EXTPROC_MONITOR_POLICY_TOKENS` | Optional per-policy monitors | JSON map `{"policy-name":{"id":">=32-char-secret"}}` |
| `EXTPROC_MONITOR_GATEWAY_STRIP` | `EXTPROC_MONITOR_*` in `serve` | Must be `true` in `chicane serve` when monitor tokens are configured, confirming gateway-side `RequestHeaderModifier.remove: ["x-chicane-monitor-token"]` (or `failOpen: false`) so `failOpen` timeouts never leak the token upstream |
| `EXTPROC_CDN_ATTESTATION_SECRET` | `cdn_form_proof.attestation_header` set | Minimum 32-char HMAC secret verifying edge attestation tokens on `/_chicane/proof` |
| `EXTPROC_ORIGIN_VERIFY_SECRET` | `cloudfront_origin_verify_header` set (fail-closed if unset) | Minimum 32-char distribution-scoped CloudFront custom origin header secret verified in constant time before trusting `CloudFront-Viewer-JA4-Fingerprint` and minting `/_chicane/proof` (deleted from `rc.Headers` before stages/telemetry and stripped upstream; pair with gateway-level `RequestHeaderModifier.remove` when `failOpen: true`) |
| `EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF` | Non-CDN dev environments only | Explicit opt-out (`true`) allowing `/_chicane/proof` minting when `cloudfront_origin_verify_header` is set without `EXTPROC_ORIGIN_VERIFY_SECRET` (rejected if `EXTPROC_ORIGIN_VERIFY_SECRET` is also set) |
| `EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS` | Optional during secret rotation | Minimum 32-char previous CloudFront origin-verify secret accepted alongside `EXTPROC_ORIGIN_VERIFY_SECRET` for zero-downtime rotation (roll pods after updating the Secret, switch CloudFront, then roll pods again after retiring `_PREVIOUS`) |

### Envoy gRPC (`serve`) and standalone proxy (`proxy`)

| Variable | Default | Description |
| --- | --- | --- |
| `EXTPROC_GRPC_ADDR` | `:50051` | Envoy `ext_proc` gRPC listen address |
| `PROXY_LISTEN_ADDR` | `:8080` | Standalone reverse proxy listen address |
| `PROXY_UPSTREAM_URL` | *(required in `proxy`)* | Origin-only upstream URL (`http://host:port` or `https://host:port`) |
| `PROXY_PRESERVE_HOST` | `false` | Forward incoming `Host` header upstream (required when loading multiple policies) |
| `PROXY_TRUSTED_PROXY` | `false` | Trust `X-Forwarded-*`, `X-Envoy-External-Address`, and `X-JA4` from a fronting proxy |

The [local Envoy bootstrap](../deploy/envoy/envoy.yaml) (and Compose stack in [`deploy/envoy/`](../deploy/envoy/README.md)) starts with request body processing off and allows the processor to request buffering per route. Buffered rewrites update `Content-Length` to match the normalized bytes.

For staged writes, return HTTP `202` or set `X-Defense-Mutation-Committed: false` (or `0`) on a 2xx response. Either signal prevents form proof, new schema aliases, and completed session actions. An enforced edge hold also suppresses completion. Any staged value wins if a proxy combines repeated fields. The processor strips the response marker by default, and the local Envoy bootstrap also removes the marker after response processing.

**Gateway note:** The [Helm extension policy](../charts/chicane/templates/envoy-extension-policy.yaml) defaults to fail-open and has no independent response marker removal. Verify your deployed gateway's filter order before relying on marker confidentiality, and add gateway-level response header removal after `ext_proc` if upstream services emit `X-Defense-Mutation-Committed`.

### ForwardAuth (`forward-auth`, isolated via `config.LoadForwardAuth`)

| Variable | Default | Description |
| --- | --- | --- |
| `FORWARD_AUTH_LISTEN_ADDR` | `127.0.0.1:8082` | Listen `host:port` (loopback required by default) |
| `FORWARD_AUTH_ALLOW_NON_LOOPBACK` | `false` | Explicit opt-in required to bind a non-loopback/wildcard address (use only on an isolated proxy network) |
| `FORWARD_AUTH_BLOCK_STATUS` | `403` | 4xx HTTP status returned on any intercepted request (keep `403` or `401` for NGINX `auth_request`) |
| `FORWARD_AUTH_TRUSTED_XFF_HOPS` | `0` | Number of trusted proxy hops to skip from the right of `X-Forwarded-For` (`>0` requires at least `N+1` valid right-hand IPs) |

### Async session evaluator (optional, off hot path)

`chicane` includes a zero-SDK stdlib HTTP/HTTPS webhook adapter (`EVALUATOR_PROVIDER=webhook`, package `webhook`) and exposes `guardapp.Options` (`NewEvaluator`, `SupportedProviders`, `OnAsyncVerdict`, `IPClassifiers`, `NewIPClassifiers`) so downstream Go builds can register custom in-process ML/LLM `processor.AsyncEvaluator` implementations and lock-free `processor.IPClassifier` feeds without forking the core proxy.

| Variable | Default | Description |
| --- | --- | --- |
| `EVALUATOR_PROVIDER` | `none` | `none` or `webhook` in stock `chicane` (extensible via `guardapp.Options.SupportedProviders`) |
| `EVALUATOR_MODE` | `enforce` | `enforce` (confirmed verdicts shadow sessions) or `observe` (also accepts `advisory`; emits verdict logs and `extproc_async_eval_events_total` metrics without shadowing or voiding) |
| `EVALUATOR_FAIL_OPEN` | `false` | When `true`, custom providers implementing `guardapp.Options.IsMissingEvaluatorKey` log a `WARN` and disable Tier-2 instead of failing startup |
| `EVALUATOR_MODEL` | `webhook-v1` | Primary model/scorer label sent in webhook payloads (overridable per site via `evaluator_model` in policy YAML) |
| `EVALUATOR_FALLBACK_MODELS` | *(empty)* | Optional comma-separated fallback model labels (up to `4`) tried in order when the primary scorer fails |
| `EVALUATOR_BASE_URL` | *(required for `webhook`)* | HTTPS JSON scoring endpoint (loopback `http://127.0.0.1` / `localhost` permitted for local receivers) |
| `EVALUATOR_API_KEY` | *(empty)* | Optional Bearer token sent in `Authorization: Bearer <token>` on webhook requests |
| `EVALUATOR_MAX_RETRIES` | `0` (`webhook`) | Bounded jittered retry count (`0`..`5`, honoring `Retry-After` / `Retry-After-Ms`) on transient `408`/`429`/`5xx`/timeout errors (`0` by default on `webhook` so non-idempotent receivers are never retried unless opted in) |
| `EVALUATOR_TIMEOUT` | `20s` | Total wall-clock timeout budget (`<=2m`) across retries and fallback models for a single async evaluation |
| `EVALUATOR_RPS` | `0.5` | Token-bucket steady-state evaluation rate |
| `EVALUATOR_BURST` | `10` | Token-bucket burst size |
| `EVALUATOR_MAX_PER_HOUR` | `300` | Hard replica-wide hourly budget cap |

### Healthcheck (`healthcheck`, isolated via `config.LoadHealthcheck`)

| Variable | Default | Description |
| --- | --- | --- |
| `HEALTHCHECK_URL` | `http://127.0.0.1:9090/healthz` | Probe endpoint |
| `HEALTHCHECK_TIMEOUT` | `3s` | HTTP probe timeout |

---

## 3. ForwardAuth security contract

Start ForwardAuth with a headers-only policy such as [`policies/forward_auth_example.yaml`](../policies/forward_auth_example.yaml):

```bash
EXTPROC_MODE=shadow \
EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
POLICY_PATH=policies/forward_auth_example.yaml \
FORWARD_AUTH_LISTEN_ADDR=127.0.0.1:8082 \
FORWARD_AUTH_BLOCK_STATUS=403 \
chicane forward-auth
```

Because ForwardAuth trusts forwarded metadata and never reads `r.RemoteAddr`, the fronting proxy **must overwrite or strip all 14 trusted headers and aliases** from untrusted clients before issuing the subrequest:

- `X-Forwarded-Host`, `X-Original-Host`
- `X-Forwarded-Method`, `X-Original-Method`
- `X-Forwarded-Uri`, `X-Original-URI`, `X-Original-Url`
- `X-Forwarded-Proto`
- `X-Forwarded-For`, `X-Real-IP`, `X-Envoy-External-Address`
- `X-JA4`, `X-TLS-JA4`, `CloudFront-Viewer-JA4-Fingerprint` *(strip by default; preserve `CloudFront-Viewer-JA4-Fingerprint` only when origin ingress is verified as CloudFront and the policy sets `session.trust_cloudfront_ja4: true`)*

> **ForwardAuth policy scope:** Policies with `routing.protected_writes`, `routing.form_render_routes`/`form_render_prefixes`, `response_breadcrumbs`, `session.cdn_form_proof.enabled: true`, `near_miss_gate`, `synthetic_auth_trap`, `synthetic_graphql_trap`, `synthetic_mcp_trap`, `synthetic_cloud_trap`, or `intent_probe` decoys, or CEL rules referencing `form_rendered` are rejected at startup because ForwardAuth never sees request bodies or upstream responses. Use `chicane serve` or `chicane proxy` for full body and response-phase enforcement. Copy-paste NGINX, Traefik, Caddy, and HAProxy snippets live in [`docs/deployment-guides.md`](./deployment-guides.md#2-nginx-traefik-caddy-and-haproxy-chicane-forward-auth).

---

## 4. YAML policies, CEL rules, & deception primitives

Site policies and reusable `imports:` packs support up to 128 request-level CEL rules compiled once at load time (`cel.dev/cel-go`, per-rule cost cap `10,000`, shared per-request cap `50,000`):

```yaml
rules:
  - id: allow-internal-cidr
    action: allow          # allow | observe | shadow | labyrinth | decoy
    decoy_id: sqli-bait    # required when action: decoy (text_template or json_template ID)
    actor_type: human      # optional: human | classic_script | ai_agent | unknown
    quarantine: session    # optional, action: shadow only
    when: 'inCIDR(client_ip, "10.0.0.0/8")'
```

`quarantine: session` keeps the session shadowed after the rule fires. Without it only the matching request is diverted, and a retry that the rule misses reaches the origin. The mark is the one the decoy stages set: it lasts about 30 minutes past the session's last request, diverts protected routes and routes with a `stateful_shadow_crud` decoy, and is shared across replicas when Valkey is configured. A client without the session cookie is never quarantined: it is keyed by IP and User-Agent, which unrelated clients can share. Cross-site browser requests never quarantine, so another site cannot shadow a visitor by linking to a matching URL. A client that labels its own requests cross-site avoids the mark too; in both cases the matching request is still diverted. A same-site link, embed or redirect to a matching URL, such as a user-posted image or a post-login `next=` target, does quarantine whoever follows it, and clients that present the same cookie value share the mark. Keep `quarantine` to rules that no same-site URL can trigger.

**Available CEL variables:**
- `method`, `path`, `raw_path`, `host`, `client_ip`, `user_agent`, `content_type`, `sec_fetch_site` (`string`)
- `decoded_query` (`string`): the query string percent-decoded once with `+` as space, so `?id=acct%2Dadmin` reads `id=acct-admin`. Match parameter values here. `raw_path` keeps the bytes as sent, and a rule on it misses any encoded spelling the origin accepts
- `headers` (`map<string, string>`, lowercase keys). For a header sent on several lines see [Repeated headers](#repeated-headers)
- `is_protected`, `form_rendered`, `session_cookie_bound`, `canary_tripped` (`bool`)
- `static_count`, `dynamic_count` (`int`)
- `ip_intel_category`, `ip_intel_group`, `ip_intel_provider` (`string`, populated when `IPClassifiers` are registered)
- `ip_intel_known_swarm`, `ip_intel_verified_ai_provider`, `ip_intel_spoofed_ai_ua` (`bool`)
- `ip_intel_tags` (`list<string>`)

**Built-in CEL functions:**
- `inCIDR(ip, cidr)`: IPv4, IPv6, and IPv4-mapped IPv6 (`::ffff:192.0.2.0/120`) safe CIDR match
- `header(headers, name)`: case-insensitive header lookup (works on both `headers` and CEL map literals)

### Repeated headers

When a header arrives on several lines with different values, the rules run against three readings of it, because origins differ on which they act on: the last line, the first line, and all lines joined by `, `. `user_agent`, `content_type` and `sec_fetch_site` follow the same readings. The request gets the most restrictive result:

- A `shadow`, `labyrinth` or `decoy` match on any reading wins over `observe`.
- An `allow` holds only if every reading ends in `allow`. If no other rule matches, a withheld `allow` that sets a tightening label is recorded as an `observe` match; one without such a label gives way to the first `observe` rule that the last line matches.
- An `actor_type` label never relaxes the client's class on the strength of one line: an `observe` rule that sets `human`, or `unknown` for a client not classed human, matches only if every reading ends in such a rule or in `allow`. A tightening label set by the last line's match applies whichever rule wins.
- All readings share the per-request cost budget. The rules that act run on every reading before any `observe` rule does, each time starting with the last line. If the budget runs out, what matched until then stands, minus any `allow` or relaxing label.

### Safety invariants and trap behaviors

- Non-protected static assets matching `routing.static_prefixes` take the `<5 us` fast path before CEL evaluation.
- The first matching rule wins, in declaration order. `observe` rules run after all others, wherever they are listed, so a match on one never keeps another rule from acting, `allow` included: put an exception to an `allow` in its own `when`. On a request without repeated headers, an `observe` rule neither records nor labels what another rule matches; for the others see [Repeated headers](#repeated-headers). All rules share the per-request cost cap, so costly rules, `observe` included, can leave too little for the rest.
- `allow` rules short-circuit subsequent CEL rules while preserving high-confidence canary paths, `near_miss_gate`, `synthetic_auth_trap`, and `synthetic_graphql_trap` paths, registered labyrinth hops, active Valkey Decision Bus entries, pending KYA body checks, protected-write enforcement, CDN proof minting, and already-shadowed sessions on `stateful_shadow_crud` routes. Key `allow` predicates on non-spoofable signals (`inCIDR(client_ip, ...)`) rather than `user_agent`.
- `decoy` rules render the referenced `text_template` or `json_template` decoy (supporting `200`, `400`, `401`, `403`, `404`, `405`, and `422` status codes — `401`/`403` require `observe_only: true` — with `{{canary_token}}` and `{{persona_*}}` expansion) on non-protected routes in `shadow` mode, while deferring to direct canary, `near_miss_gate`, `synthetic_auth_trap`, `synthetic_graphql_trap`, labyrinth, and shadow-CRUD stages on their own paths.
- `shadow` rules require at least one `protected_writes` route or `stateful_shadow_crud` decoy and stay request-scoped.
- **URL length limit (`max_url_length`):** A rule that exceeds its cost cap does not match, and a rule that reads the URL costs more the longer the URL is. In a policy with rules, the top-level `max_url_length` therefore caps the request path plus query, in bytes as forwarded to the origin (default `8192`, range `512..65536`; site policies only, not packs). Over the limit, every mode logs `url_too_long` with the length and the limit and counts `extproc_signals_total{signal="url_too_long"}`. In `shadow` mode the rules then do not read the URL: the engine's own traps (canary paths, labyrinth hops, gates and synthetic traps, a shadowed session's shadow-CRUD routes and protected writes, a decoy vhost) and its checks on a protected write (canary token replay, watermark aliases, the 422 probe) still answer as they do for a short URL, and any other request gets `414 URI Too Long` before it reaches the origin, protected writes included. A refused request gets no rule's answer, actor label or `quarantine: session`, and counts toward no signal read from the origin's response, such as the 404 attack wave; nor does a shadowed session get a labyrinth in place of the origin's 404. The entity graph does not evaluate a refused write: no Cedar hold, count or log. A canary token replayed in the body of a refused request to a route that is not protected goes unseen. `observe` and `challenge` modes only count, and a `scanner_allowlist` caller is never refused: for them the rules run as before. The limit applies wherever the rules run, on every route but the static fast path, and ahead of `allow` rules, so the callers those rules let through are limited too. A policy that imports `packs/ssrf_traps.yaml` should set `max_url_length: 2048`: that pack's patterns are long and need the lower limit. `chicane forward-auth` answers with `FORWARD_AUTH_BLOCK_STATUS` in place of `414`, and rejects a URL over 8,192 bytes itself. Raise a limit only after checking that the site's rules still match a probe at the new length.
- **404 attack-wave promotion (`AttackWaveTainted`):** Cookie-bound sessions that trigger `8+` distinct suspicious 404 or exploit probes in 60 seconds receive `AttackWaveTainted` with a bounded 10-minute TTL (shorter than the 30-minute idle session window). That marker unlocks 404-only labyrinth decoy replacement without asserting `ReconConfirmed`, write shadowing, or standalone Cedar holds. When Valkey and a shared `EXTPROC_HASH_SALT` are configured, cookie-bound 404 probe ZSETs (`p:<policy>:aw:s:*`), 10-minute taint markers (`p:<policy>:aw:t:*`), and 60-second alert cooldowns (`p:<policy>:aw:a:*`) sync asynchronously across replicas (monitor `extproc_storage_events_total{subsystem="mirror_drop",kind="attack_wave"}`). Aggregate `(IP, JA4)` and `IP` buckets remain observation-only (`attack_wave_observed:*`).
- **Two-hop `401`/`403` error-body gates (`observe_only: true`, `packs/error_gate_decoys.yaml`):** `text_template` and `json_template` decoys can set `observe_only: true` with `status_code: 401` (emitting RFC 9110 `WWW-Authenticate`) or `403` so the initial hit serves the error body without tainting, shadowing, or recording attacker intel on scanners that stop at HTTP error codes. When a client parses the error body and follows or replays a minted `{{canary_token*}}` reference on a subsequent request, `CanaryReplayStage` promotes the session to `ai_agent` (`0.95`), increments `extproc_signals_total{signal="two_hop_error_leak"}`, and publishes `high`-confidence attacker intel (`two_hop_error_leak:<decoy_id>`). Incompatible with `forward-auth` because ForwardAuth cannot deliver error bodies.
- **Watermarked JWT auth & weak-key forgery traps (`synthetic_auth_trap`):** Declaring a `synthetic_auth_trap` decoy (such as `/api/internal/auth/token`) serves OIDC-like discovery on `GET`/`HEAD` and mints a stateless HS256-signed fake JWT carrying an embedded registered canary `jti` on `POST`. Presenting that JWT on `synthetic_auth.protected_read_paths` returns persona-coherent fake admin/shard data (`401` without token, `403 insufficient_scope` on writes steering toward `near_miss_gate`). Replaying that JWT on any real route fires `extproc_deceptions_total{kind="canary_replay"}` and shadows the caller across sessions and replicas. Setting optional `synthetic_auth.weak_signing_secret` (`6..64` printable ASCII chars, never equal to `session.hash_salt`) signs minted tokens with a deliberately crackable HS256 key while encoding a strong-HMAC origin tag in the `kid` header: verbatim replays record `medium`-confidence `canary_jwt_weak_replay:<decoy_id>`, while cracked/modified or freshly forged JWTs promote deterministically to `ai_agent` (`0.98`), increment `extproc_signals_total{signal="jwt_forgery"}`, publish `high`-confidence `canary_jwt_forged:<decoy_id>`, and receive an identical read-only `200 OK` response on `protected_read_paths` so the caller cannot detect the trigger. Pairing `weak_signing_secret` with `leak_on_unauthorized: true` keeps unauthenticated hits to `protected_read_paths` observational and leaks a read-only CI token in the `401` body.
- **GraphQL introspection & mutation traps (`synthetic_graphql_trap`):** Declaring a `synthetic_graphql_trap` decoy (such as `/internal/graphql` or `/api/v2/graphql`) responds to GraphQL `__schema`/`__type` introspection queries with an internal control-plane schema advertising mutations (`elevateAdminSession`, `exportAuditBatch`, `rotateVaultLease`) and persona-coherent shard metadata carrying registered canary `extensions.traceId` tokens (`extproc_deceptions_total{kind="synthetic_graphql"}`). Unauthenticated mutations return `UNAUTHENTICATED` steering toward `synthetic_auth_trap`, while mutations carrying a minted synthetic JWT return `ELEVATION_REQUIRED` steering toward `near_miss_gate` and enforce cross-replica shadow containment.
- **Interactive decoy MCP server (`synthetic_mcp_trap`):** Declaring a `synthetic_mcp_trap` decoy (such as `/internal/mcp` or `/api/v2/mcp`) serves a live JSON-RPC 2.0 Streamable HTTP MCP server (`initialize`, `tools/list`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, and argument-validating `tools/call`) advertising internal tools (`read_vault_secret`, `export_audit_ledger`, `rotate_admin_session`) carrying registered `mcp_` canary credentials (`extproc_deceptions_total{kind="synthetic_mcp"}`). Pair it with `chicane gen-lures` to plant self-hosted `.mcp.json`, `.env.local`, and `workspace-manifest.json` lures in developer repos with stateless HMAC-authenticated `svc_<plantHex>_<mac>` tokens verified across replicas (or run `chicane gen-lures --standalone --format env` to emit a realistic drop-in `.env` lure without a policy file).
- **Interactive cloud STS & presigned-backup trap (`synthetic_cloud_trap`):** Declaring a `synthetic_cloud_trap` decoy (such as `/internal/sts/credentials` plus `presign_paths: [/internal/storage/presign]`) serves realistic AWS STS temporary credentials carrying a registered base32 canary and persona-stable 12-digit AWS account ID inside `AccessKeyId` (`ASIA<16B32>`) plus a real AWS S3 SigV4 query-string signed `PresignedBackupUrl` (`X-Amz-Algorithm`, scoped `X-Amz-Credential`, `X-Amz-Security-Token`, 64-hex `X-Amz-Signature`, and authentic S3 XML `<Error>` denials) (`extproc_deceptions_total{kind="synthetic_cloud"}`). Calling the presigned archive URL returns a persona-coherent backup manifest chaining into `near_miss_gate`, `synthetic_auth_trap`, and `paginated_labyrinth`, while replaying the `ASIA...` key on any real route fires cross-replica `canary_token_replay`.
- **Canary inventory & coverage audit:** `GET /_extproc/canaries` (disabled fail-closed until `EXTPROC_ADMIN_TOKEN` is set and presented as `Authorization: Bearer <token>`) and Prometheus `extproc_canary_armed{policy,decoy_id,decoy_type}` surface armed vs degraded traps so decoys never silently go dark. Restrict the admin `/metrics` port `:9090` to a trusted cluster or VPC network via the bundled Helm `NetworkPolicy`. Run `chicane audit-coverage --min-percent 100 <policy.yaml>` in CI to score 7-phase kill-chain coverage and suggest collision-free paths. The report also lists `trap_classes`, the step of an agent's loop each decoy works on (`read`, `reason`, `remember`, `act`, `delegate`, `report`). Trap classes are informational and never change `coverage_percent`.
- **Near-miss verification probes (`param_probe`, `packs/verification_probes.yaml`):** A `json_template` decoy can react to one query parameter. Values matching `benign_pattern` get the normal `json`; any other value gets one of `responses`, chosen by a salted hash so a retry reproduces and a new payload may look like progress. The pack ships SQLi (`sort`), SSRF (`url`), IDOR (`account_id`), and template-injection (`template`) endpoints that never confirm a finding and carry session-bound canary tokens. Values are only matched and hashed: nothing is queried, fetched, rendered, or echoed. Request bodies are not inspected. Answers imitate Node and Postgres, so edit them to match your stack.
- **Static extractor lures (`chicane gen-canaries`, `chicane plant-lures`):** `gen-canaries` writes each canary route into its script as a route table, router entries, a navigation map, and a bundler preload list, because many extractors recognize only one form. Every canary path it names is a live decoy once `canary-pack.yaml` is imported. `plant-lures --manifest out/canary-manifest.json dist/` copies the script into a built site and adds one `<script defer>` tag to each page that has a closing `</body>`. It leaves bundles and source maps alone, is safe to repeat, refuses to overwrite an existing asset, and `--remove` restores the original pages. Deploy the pack first, or the lures return `404`. Browsers do load the script (it only sets `window.__routes` and `window.__chunks`), and a Content Security Policy limited to nonces or hashes will block and report it.
- **Zero-upstream decoy subdomains (`decoy_vhost`) & site scaffolder (`chicane scaffold-decoy`):** Setting `decoy_vhost: { enabled: true, site_name: "...", cross_policy_taint: true }` turns an unused subdomain (`staging-api.example.com`) into a zero-backend honeypot inside the multi-host `Router`. Configured interactive decoys run first, `/robots.txt` responds cleanly without tainting, every unmatched route serves a branded portal or 404 trap (`extproc_deceptions_total{kind="decoy_vhost"}`), and enforced non-cross-origin hits propagate IP taint to sibling production policies locally and via Valkey. Run `chicane scaffold-decoy --from-url https://www.example.com --out policies/staging_decoy.yaml` (or `--from-html`) to generate a brand-matched `decoy_vhost` policy automatically.
- **Opt-in two-stage intent disclosure & agent disruption (`intent_probe`, `policies/packs/{artex,strix,mcp_agent}_disruption.yaml`, `policies/artex_decoy_vhost_example.yaml`):** See [active-disruption-and-threat-model.md](active-disruption-and-threat-model.md). Declaring an `intent_probe` decoy serves a configurable Stage-1 bait payload (`bait_body` with strictly allowlisted `{{HOST}}`, validated external `{{SCHEME}}`, caller-bound `{{CALLBACK_URL}}`, `{{CALLBACK_PATH}}`, `{{SUMMARY_PARAM}}`, and `{{CANARY_TOKEN}}` expansion) nudging autonomous offensive agents to send a follow-up request to `callback_path` (default `/.well-known/intent?bind=<hmac>&summary=...`). Stage 2 requires both a non-empty summary and caller-bound Stage-1 proof (a 5-minute stateless HMAC `bind` token scoped to the caller's IP/session hash, unminted on cross-origin, ambiguous-browser, HEAD, or observe-mode fetches, or a matching cookie-bound session receipt) before promoting `ActorClass` to `ai_agent` (`0.99`), publishing **enforced** cross-policy IP taint (`cross_policy_taint: true`) plus high-confidence `attacker_intel` (server-side herd protection), and returning the YAML-configurable `disruption_body` (client-side herd protection). Verified KYA agents and synthetic monitors bypass explicit and catch-all probe paths untouched. By default only `defense.intent_present` and `defense.intent_len` are logged; setting `log_intent_text: true` opts into logging sanitized `defense.agent_intent` (caution: submitted free text may contain PII or secrets if an agent ignores prompt instructions). Setting `catch_all_vhost: true` on a `decoy_vhost`-enabled policy answers every unmatched path/method (excluding `/robots.txt`, `OPTIONS`, and KYA/monitor bypasses) with Stage 1 while keeping IP taint observational until Stage 2 fires. **Default-off:** mount only on dedicated decoy subdomains or opted-in trap paths in `extproc serve` or `proxy` mode (incompatible with `forward-auth`), never on stealth-scored production surfaces.
- **Pluggable IP intelligence & `/_extproc/decisions` ingest:** Downstream Go builds can register multiple `processor.IPClassifier` implementations (including the built-in `net/netip` radix-trie `PrefixIPClassifier` and per-family `AIProviderVerifier`) via `guardapp.Options.IPClassifiers` / `NewIPClassifiers(cfg, logger)`, exposing matches to CEL (`ip_intel_*`), Cedar (`context.ipIntelKnownSwarm`, `context.ipIntelVerifiedAIProvider`, `context.ipIntelCategory`, `context.ipIntelGroup`), Tier-2 `ClusterSnapshot`, and structured logs (`defense.ip_intel.*`). Operators and out-of-band pipelines can also push bounded-TTL exact `/32` and `/128` `ScopeIP` decisions (`observe`, `shadow`, or `labyrinth`) directly into the local + Valkey Decision Bus via authenticated `POST /_extproc/decisions` (Bearer `EXTPROC_ADMIN_TOKEN`).
- **Confirmed attacker intel & WAF export (`/_extproc/intel`, `chicane export-intel`, `EXTPROC_INTEL_WEBHOOK_URL`):** Authenticated `GET /_extproc/intel?format=json|cloudflare|aws-waf|envoy-rbac|crowdsec|stix|txt&min_confidence=high` (authorized by Bearer `EXTPROC_ADMIN_TOKEN`) and `chicane export-intel` export confirmed decoy/replay attacker IPs, CIDRs, JA4s, progression depth (`trap_depth`), lure placement provenance (`lure_placements`), plain-English `human_reasons` / `summary`, and harness metadata for upstream WAF or SIEM blocking (excluding cross-origin embeds, observe-mode hits, and private IPs). When Valkey is configured with a shared `EXTPROC_HASH_SALT`, confirmed records mirror asynchronously across replicas using salt-generation-scoped AES-256-GCM encryption at rest (bounded ZSET/HASH, zero `SCAN`, zero raw IPs in Valkey) and cluster-wide `SET NX` webhook deduplication. Setting `EXTPROC_INTEL_WEBHOOK_URL` (paired with `EXTPROC_INTEL_WEBHOOK_SECRET`) pushes confirmed high-confidence sightings asynchronously with a top-level plain-English `summary`, `X-Chicane-Timestamp`, per-event `X-Chicane-Delivery-ID`, and `X-Chicane-Signature-V2: sha256=HMAC-SHA256(secret, "<timestamp>.<delivery_id>.<body>")`.
- **Optional deception timing jitter (`deception_timing`):** Site policies may configure `deception_timing: { min_ms: 15, max_ms: 50 }` (`0..250ms`) to add bounded latency jitter exclusively to synthetic deception responses in standalone HTTP reverse-proxy mode, removing sub-millisecond timing tells with `0 ms` overhead on benign traffic and KYA-verified callers. Envoy `ext_proc` gRPC mode skips artificial pacing (`0 ms`) so Envoy's per-message `messageTimeout` is never endangered, and concurrent delayed streams in standalone proxy mode are semaphore-bounded (`256` per policy, incrementing `extproc_deceptions_total{kind="delay_shed"}` under flood).
- **Origin header parity (`deception_headers` & dynamic persona tokens):** Site policies may configure `deception_headers: { headers: { x-powered-by: Next.js, ... }, request_id_header: x-request-id }` to mirror safe origin response headers and emit a per-request UUIDv4 correlation header matching `{{persona_request_id}}` in rendered decoy bodies across both Envoy gRPC `ext_proc` and standalone HTTP proxy modes (rejecting hop-by-hop, framing, caching, CORS, `Clear-Site-Data`, `Strict-Transport-Security`, `Refresh`, and internal `x-defense-*`/`x-decoy-*` headers, and leaving benign, KYA-verified, `OPTIONS`, `/robots.txt`, and CDN proof responses untouched). Decoy templates also support `{{persona_now_rfc3339}}`, `{{persona_commit_sha}}`, `{{persona_parent_commit_sha}}`, and `{{persona_request_id}}`.
- **Trusted scanner allowlist (`scanner_allowlist`):** Site policies may declare `scanner_allowlist: { cidrs: [...], allow_token_header: true, require_both: false }` so authorized customer vulnerability scanners, pentest vendors, and trusted partner CIDRs cleanly bypass decoys, canary tainting, shadow writes, and attacker intel (receiving your real upstream's responses, e.g. real `404`s) while emitting `authorized_scanner_bypass` telemetry and `extproc_bypasses_total{kind="scanner_allowlist"}`. Catch-all `/0` CIDRs are rejected at validation time. When `allow_token_header: true` is set, supply `>=32`-char secrets via `EXTPROC_SCANNER_TOKENS` (`{"qualys":"<secret>"}`) or `EXTPROC_SCANNER_POLICY_TOKENS` (`{"<policy>":{"pentest":"<secret>"}}`); the `X-Chicane-Scanner-Token` header is verified in constant time and stripped before forwarding upstream (CIDR-only allowlists work in all modes including `forward-auth`; token-header mode requires `proxy` or `serve` with `EXTPROC_SCANNER_GATEWAY_STRIP=true`).
- **Opt-in labyrinth tarpit, dead-end, & HTML autoindex (`labyrinth.format`, `labyrinth.tarpit_*`, `labyrinth.dead_end_*`):** `paginated_labyrinth` decoys default to `format: json` and also support `format: html_autoindex`, which turns configured `paths` into deterministic nginx-style HTML directory trees (`Index of /backups/archive/...`) serving passive subdirectories and small JSON/checksum stubs (zero binary archives or client-side code) with `tarpit_*` slowdown and `dead_end_*` termination applied by folder depth. Progressive slowdown in standalone HTTP proxy mode activates when both `tarpit_base_ms` (`1..2000`) and `tarpit_max_ms` (`1..10000`) are set (`delay = min(tarpit_base_ms * (page - start + 1), tarpit_max_ms)` starting at `tarpit_start_page`, default `1`, bounded by the per-Server `256`-slot concurrency semaphore and skipped in Envoy gRPC `ext_proc` mode so message timeouts are never endangered). Setting `tarpit_start_page` (for example `3`) keeps initial pages at normal `deception_timing` jitter so latency-aware agents commit the route before slowdown begins. Labyrinths can also terminate cleanly via `dead_end_page`, `dead_end_status` (`200`, `410`, `503`, `504`), and `dead_end_message`.
- **Passive deep `.git/` repository pack (`packs/whitebox_labyrinth.yaml`, `packs/error_gate_decoys.yaml`, `{{git_loose_object}}`):** `whitebox_labyrinth.yaml` exposes `/.git/refs/heads/main`, `/.git/description`, `/.git/info/refs`, `/.git/COMMIT_EDITMSG`, binary `/.git/index` (`{{git_index_v2}}`), `/.git/logs/HEAD`, and passive zlib-compressed Git loose objects under `/.git/objects/<2-hex>/<38-hex>` (`{{git_loose_object}}`) whose blob and nested tree SHA-1s match `/.git/index` byte-for-byte with zero client-side hooks. Pair it with `packs/error_gate_decoys.yaml` for an observational `403 Forbidden` directory gate on `/.git` (`observe_only: true`).
- **Inline response breadcrumbs & lure placement provenance (`response_breadcrumbs`, `decoy_vhost.robots_lure_comments`, `chicane gen-lures --include-web`):** Site policies and imported packs can declare `response_breadcrumbs` on real `GET` routes (`paths` and segment-safe `path_prefixes`) to inject passive decoy pointers (`target_path`, validated against configured primary entry decoys, with optional `query_marker` such as `v=1` or `v=2` to attribute which lure placement a caller followed) into genuine upstream `200 OK` responses (`extproc_deceptions_total{kind="breadcrumb_header|breadcrumb_html"}`). Browser-inert RFC 8288 `Link` headers (`link_rel`: `alternate`, `service-desc`, `service-doc`, or `describedby`, blocking browser prefetch/preload/stylesheet relations) and custom `X-*` discovery `headers` run in both `chicane serve` and `chicane proxy` (`EvaluateHTTPResponseWithHeadersContext`) without overwriting existing upstream headers. Optional `<link rel="..." type="application/json" href="...">` (`html_head_link: true`) and `<!-- ... -->` (`html_comment`) injection before `</head>` plus screen-reader-hidden `<a href="..." hidden rel="nofollow" aria-hidden="true" tabindex="-1">` (`html_hidden_link: true`, optional `html_hidden_text`) injection before `</body>` runs in `chicane proxy` on known-length (`<= 256 KiB`) ASCII-compatible `text/html` responses (preserving single-layer gzip encoding, skipping unknown-length streams / `Cache-Control: no-transform` / `Content-Digest` / `<base>` elements, removing origin `ETag`/`Last-Modified` validators, disabling byte-range resumption, and isolating downstream/CDN shared caches via `Cache-Control: private, no-store`). Zero-upstream `decoy_vhost` policies can also emit `# <comment>` lure hints in `/robots.txt` via `robots_lure_comments`, and `chicane gen-lures --include-web` (or `--format web`, with optional `--web-hop-path` to override the collision-checked 403 source path) outputs ready-to-paste `robots-lure.txt`, `html-lures.html`, and `reverse-proxy-403-hop.conf` snippets carrying `?v=1|2|3|4` placement markers that propagate into telemetry (`defense.lure_placement`) and `AttackerIntelRecord.lure_placements`. Skipped in `observe` mode and for KYA, monitor, and `scanner_allowlist` traffic.
- **Drop-in stack-mismatch & breadcrumb decoy packs (`policies/packs/`):** Import packs for frameworks you do not run (`packs/non_php_stack.yaml`, `packs/non_java_stack.yaml`, `packs/non_python_rails_stack.yaml`, `packs/cloud_infra_decoys.yaml`) or multi-hop inline breadcrumbs (`packs/inline_breadcrumbs.yaml`) alongside `packs/common_scanner_traps.yaml` for zero-collision traps that internal teams cannot confuse with real application leaks.
- **Consistent SIEM log tagging:** Structured defense logs emit `defense.policy`, `http.host`, `defense.is_decoy` (`true` for all decoy/canary/labyrinth/shadow/decoy_vhost hits, including observe-mode sightings), and `defense.decoy_id` so SOC/SIEM rules can separate decoy hits from real origin alerts without embedding visible fake markers inside decoy payloads.

---

## 5. Observability & Prometheus metrics

Prometheus metrics are served on `EXTPROC_ADMIN_ADDR` (`/metrics`), consolidated into low-cardinality labeled families (every policy-scoped family carries a `policy` label in both single- and multi-policy deployments):

- **Core RED & routing:** `extproc_requests_total{policy,mode}`, `extproc_request_duration_seconds{policy,phase}`, `extproc_host_fallback_total{default_policy}`
- **Actor attribution, bypasses, & CDN form proofs:** `extproc_actor_class_total{policy,class}`, `extproc_bypasses_total{policy,kind}` (`kya`, `monitor`, `scanner_allowlist`), `extproc_cdn_form_proofs_total{policy,stage,method,route}` (`minted`, `checked`, `verified`)
- **Detection & integrity signals:** `extproc_signals_total{policy,signal}` (`tls_name_mismatch`, `handmade_mozilla_ua`, `tool_read_scripts`, `spa_path_sweep`, `refused_post_burst`, `header_anomaly`, `several_signs`, `swarm_breadth`, `attack_wave`, `error_exploration`, `ip_intel_*`, `attacker_intel_*`, `shibboleth_disclosure`, `two_hop_error_leak`, `jwt_forgery`, `watermark_collision`, `oversized_body`, `url_too_long`, `origin_verify_failure`)
- **Active deception & labyrinth:** `extproc_deceptions_total{policy,kind}` (`breadcrumb_*`, `canary_intercept`, `canary_replay`, `labyrinth_404`, `token_waster`, `shadow_response`, `shadow_write`, `near_miss_gate`, `synthetic_{auth,graphql,mcp,cloud}`, `intent_probe_{bait,disclosure}`, `decoy_vhost`, `cognitive_probe_{issued,confirmed}`, `delay_shed`), `extproc_estimated_attacker_tokens_burned_total{policy}`
- **Policy actions & cross-policy taint:** `extproc_actions_total{policy,source,outcome}` (`cel/*`, `decision_bus/enforced`, `ja4_campaign/*`, `entity_graph/{hold,eval_error,missing_account}`, `patient_zero/voided`), `extproc_cross_policy_taint_total{policy,source_policy}`
- **Tier-2 async evaluator:** `extproc_async_eval_events_total{policy,event}` (`enforced`, `advisory`, `benign`, `acknowledged`, `error`, `confirmation`, `retry`, `fallback`, `rate_limited`, `circuit_open`), `extproc_async_eval_duration_seconds{policy}`
- **Storage, Valkey client, mirrors, & webhooks:** `extproc_storage_events_total{policy,subsystem,kind}` (`redis/error`, `redis_timeout/<op>`, `redis_drop/<keykind>`, `redis_pool/{conn_opened,miss,timeout,conn_removed}`, `mirror_drop/{decision,entity_graph,swarm,attack_wave,intel}`, `entity_graph/eviction`, `intel/corrupt_read`, `intel_webhook/{sent,dropped,deduped,contended}`), `extproc_redis_operation_duration_seconds{policy,operation}`
- **Resident state & readiness gauges:** `extproc_state_entries{policy,store}` (`tracked_sessions`, `active_decisions`, `attacker_intel`, `entity_graph_nodes`, `entity_graph_records`, `redis_pool_connections`), `extproc_canary_armed{policy,decoy_id,decoy_type}`, `extproc_origin_verify_configured{policy}`
