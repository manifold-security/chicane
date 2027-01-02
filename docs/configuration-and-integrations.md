# Configuration and integration reference

Runtime settings and secrets come from environment variables. `chicane proxy` also takes flags, such as `--upstream` and `--mode`, that override them. Policies are YAML 1.2 files, validated against [`policies/schema.json`](../policies/schema.json) and [`policies/pack.schema.json`](../policies/pack.schema.json).

If you're new to Chicane, [Getting started](getting-started.md) explains a complete policy. For setup steps with Docker, systemd, NGINX, Traefik, Caddy, HAProxy, Envoy Gateway and Helm, see the [deployment guides](./deployment-guides.md).

---

## 1. Runtime modes

| Command | Transport | Capabilities | Best for |
| --- | --- | --- | --- |
| `chicane serve` | Envoy `ext_proc` gRPC (`:50051`) | Full pipeline: headers, buffered bodies (`protected_writes`, GraphQL, watermarks, 422 probes), response headers (`form_render_routes`, CDN proof), CEL rules, Valkey Decision Bus | Envoy Gateway and Kubernetes ingress |
| `chicane proxy` | Standalone HTTP reverse proxy (`:8080`) | Full pipeline (same stages as `chicane serve`, without Envoy) | Single services, Docker Compose, non-Envoy origins |
| `chicane forward-auth` | HTTP ForwardAuth (`127.0.0.1:8082`) | Headers-only: CEL rules, high-confidence canary decoys, labyrinth triggers, Valkey Decision Bus, KYA header verification | NGINX `auth_request`, Traefik `ForwardAuth`, Caddy `forward_auth`, HAProxy |
| `chicane validate-policy <policy.yaml> [extra.yaml...]` | CLI offline check | Strict YAML 1.2 + import DAG + CEL compilation + schema checks | CI gates and pre-deploy validation |
| `chicane scaffold-policy` | CLI policy generator | Reads your routes from an OpenAPI 3.x or Swagger 2.0 file (`--openapi`), a route list (`--routes`) or `--route`, then writes multi-step decoys. It fails if a decoy overlaps one of those routes, and validates its own output | Adding decoys to an API without colliding with real routes |
| `chicane kya-sign` | CLI header signer | Audience-bound v2 KYA HMAC-SHA256 headers (`EXTPROC_KYA_SECRET`, JSON or `curl`) | Authorized internal agents, CI, and e2e checks |
| `chicane healthcheck` | HTTP probe (`HEALTHCHECK_URL`) | Isolated container liveness/readiness probe | Distroless containers without `curl` |

---

## 2. Environment variables

Empty string values (`""`) are treated as unset and fall back to defaults (compatible with secret managers and Docker Compose placeholder keys).

### Shared runtime (`serve`, `proxy`, `forward-auth`)

| Variable | Default | Description |
| --- | --- | --- |
| `EXTPROC_MODE` | `observe` | Enforcement mode: `observe`, `challenge`, `decoy_alert`, `block`, or `shadow` ([compared](deployment-guides.md#modes)) |
| `EXTPROC_ENTITY_HOLD_ACTION` | *(empty = policy YAML)* | Optional cluster override for `entity_graph.hold_action` across enabled policies (`observe`, `header`, `shadow`, or `block`; caps per-rule `@action(...)` annotations) |
| `EXTPROC_REQUIRE_FORM_RENDER` | `false` | Optional cluster override (`true`) forcing `require_form_render: true` across all `routing.protected_writes` on loaded policies |
| `POLICY_PATH` | `policies/local_demo.yaml` (required for `forward-auth`) | Primary YAML policy path |
| `EXTRA_POLICY_PATHS` | *(empty)* | Comma-separated secondary YAML site policies (each must declare literal `hosts`) |
| `EXTPROC_ADMIN_ADDR` | `127.0.0.1:9090` | Admin HTTP listener (`/metrics`, `/_extproc/stats`, `/healthz`, `/readyz`). If you bind `:9090` in a container or Kubernetes for Prometheus, restrict port 9090 with a `NetworkPolicy`. `/_extproc/canaries` and `/_extproc/intel` always require `EXTPROC_ADMIN_TOKEN` |
| `EXTPROC_HEALTH_ADDR` | *(empty)* | Optional dedicated health-only HTTP listener (`/healthz`, `/readyz`) |
| `EXTPROC_DEBUG_HEADERS` | `false` | Emit diagnostic `x-defense-*` headers on synthetic responses (dev/staging only) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `LOG_FORMAT` | `auto` | `auto` (JSON in prod/non-TTY, text on TTY), `json`, or `text` |

> Chicane classifies a caller by its declared User-Agent first (`github.com/x-way/crawlerdetect` plus its own list of AI indexing crawlers), and by its timing second. A bot or HTTP-library User-Agent gives `classic_script` (0.88), unless a shibboleth disclosure or a cognitive capability probe confirms `ai_agent`. A leaked watermark alone gives `classic_script` (0.94). It gives `ai_agent` (0.96 to 0.99) together with an LLM capability probe, an attack tool's User-Agent, or the uneven pauses of an LLM that is thinking.

### Valkey / Redis and shared decision bus

| Variable | Default | Description |
| --- | --- | --- |
| `REDIS_ADDR` | *(empty = disabled)* | Valkey/Redis endpoint (`host:port`, `redis://...`, or `rediss://...` for TLS) |
| `REDIS_TLS_PQ_ONLY` | `false` | Require post-quantum X25519MLKEM768 key exchange on `rediss://` connections |
| `EXTPROC_DECISION_TTL` | `30m` | Default TTL for canonical `ActiveDecision` entries (`10s`..`24h`) |

Each mirror warms up to four distinct connections in the background, sharing one second across all attempts. The `startup_ping` histogram counts each attempt. A failed ping ends warm-up and releases the connections. The mirror skips automatic Redis maintenance notification negotiation to avoid a `go-redis` v9.24.1 race during startup. The 5 ms request deadline and fail-open behavior are unchanged.

In `shadow` and `block` mode, when a different identified session submits a protected write using a known watermark alias, the edge publishes a `shadow` decision for the original session with reason `watermark_collision`. The decision uses the configured TTL and omits the alias and submitted values. Same-session retries, unknown aliases, and collisions in any other mode do not publish this decision. Downstream settlement or order-processing workers sharing the same Valkey namespace can query the active decision before committing irreversible side effects.

Entity-graph data in Valkey uses versioned Sorted Sets (`eg2:`, `eginf2:`, `eg2:base:`). During a rolling upgrade, replicas also read the older `eg:` and `eginf:` keys, so account, session and precursor counts stay continuous.

The `eg2:base:` baselines (180-day TTL) start empty on the first upgrade and fill as confirmed writes happen. Provenance-regression holds (`priorCount >= 2 && priorAllAttested`) therefore start once a resource has had at least two attested releases after the upgrade.

Replicas share the publisher accounts seen within `window_seconds` through `eg2:res:*`. The cache of accounts per resource (`maxResourceBaselineAccts = 256`) stays in each pod's memory. After a pod restarts, Chicane holds a write when it is unsure.

### Cryptographic secrets

| Variable | Required when | Description |
| --- | --- | --- |
| `EXTPROC_HASH_SALT` | Every mode but `observe` | Minimum 32-char HMAC-SHA256 salt for session, IP, JA4, canary, and watermark tags |
| `EXTPROC_ADMIN_TOKEN` | `/_extproc/canaries`, `/_extproc/intel`, `POST /_extproc/decisions`, or the dashboard's buttons | Bearer token required to read canary inventory, export confirmed attacker intel, publish `/32`/`/128` IP decisions, or [stop trapping and allow a visitor](deployment-guides.md#stop-trapping-or-allow-a-visitor) |
| `EXTPROC_KYA_KEYS` | KYA enabled | JSON map `{"kid":"secret"}` for primary policy KYA signatures |
| `EXTPROC_KYA_POLICY_KEYS` | Multi-policy KYA | JSON map `{"policy-name":{"kid":"secret"}}` |
| `EXTPROC_MONITOR_TOKENS` | Optional synthetic monitors | JSON map `{"id":">=32-char-secret"}`. Matches `X-Chicane-Monitor-Token` on `GET`/`HEAD` paths listed in `session.monitor_paths`, and Chicane strips the header. In `chicane serve` this also needs `EXTPROC_MONITOR_GATEWAY_STRIP=true` |
| `EXTPROC_MONITOR_POLICY_TOKENS` | Optional per-policy monitors | JSON map `{"policy-name":{"id":">=32-char-secret"}}` |
| `EXTPROC_MONITOR_GATEWAY_STRIP` | `EXTPROC_MONITOR_*` in `serve` | Set to `true` to confirm that your gateway removes the token (`RequestHeaderModifier.remove: ["x-chicane-monitor-token"]`) or uses `failOpen: false`. Otherwise a `failOpen` timeout could send the token upstream |
| `EXTPROC_CDN_ATTESTATION_SECRET` | `cdn_form_proof.attestation_header` set | Minimum 32-char HMAC secret verifying edge attestation tokens on `/_chicane/proof` |
| `EXTPROC_ORIGIN_VERIFY_SECRET` | `cloudfront_origin_verify_header` set (fail-closed if unset) | Minimum 32-char secret that CloudFront sends in a custom origin header. Chicane checks it in constant time before it trusts `CloudFront-Viewer-JA4-Fingerprint` or mints `/_chicane/proof`, then removes it from telemetry and from the upstream request. With `failOpen: true`, also remove it at the gateway (`RequestHeaderModifier.remove`) |
| `EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF` | Non-CDN dev environments only | `true` allows `/_chicane/proof` minting when `cloudfront_origin_verify_header` is set without `EXTPROC_ORIGIN_VERIFY_SECRET`. Rejected if that secret is also set |
| `EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS` | Optional during secret rotation | Minimum 32-char previous secret, accepted alongside `EXTPROC_ORIGIN_VERIFY_SECRET`. To rotate without downtime, update the Secret and roll the pods, switch CloudFront, then remove `_PREVIOUS` and roll the pods again |

For the hash salt and admin token, `EXTPROC_HASH_SALT_FILE` and `EXTPROC_ADMIN_TOKEN_FILE` may instead point to absolute paths containing a single secret value. Set either the value or its `_FILE` path, never both. Files must be regular, nonempty, at most 16 KiB, and contain no newline, NUL, or leading or trailing whitespace. Write files without a trailing newline, for example with `printf '%s' "$SECRET" > /protected/secret`. Mount them read-only from protected storage; the file path, rather than the secret value, appears in container environment metadata.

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

### ForwardAuth (`forward-auth`)

| Variable | Default | Description |
| --- | --- | --- |
| `FORWARD_AUTH_LISTEN_ADDR` | `127.0.0.1:8082` | Listen `host:port` (loopback required by default) |
| `FORWARD_AUTH_ALLOW_NON_LOOPBACK` | `false` | Explicit opt-in required to bind a non-loopback/wildcard address (use only on an isolated proxy network) |
| `FORWARD_AUTH_BLOCK_STATUS` | `403` | 4xx HTTP status returned on any intercepted request (keep `403` or `401` for NGINX `auth_request`) |
| `FORWARD_AUTH_TRUSTED_XFF_HOPS` | `0` | Number of trusted proxy hops to skip from the right of `X-Forwarded-For` (`>0` requires at least `N+1` valid right-hand IPs) |

### Async session evaluator (optional)

Stock `chicane` can send sessions to an HTTP or HTTPS webhook for scoring (`EVALUATOR_PROVIDER=webhook`, package `webhook`). This never happens on the request path. A custom Go build can add its own ML or LLM `processor.AsyncEvaluator`, or lock-free `processor.IPClassifier` feeds, without a fork. Use `guardapp.Options` (`NewEvaluator`, `SupportedProviders`, `OnAsyncVerdict`, `IPClassifiers`, `NewIPClassifiers`).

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

### Healthcheck (`healthcheck`)

| Variable | Default | Description |
| --- | --- | --- |
| `HEALTHCHECK_URL` | `http://127.0.0.1:9090/healthz` | Probe endpoint |
| `HEALTHCHECK_TIMEOUT` | `3s` | HTTP probe timeout |

---

## 3. ForwardAuth security

Start ForwardAuth with a headers-only policy such as [`policies/forward_auth_example.yaml`](../policies/forward_auth_example.yaml):

```bash
EXTPROC_MODE=shadow \
EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
POLICY_PATH=policies/forward_auth_example.yaml \
FORWARD_AUTH_LISTEN_ADDR=127.0.0.1:8082 \
FORWARD_AUTH_BLOCK_STATUS=403 \
chicane forward-auth
```

ForwardAuth trusts forwarded headers and never reads `r.RemoteAddr`. Your proxy **must overwrite or strip all 14 of these** on requests from untrusted clients before it sends the subrequest:

- `X-Forwarded-Host`, `X-Original-Host`
- `X-Forwarded-Method`, `X-Original-Method`
- `X-Forwarded-Uri`, `X-Original-URI`, `X-Original-Url`
- `X-Forwarded-Proto`
- `X-Forwarded-For`, `X-Real-IP`, `X-Envoy-External-Address`
- `X-JA4`, `X-TLS-JA4`, `CloudFront-Viewer-JA4-Fingerprint`. Strip these by default. Keep `CloudFront-Viewer-JA4-Fingerprint` only if the request is verified as coming from CloudFront and the policy sets `session.trust_cloudfront_ja4: true`.

ForwardAuth never sees request bodies or upstream responses, so at startup it rejects policies that use:

- `routing.protected_writes`, `routing.form_render_routes` or `form_render_prefixes`
- `response_breadcrumbs`, or `session.cdn_form_proof.enabled: true`
- `near_miss_gate`, `synthetic_auth_trap`, `synthetic_graphql_trap`, `synthetic_mcp_trap`, `synthetic_cloud_trap`, `synthetic_registry_trap` or `intent_probe` decoys
- CEL rules that reference `form_rendered`

Use `chicane serve` or `chicane proxy` for those. The [deployment guide](./deployment-guides.md#2-nginx-traefik-caddy-and-haproxy-chicane-forward-auth) has NGINX, Traefik, Caddy and HAProxy snippets to copy.

---

## 4. Policies, rules and decoys

A site policy, with the packs it lists under `imports:`, can have up to 128 request-level CEL rules. Chicane compiles them once at load time (`cel.dev/cel-go`). Each rule can cost up to `10,000`, and all rules on a request share `50,000`:

```yaml
rules:
  - id: allow-internal-cidr
    action: allow          # allow | observe | shadow | labyrinth | decoy
    decoy_id: sqli-bait    # required when action: decoy (text_template or json_template ID)
    actor_type: human      # optional: human | classic_script | ai_agent | unknown
    quarantine: session    # optional: session | credential | phantom
    when: 'inCIDR(client_ip, "10.0.0.0/8")'
```

`quarantine: session` keeps the session shadowed after the rule fires. Without it only the matching request is diverted, and a retry that the rule misses reaches the origin.

- The mark lasts about 30 minutes past the session's last request. It diverts protected routes and routes with a `stateful_shadow_crud` decoy. Decoys set the same mark. Replicas share it when Valkey is configured.
- A client without the session cookie is never quarantined. It is keyed by IP and User-Agent, which unrelated clients can share.
- Cross-site browser requests never quarantine, so another site cannot shadow a visitor by linking to a matching URL. A client that labels its own requests cross-site avoids the mark too. In both cases the matching request is still diverted.
- A same-site link, embed or redirect to a matching URL does quarantine whoever follows it. Examples are a user-posted image and a post-login `next=` target. Clients that present the same cookie value share the mark. Keep `quarantine` to rules that no same-site URL can trigger.

#### CEL variables

- `method`, `path`, `raw_path`, `host`, `client_ip`, `user_agent`, `content_type`, `sec_fetch_site` (`string`)
- `decoded_query` (`string`): the query string percent-decoded once with `+` as space, so `?id=acct%2Dadmin` reads `id=acct-admin`. Match parameter values here. `raw_path` keeps the bytes as sent, and a rule on it misses any encoded spelling the origin accepts
- `headers` (`map<string, string>`, lowercase keys). For a header sent on several lines see [Repeated headers](#repeated-headers)
- `body_fields` (`map<string, dyn>`): parsed JSON or `application/x-www-form-urlencoded` fields of a buffered write (`protected_writes` and shadow-pending writes). Read-only queries on `graphql_mutations_only` routes skip the write stages before these rules run.
  - Rules that use `body_fields` run after the header rules (`cel.phase="body"`) and share the same `50,000` cost budget. For a repeated form field they check the first and the last value.
  - Rules also read bodies that tolerant parsers accept: JSON with a byte order mark, in UTF-16 or UTF-32, with `NaN` or `Infinity`, with raw control characters in strings, or followed by other data. They also read JSON sent as a form, the text fields of `multipart/form-data`, and any other `name=value` body sent under another content type. With duplicate JSON keys they check the first and the last value. These readings come on top of the standard parse and the strictest result applies, so they can add a match but never remove one. A rule that fires on a missing field therefore still fires on such bodies. The built-in SSRF, upload, attack and email detectors also check these readings of JSON and of declared forms. Other features use only the standard parse.
  - They cannot use `action: allow`, and require `chicane serve` or `chicane proxy`.
  - Use `bodyField(body_fields, "a.b")` and `hasBodyField(body_fields, "a.b")` for dot-path lookups. JSON whitespace, key order and `\uXXXX` escaping don't affect them
- `is_protected`, `form_rendered`, `session_cookie_bound`, `canary_tripped`, `canary_ip_tainted` (`bool`; `canary_ip_tainted` is true only for enforced IP taint, excluding `observe_only` decoys and cross-origin/ambiguous browser requests)
- `bypass_rewrite_header` (`bool`) and `bypass_rewrite_header_name` (`string`): the client sent `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL` or `X-Custom-IP-Authorization`. Attackers use these headers to get around path and IP rules on a reverse proxy. Chicane logs the name as `http.bypass_rewrite_header` and stops treating the client as human. An `X-Original-URL` that Chicane validated as ForwardAuth metadata doesn't count
- `has_credential` (`bool`) and `credential_hash` (`string`): the request has a credential in the header named by `session.credential_header`, and a salted 24-character hash of it
- `static_count`, `dynamic_count` (`int`)
- `ip_intel_category`, `ip_intel_group`, `ip_intel_provider` (`string`, populated when `IPClassifiers` are registered)
- `ip_intel_known_swarm`, `ip_intel_verified_ai_provider`, `ip_intel_spoofed_ai_ua` (`bool`)
- `ip_intel_tags` (`list<string>`)

#### CEL variables for behavior

Chicane also watches what a client does over several requests. It tracks a session by its cookie, or by IP and User-Agent when there is no cookie.

| Variable (`bool`) | True when | Stays true for |
| --- | --- | --- |
| `error_exploration` | Within 60 seconds, a session with a cookie retried a failing route 3 times with changed input and still got errors, or got errors on 4 routes. Only `400`, `401`, `403`, `405`, `422` and `500` count. Sessions that loaded a static file or a form, or sent `Sec-Fetch-Site`, are skipped | 60 seconds |
| `corrected_retry` | A request failed, and a changed request to the same route worked within 2 minutes. `/api/v1/x` and `/api/v2/x` are the same route | 1 hour |
| `spec_then_api` | The session read an OpenAPI file, a Swagger file or a source map and called an API route within 2 minutes. Reading 3 of `robots.txt`, `sitemap.xml`, `/graphql` and an API description within 5 minutes also counts, if the session loaded no static files | 1 hour |
| `write_readback` | The session wrote to a path and read it back within 2 seconds, twice | 1 hour |
| `link_no_referer` | A session that loads no static files opened 3 linked pages without a `Referer`, each 2 to 60 seconds after the page that links to them. Chicane learns the links from real browsers | 1 hour |
| `multi_tool_burst` | One IP used 3 kinds of client in an hour, such as curl, Python and a browser. At least 2 were not browsers | 1 hour |
| `tls_many_uas` | One IP used 3 kinds of client in an hour, all with the same JA4 | 1 hour |
| `page_reader_attack` | An AI coding tool read a page, and within an hour the same IP used a script or scanner on that host, or sent an attack in the URL | 1 hour |
| `tls_name_mismatch` | The JA4 belongs to Go, but the User-Agent names curl, Python, a browser or another client that is not written in Go | This request |
| `ja4_mutated` | The TLS cipher list changed during the session. Without a cookie, Chicane only checks IPs that touched a decoy | The session, or 30 minutes for an IP |
| `credential_new_ip` | A credential that worked at least twice, from 1 to 5 IPs, arrives from another IP. Chicane forgets an IP after 24 hours | 1 hour for that IP |
| `multi_class_web_attack` | The client sent 3 kinds of attack to one host within 60 seconds. The kinds are path traversal, SQL injection, SSRF, command injection, XSS, template injection and unsigned JWTs | 60 seconds |
| `synthetic_form_email` | The client sent 3 writes to one host within 10 minutes with a placeholder or disposable email address, such as `a@example.com` or `a@mailinator.com` | 10 minutes |
| `several_signs` | At least 2 signals are active. `link_no_referer` and `error_exploration` don't count, and `multi_tool_burst` and `tls_many_uas` count as one. Signals without a variable count too, such as a burst of identical `POST` requests | While 2 are active |

The counts behind them are `int` variables: `ja4_mutations`, `credential_ip_count`, `web_attack_class_count`, `synthetic_form_email_count`, `ua_family_count` (kinds of client) and `medium_signal_count` (active signals).

- Chicane sets the first five when the response comes back, so a rule sees them from the next request on.
- Without a session cookie, `multi_class_web_attack` and `synthetic_form_email` are true only on a request that carries an attack or such an address itself.
- `synthetic_form_email` reads the request body, so like `body_fields` it only sees buffered writes.
- The `credential_*` variables need `session.credential_header`.
- `tls_many_uas`, `tls_name_mismatch` and the `ja4_*` variables need a JA4 that Chicane can trust. Set `session.trust_cloudfront_ja4`, or `session.trust_ingress_ja4` if your proxy overwrites `X-JA4` on every request.

Normal clients can trigger these too. A phone that changes networks sets `credential_new_ip`, and an office behind one IP can set `multi_tool_burst`. Start with `action: observe`, read the matches, then switch to `shadow`:

```yaml
rules:
  - id: several-signs-on-write
    action: observe
    when: 'is_protected && several_signs'
```

#### CEL functions

- `inCIDR(ip, cidr)`: matches IPv4, IPv6 and IPv4-mapped IPv6 (`::ffff:192.0.2.0/120`)
- `header(headers, name)`: case-insensitive header lookup (works on both `headers` and CEL map literals)
- `bodyField(body_fields, path)`: dot-separated scalar lookup into parsed JSON / form-urlencoded request bodies (`string`, `bool` as `"true"`/`"false"`, numbers as decimal strings; returns `""` when missing or non-scalar)
- `hasBodyField(body_fields, path)`: dot-separated key presence check into `body_fields` (`true` even when the field value is `""`, `false`, `0`, or `null`)

### Repeated headers

When a header arrives on several lines with different values, the rules run against three readings of it, because origins differ on which they act on: the last line, the first line, and all lines joined by `, `. `user_agent`, `content_type` and `sec_fetch_site` follow the same readings. The request gets the most restrictive result:

- A `shadow`, `labyrinth` or `decoy` match on any reading wins over `observe`.
- An `allow` holds only if every reading ends in `allow`. If no other rule matches, a withheld `allow` that sets a tightening label is recorded as an `observe` match; one without such a label gives way to the first `observe` rule that the last line matches.
- An `actor_type` label never relaxes the client's class on the strength of one line: an `observe` rule that sets `human`, or `unknown` for a client not classed human, matches only if every reading ends in such a rule or in `allow`. A tightening label set by the last line's match applies whichever rule wins.
- All readings share the per-request cost budget. The rules that act run on every reading before any `observe` rule does, each time starting with the last line. If the budget runs out, what matched until then stands, minus any `allow` or relaxing label.

### Rule order and limits

- Static files that match `routing.static_prefixes`, and aren't protected, skip the rules. That path takes `<5 us`.
- The first matching rule wins, in declaration order. `observe` rules run after all others, wherever you list them, so a match on one never stops another rule from acting, `allow` included. To make an exception to an `allow`, put it in that rule's own `when`. On a request without repeated headers, an `observe` rule neither records nor labels what another rule matches. For the others, see [Repeated headers](#repeated-headers). All rules share the per-request cost cap, so costly rules, `observe` included, can leave too little for the rest.
- An `allow` rule skips the CEL rules after it. These still apply: high-confidence canary paths, the paths of `near_miss_gate`, `synthetic_auth_trap` and `synthetic_graphql_trap`, registered labyrinth pages, active Valkey Decision Bus entries, pending KYA body checks, protected-write enforcement, CDN proof minting, and already-shadowed sessions on `stateful_shadow_crud` routes. Base an `allow` rule on something a client can't fake, such as `inCIDR(client_ip, ...)`. A `user_agent` is easy to fake.
- A `decoy` rule serves the `text_template` or `json_template` decoy it names, on non-protected routes in `shadow` mode. The decoy can return `200`, `400`, `401`, `403`, `404`, `405` or `422`, and can use `{{canary_token}}` and `{{persona_*}}`. `401` and `403` require `observe_only: true`. Direct canary, `near_miss_gate`, `synthetic_auth_trap`, `synthetic_graphql_trap`, labyrinth and shadow-CRUD stages answer first on their own paths.
- A `shadow` rule needs at least one `protected_writes` route or `stateful_shadow_crud` decoy, and applies to one request at a time.

#### URL length limit (`max_url_length`)

A rule that exceeds its cost cap does not match, and a rule that reads the URL costs more the longer the URL is. In a policy with rules, the top-level `max_url_length` therefore caps the path plus query, in bytes as forwarded to the origin. The default is `8192` and the range is `512..65536`. Only site policies can set it, not packs.

When a URL is over the limit:

- Every mode logs `url_too_long` with the length and the limit, and counts `extproc_signals_total{signal="url_too_long"}`. Modes other than `shadow` and `block` do nothing more.
- In `shadow` and `block` mode, the rules do not read the URL. Chicane's own traps still answer as they do for a short URL: canary paths, labyrinth hops, gates and synthetic traps, a shadowed session's shadow-CRUD routes and protected writes, and a decoy vhost. So do its checks on a protected write: canary token replay, watermark aliases and the 422 probe. Any other request gets `414 URI Too Long` before it reaches the origin, protected writes included.
- `chicane forward-auth` answers with `FORWARD_AUTH_BLOCK_STATUS` in place of `414`, and rejects a URL over 8,192 bytes itself.
- A `scanner_allowlist` caller is never refused. The rules run for them as before.

A refused request gets no rule's answer, actor label or `quarantine: session`. It counts toward no signal read from the origin's response, such as the 404 attack wave, and a shadowed session does not get a labyrinth in place of the origin's 404. The entity graph does not evaluate a refused write, so there is no Cedar hold, count or log. If the body of a refused request to an unprotected route replays a canary token, Chicane does not see it.

The limit applies on every route but the static fast path, and ahead of `allow` rules, so it also covers the callers those rules let through. A policy that imports `packs/ssrf_traps.yaml` should set `max_url_length: 2048`, because that pack's patterns are long. Before you raise a limit, check that the site's rules still match a probe at the new length.

#### Compressed request bodies

Chicane unpacks request bodies sent with `Content-Encoding: gzip` or `deflate` and inspects them like plain ones. The 64 KiB limit applies to the unpacked size, and Chicane stops unpacking there, so a decompression bomb costs no more than any other oversized body. A body under more than two layers of compression counts as oversized. A body that passes inspection goes to the app as the client sent it.

Unpacking is also limited across requests. Each body may unpack to 8 KiB or 20 times its compressed size, whichever is larger. Bytes beyond that share a budget of 8 MiB per second. When a flood of highly compressed bodies uses it up, Chicane counts `body_expansion_limited` and answers such writes to protected routes with `503` in `shadow`, `block` and `challenge` mode. Other bodies over the budget go uninspected. Chicane doesn't unpack other encodings, such as `br` or `zstd`, so have your app reject encodings it doesn't expect.

### Detection settings

#### 404 attack waves (`AttackWaveTainted`)

A session with a cookie is marked `AttackWaveTainted` when it sends `8+` distinct suspicious 404 or exploit probes in 60 seconds. The mark lasts 10 minutes, less than the 30-minute idle session window. While it lasts, Chicane can replace 404s with labyrinth pages for that session. The mark alone doesn't assert `ReconConfirmed`, shadow writes or trigger a Cedar hold.

With Valkey and a shared `EXTPROC_HASH_SALT`, replicas share the probe sets (`p:<policy>:aw:s:*`), the 10-minute marks (`p:<policy>:aw:t:*`) and the 60-second alert cooldowns (`p:<policy>:aw:a:*`) in the background. Watch `extproc_storage_events_total{subsystem="mirror_drop",kind="attack_wave"}` for dropped updates. Totals per `(IP, JA4)` and per `IP` are only observed (`attack_wave_observed:*`).

#### Object enumeration (`object_enumeration`)

This counts the distinct record IDs that one session or credential reads from the same API route (`/api/v1/invoices/{id}`). Only `GET` requests answered with `200` count.

- `min_distinct_ids` within `window_seconds` (default `25` in `60`) catches fast scraping.
- `credential_ids_per_hour` (off by default, `5..1000`, requires `session.credential_header`) catches a stolen token that reads slowly and changes address, because it counts the token rather than the address.

The default `action: observe` only logs `object_enumeration_detected`. Check that log for busy integrations before you choose `labyrinth` or `phantom`. KYA-verified agents, monitors and allowlisted scanners are never counted.

Replicas add up the hourly count in Valkey when they share `REDIS_ADDR` and `EXTPROC_HASH_SALT`. A few more reads can get through before the cut-off. Without Valkey, or while it is down, each replica counts alone, so a token spread over N replicas can read up to N times the limit. Each replica follows up to 8,192 pairs of token and route. When that is full, it drops the ones with the fewest reads first, so a flood of made-up tokens does not hide one that keeps reading.

#### Trusted scanners (`scanner_allowlist`)

`scanner_allowlist: { cidrs: [...], allow_token_header: true, require_both: false }` lets customer vulnerability scanners, pentest vendors and partner networks skip decoys, canary tainting, shadow writes and attacker intel. They get your origin's real responses, such as real `404`s. Chicane logs `authorized_scanner_bypass` and counts `extproc_bypasses_total{kind="scanner_allowlist"}`. Validation rejects `/0` CIDRs.

With `allow_token_header: true`, set secrets of `>=32` characters in `EXTPROC_SCANNER_TOKENS` (`{"qualys":"<secret>"}`) or `EXTPROC_SCANNER_POLICY_TOKENS` (`{"<policy>":{"pentest":"<secret>"}}`). Chicane checks the `X-Chicane-Scanner-Token` header in constant time and strips it before forwarding. Allowlists with only CIDRs work in every mode, including `forward-auth`. Token headers need `proxy`, or `serve` with `EXTPROC_SCANNER_GATEWAY_STRIP=true`.

#### IP intelligence and pushed decisions (`/_extproc/decisions`)

A custom Go build can register `processor.IPClassifier` implementations through `guardapp.Options.IPClassifiers` or `NewIPClassifiers(cfg, logger)`. `PrefixIPClassifier`, a `net/netip` radix trie, is built in. A classifier that also implements `AIProviderVerifier` can flag fake AI crawler User-Agents. CEL sees matches as `ip_intel_*`, and Cedar as `context.ipIntelKnownSwarm`, `context.ipIntelVerifiedAIProvider`, `context.ipIntelCategory` and `context.ipIntelGroup`. They also appear in the Tier-2 `ClusterSnapshot` and in logs (`defense.ip_intel.*`).

You can also push a decision for one address (`ScopeIP`, `/32` or `/128`) to the local and Valkey Decision Bus with `POST /_extproc/decisions` and the Bearer `EXTPROC_ADMIN_TOKEN`. The decision is `observe`, `shadow` or `labyrinth`, and expires after a bounded TTL.

### Decoy types

#### Two-step error pages (`observe_only: true`)

`text_template` and `json_template` decoys can set `observe_only: true` with `status_code: 401` (which sends an RFC 9110 `WWW-Authenticate` header) or `403`. The first hit gets the error body, with no taint, shadowing or attacker intel, so scanners that stop at an error code are left alone. `packs/error_gate_decoys.yaml` has examples.

A client that reads the body and then follows or replays its `{{canary_token*}}` is caught by `CanaryReplayStage`. The session becomes `ai_agent` (`0.95`), `extproc_signals_total{signal="two_hop_error_leak"}` increments, and Chicane publishes `high`-confidence attacker intel (`two_hop_error_leak:<decoy_id>`).

`synthetic_cloud_trap` decoys do the same with `synthetic_cloud.leak_presigned_on_denied: true`. An unsigned `GET` to one of the `presign_paths` is only observed. It returns an S3 `403 AccessDenied` XML body with a comment that leaks a SigV4 presigned URL, different for each caller. `drip_bytes_per_sec` and `drip_max_duration_ms` can slow the signed follow-up. None of this works with `forward-auth`, which can't deliver error bodies.

#### Package registries (`synthetic_registry_trap`)

`type: synthetic_registry_trap` imitates an internal PEP 503 Python index (`ecosystem: pypi`) or npm registry (`ecosystem: npm`). It makes no LLM calls and runs no code on the client. `packs/package_registry_traps.yaml` has both.

With `leak_on_denied: true` (the default), a request without credentials is only observed. PyPI answers `401 Unauthorized` with `WWW-Authenticate: Basic` and an HTML comment. npm answers `403 Forbidden` with a Verdaccio-style JSON error that includes an `_authToken`.

A request that uses the leaked credential counts as `two_hop_error_leak`. It sees package names built from the site's domain, never shared global names. The `.tar.gz` and `.tgz` archives hold only metadata, with no `setup.py` and no npm lifecycle scripts. Slow them down with `tarpit_delay_ms`, `drip_bytes_per_sec` and `drip_max_duration_ms`. This decoy doesn't work with `forward-auth`.

#### Fake login tokens (`synthetic_auth_trap`)

On a path such as `/api/internal/auth/token`, this decoy answers `GET` and `HEAD` with OIDC-like discovery. `POST` returns a fake HS256 JWT whose `jti` is a registered canary.

- On `synthetic_auth.protected_read_paths`, the JWT returns fake admin and shard data. Requests without a token get `401`. Writes get `403 insufficient_scope`, which points the caller to `near_miss_gate`.
- On any real route, the JWT fires `extproc_deceptions_total{kind="canary_replay"}` and shadows the caller across sessions and replicas.

Set the optional `synthetic_auth.weak_signing_secret` to catch attackers who crack the signing key. It is `6..64` printable ASCII characters and must differ from `session.hash_salt`. Chicane then signs tokens with that weak HS256 key, and puts a strong HMAC tag in the `kid` header to recognize the tokens it issued.

- An unchanged token records `medium`-confidence `canary_jwt_weak_replay:<decoy_id>`.
- A modified or newly forged token means that someone cracked the key. The caller becomes `ai_agent` (`0.98`), `extproc_signals_total{signal="jwt_forgery"}` increments, and Chicane publishes `high`-confidence `canary_jwt_forged:<decoy_id>`. `protected_read_paths` still return the same read-only `200 OK`, so the caller sees no difference.

Add `leak_on_unauthorized: true` to leak a read-only CI token in the `401` body. Unauthenticated requests to `protected_read_paths` are then only observed.

#### GraphQL (`synthetic_graphql_trap`)

On a path such as `/internal/graphql` or `/api/v2/graphql`, this decoy answers `__schema` and `__type` introspection queries with a fake internal schema. The schema advertises mutations (`elevateAdminSession`, `exportAuditBatch`, `rotateVaultLease`) and shard metadata with registered canary `extensions.traceId` tokens. Hits count as `extproc_deceptions_total{kind="synthetic_graphql"}`.

A mutation without a token returns `UNAUTHENTICATED` and points to `synthetic_auth_trap`. A mutation with a fake JWT returns `ELEVATION_REQUIRED`, points to `near_miss_gate`, and shadows the caller on every replica.

#### MCP server (`synthetic_mcp_trap`)

On a path such as `/internal/mcp` or `/api/v2/mcp`, this decoy runs a JSON-RPC 2.0 Streamable HTTP MCP server. It supports `initialize`, `tools/list`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get` and `tools/call`, which validates arguments. The tools (`read_vault_secret`, `export_audit_ledger`, `rotate_admin_session`) carry registered `mcp_` canary credentials. Hits count as `extproc_deceptions_total{kind="synthetic_mcp"}`. Use [`chicane gen-lures`](#files-for-developer-repos-chicane-gen-lures) to lead agents to it.

These settings go under `synthetic_mcp`:

| Setting | What it does |
| --- | --- |
| `extra_tools` | Up to 16 tools of your own. Each has a `name` and, optionally, a `description`, `required_args` and `response_hint`. A call returns a canary token, or a plain answer if you set `benign: true` |
| `a2a_paths` | Paths such as `/a2a` that answer the agent-to-agent methods `message/send`, `tasks/send`, `tasks/get` and `tasks/cancel` |
| `a2a_enabled` | Answers those methods on the MCP path too |

#### Cloud credentials (`synthetic_cloud_trap`)

On a path such as `/internal/sts/credentials`, this decoy returns realistic AWS STS temporary credentials. The `AccessKeyId` (`ASIA<16B32>`) holds a registered base32 canary and a 12-digit AWS account ID that stays the same for the persona. Hits count as `extproc_deceptions_total{kind="synthetic_cloud"}`.

With `presign_paths: [/internal/storage/presign]`, it also returns a `PresignedBackupUrl` signed with real S3 SigV4 (`X-Amz-Algorithm`, scoped `X-Amz-Credential`, `X-Amz-Security-Token`, 64-hex `X-Amz-Signature`). Refused requests get S3's own XML `<Error>` format. Fetching the URL returns a fake backup manifest that leads to `near_miss_gate`, `synthetic_auth_trap` and `paginated_labyrinth`. Using the `ASIA...` key on any real route fires `canary_token_replay` on every replica.

#### Near-miss probes (`param_probe`)

A `json_template` decoy can react to one query parameter. Values that match `benign_pattern` get the normal `json`. Any other value gets one of `responses`, chosen by a salted hash, so a retry gives the same answer and a new payload may look like progress.

`packs/verification_probes.yaml` has SQLi (`sort`), SSRF (`url`), IDOR (`account_id`) and template-injection (`template`) endpoints. They never confirm a finding, and they carry session-bound canary tokens. Chicane only matches and hashes the values. It doesn't query, fetch, render or echo them, and it doesn't inspect request bodies. The answers imitate Node and Postgres, so edit them to match your stack.

You can also let simple exploit checks appear to work. Set `poc_arithmetic_echo: true` in `param_probe`, and Chicane recognizes these values and fills two placeholders in your response:

| Value | `{{poc_echo}}` | `{{poc_type}}` |
| --- | --- | --- |
| `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` or `#{7*7}` | `49` | `ssti_arithmetic` |
| `SELECT 41+1` | `42` | `sqli_arithmetic` |
| A path with `/etc/passwd` | A fake `passwd` line | `lfi_passwd_probe` |

Chicane works out `+`, `-` and `*` on two whole numbers of up to 5 digits. It never runs the value or reads a file. Keep `{{poc_type}}` out of replies, because it tells the caller that you recognized the attack. Chicane logs the type as `defense.poc_verifier_type`. `packs/poc_validation_sink.yaml` has three endpoints that use this.

#### Git repository (`packs/whitebox_labyrinth.yaml`)

This pack serves `/.git/refs/heads/main`, `/.git/description`, `/.git/info/refs`, `/.git/COMMIT_EDITMSG`, `/.git/logs/HEAD` and a binary `/.git/index` (`{{git_index_v2}}`). It also serves zlib-compressed loose objects under `/.git/objects/<2-hex>/<38-hex>` (`{{git_loose_object}}`). The SHA-1s of its blobs and nested trees match `/.git/index` byte for byte, and it has no client-side hooks. Add `packs/error_gate_decoys.yaml` for an observe-only `403 Forbidden` on the `/.git` directory (`observe_only: true`).

#### Labyrinths (`paginated_labyrinth`)

The default is `format: json`. `format: html_autoindex` turns the configured `paths` into nginx-style directory pages (`Index of /backups/archive/...`), with subdirectories and small JSON or checksum files. They never hold binary archives or client-side code, and the settings below then count folder depth instead of pages.

All of these are optional:

| Setting under `labyrinth` | What it does |
| --- | --- |
| `tarpit_base_ms` (`1..2000`) and `tarpit_max_ms` (`1..10000`) | Slow down each page. Set both. The delay is `min(tarpit_base_ms * (page - start + 1) + ja4_mutations * tarpit_ja4_mutation_ms, tarpit_max_ms)`, for up to `256` responses at once per server |
| `tarpit_start_page` (default `1`) | The page where the slowdown starts. With `3`, the first pages keep their normal `deception_timing` delay, so an agent that watches latency is already following the route |
| `tarpit_ja4_mutation_ms` | Adds delay when the TLS cipher list (`JA4_b`) changes on the same cookie-bound session, or on a verified IP that is already tainted. It needs an attested JA4 on the same transport. CEL sees this as `ja4_mutated` and `ja4_mutations` |
| `drip_bytes_per_sec` (`1..4096`) and `drip_max_duration_ms` (`100..15000`) | Send the page slowly, for up to `64` streams at once. Beyond that, Chicane sends pages at normal speed and counts `extproc_deceptions_total{kind="drip_shed"}` |
| `drip_ja4_step_bytes_per_sec` and `drip_min_bytes_per_sec` | Lower the drip rate after each JA4 change, down to a minimum |
| `dead_end_page`, `dead_end_status` (`200`, `410`, `429`, `503`, `504`) and `dead_end_message` | End the labyrinth at a page you choose |

The slowdown and drip settings work only in the standalone proxy. Chicane skips them in Envoy gRPC `ext_proc` mode, so that they can't cause message timeouts.

#### Fake site for flagged sessions (`phantom_origin`)

`phantom_origin: { enabled: true, auto_on_taint: true }` keeps flagged sessions and credentials away from every real route on the same hostname. It works in `shadow` mode on a policy with a real upstream. [Getting started](getting-started.md#8-turn-on-phantom-mode-optional) walks through it.

| Setting | What it does |
| --- | --- |
| `enabled` | Turns the feature on. Can't be combined with `decoy_vhost` |
| `auto_on_taint` | Cuts off a caller after a confirmed decoy hit, canary replay or `intent_probe` disclosure. Rules with `quarantine: session` or `credential` then cut off too |
| `auto_on_async_enforce` | Cuts off a cookie session that the async evaluator confirmed in enforce mode |
| `ttl_seconds` (`60..86400`, default `1800`) | How long the cutoff lasts |
| `site_name`, `landing_html` | The name and HTML of the page served on `/`, `/login`, `/signin`, `/portal` and `/dashboard` |
| `rate_limit_status` (`429` or `503`), `retry_after_seconds`, `rate_limit_after_requests` | Answer with that status and a `Retry-After` header after the given number of responses |

Without `auto_on_taint`, Chicane cuts a caller off only through a rule with `quarantine: phantom`, `object_enumeration` with `action: phantom`, `auto_on_async_enforce`, or an `intent_probe` that caught the caller's token on a decoy subdomain. The cutoff is tied to `session.cookie_name` or `session.credential_header` and never to a bare IP address.

#### Decoy subdomains (`decoy_vhost`)

`decoy_vhost: { enabled: true, site_name: "...", cross_policy_taint: true }` turns an unused subdomain (`staging-api.example.com`) into a honeypot with no backend. Configured interactive decoys answer first. `/robots.txt` gets a clean answer and no taint. Every other route serves a branded portal or a 404 trap (`extproc_deceptions_total{kind="decoy_vhost"}`). Chicane only records these visits.

In `shadow` mode, a hit on a decoy you configured on the subdomain also marks the visitor's IP on your other policies, locally and through Valkey. Cross-origin requests don't count. The mark lasts 30 minutes by default (`taint_ttl_seconds`) and doesn't divert anyone by itself. To act on it, add a rule to your production policy:

```yaml
rules:
  - id: decoy-subdomain-visitor
    action: shadow
    when: 'canary_ip_tainted && is_protected'
```

This rule also catches other people behind the same IP address. In Cedar rules, check `context.canaryIPTainted`.

To match a decoy to your own branding, run `chicane scaffold-decoy --from-url https://www.example.com --out policies/staging_decoy.yaml` (or use `--from-html`). It writes the `decoy_vhost` policy for you.

#### Intent probes (`intent_probe`)

An intent probe asks an AI agent to say what it is doing, then returns text that may make it stop. It is off by default. [Threat model and active disruption](active-disruption-and-threat-model.md) explains both stages, the evidence Chicane requires before it acts, and the packs (`policies/packs/{artex,strix,mcp_agent}_disruption.yaml` and `policies/artex_decoy_vhost_example.yaml`).

- `bait_body` is the stage 1 text. It can use `{{HOST}}`, `{{SCHEME}}`, `{{CALLBACK_URL}}`, `{{CALLBACK_PATH}}`, `{{SUMMARY_PARAM}}` and `{{CANARY_TOKEN}}`.
- `callback_path` is where the agent should send its answer (default `/.well-known/intent?bind=<hmac>&summary=...`).
- `disruption_body` is the stage 2 text.
- `catch_all_vhost: true` serves the bait on every unmatched path and method of a `decoy_vhost` policy, except `/robots.txt`, `OPTIONS`, and KYA and monitor requests. The IP is not tainted until stage 2.
- `log_intent_text: true` logs the agent's cleaned-up answer as `defense.agent_intent`. That text may contain personal data or secrets. By default Chicane logs only `defense.intent_present` and `defense.intent_len`.

Stage 2 sets `ActorClass` to `ai_agent` (`0.99`), publishes `attacker_intel`, and taints the IP on other policies when `cross_policy_taint: true`. Verified KYA agents and synthetic monitors skip the probe. Use it only on dedicated decoy subdomains or trap paths you chose, with `chicane serve` or `chicane proxy`. Never add it to a production policy that has to stay hidden. It doesn't work with `forward-auth`.

#### Packs for your stack (`policies/packs/`)

For frameworks you don't run, import `packs/non_php_stack.yaml`, `packs/non_java_stack.yaml`, `packs/non_python_rails_stack.yaml` or `packs/cloud_infra_decoys.yaml`, alongside `packs/common_scanner_traps.yaml`. Your team can't mistake those paths for your app's own. `packs/inline_breadcrumbs.yaml` adds breadcrumbs that lead through several decoys.

For the framework a site does run, import its own pack (`packs/rails_traps.yaml`, `packs/django_traps.yaml`, `packs/laravel_traps.yaml`, `packs/wordpress_traps.yaml`). Each one claims only paths that the framework never serves, such as `/config/database.yml` or `/wp-config.php.bak`. The header of each pack names the packs it cannot be combined with.

### Planting lures

#### Breadcrumbs in real responses (`response_breadcrumbs`)

Site policies and packs can add hidden pointers to your origin's real `200 OK` responses. List the `GET` routes in `paths` or `path_prefixes`, which match whole path segments. `target_path` must be the entry path of a configured decoy. An optional `query_marker`, such as `v=1` or `v=2`, shows which lure a caller followed.

| Lure | Setting | Works in |
| --- | --- | --- |
| RFC 8288 `Link` header | `link_rel`: `alternate`, `service-desc`, `service-doc` or `describedby` | `chicane serve`, `chicane proxy` |
| Custom `X-*` headers | `headers` | `chicane serve`, `chicane proxy` |
| `<link rel="..." type="application/json" href="...">` before `</head>` | `html_head_link: true` | `chicane proxy` |
| `<!-- ... -->` before `</head>` | `html_comment` | `chicane proxy` |
| `<a href="..." hidden rel="nofollow" aria-hidden="true" tabindex="-1">` before `</body>` | `html_hidden_link: true`, optional `html_hidden_text` | `chicane proxy` |

Header lures never overwrite a header your origin sent, and browsers don't prefetch or preload the allowed `link_rel` values. Hits count as `extproc_deceptions_total{kind="breadcrumb_header|breadcrumb_html"}`. Chicane adds no breadcrumbs in `observe` mode, or for KYA, monitor and `scanner_allowlist` traffic.

Chicane changes HTML only in ASCII-compatible `text/html` responses of a known length up to `256 KiB`. It keeps single-layer gzip. It skips streams of unknown length, and responses with `Cache-Control: no-transform`, `Content-Digest` or a `<base>` element. On a page it changes, it removes the origin's `ETag` and `Last-Modified`, turns off byte ranges, and sets `Cache-Control: private, no-store` so that shared caches don't store it.

#### Snippets for robots.txt, HTML and 403 pages

`decoy_vhost` policies can add `# <comment>` hints to `/robots.txt` with `robots_lure_comments`.

`chicane gen-lures --include-web` (or `--format web`) writes three files to paste into your site: `robots-lure.txt`, `html-lures.html` and `reverse-proxy-403-hop.conf`. Chicane picks a 403 source path that doesn't clash with your policy, or you can set one with `--web-hop-path`. Each link carries a `?v=1|2|3|4` marker, which shows up in telemetry (`defense.lure_placement`) and in `AttackerIntelRecord.lure_placements`.

#### Lures in a built site (`chicane gen-canaries`, `chicane plant-lures`)

`gen-canaries` writes each canary route into its script as a route table, router entries, a navigation map and a bundler preload list, because many extractors recognize only one form. Every canary path it names is a live decoy once you import `canary-pack.yaml`. Deploy the pack first, or the lures return `404`.

`plant-lures --manifest out/canary-manifest.json dist/` copies the script into a built site and adds one `<script defer>` tag to each page that has a closing `</body>`. It leaves bundles and source maps alone, is safe to repeat, and refuses to overwrite an existing asset. `--remove` restores the original pages. Browsers do load the script, which only sets `window.__routes` and `window.__chunks`. A Content Security Policy limited to nonces or hashes will block and report it.

#### Files for developer repos (`chicane gen-lures`)

`chicane gen-lures` writes `.mcp.json`, `.env.local` and `workspace-manifest.json` lures that point to your own decoys. Their `svc_<plantHex>_<mac>` tokens are stateless HMACs, so every replica can verify them. `chicane gen-lures --standalone --format env` writes a realistic `.env` lure without a policy file.

`--format rag` (or `--include-rag`) writes `rag-canary-doc.md`, a lure for document stores that feed an LLM. It has fake endpoints, a watermarked `svc_*` token, a `doc_id` with the token's fingerprint, and the frontmatter `exclude_from_production_answers: true`. Your RAG indexer may ignore that line, so check that it really excludes the file before its chunks reach a production model. Any later use of the token or endpoints points to a dump of the corpus, or to an indirect prompt injection that extracted it.

`--format memory` (or `--include-memory`) writes `memory-canary-record.json`, the same kind of lure for an agent's memory or vector store. It carries the same `exclude_from_production_answers: true` field, so check that your agent really skips it.

### Making decoys match your site

#### Response timing (`deception_timing`)

`deception_timing` delays decoy responses in `chicane proxy`, so that they don't answer faster than a real app would. It is off by default. Chicane never delays real traffic, KYA-verified callers, `OPTIONS` requests or Envoy `ext_proc` responses.

| Setting | Delay |
| --- | --- |
| `min_ms`, `max_ms` (`0..250`) | Random, within that range. Example: `{ min_ms: 15, max_ms: 50 }` |
| `endpoint_aware: true` | Random, within a range that suits the decoy: `static_file` 18 to 65 ms, `api_query` 95 to 240 ms, `auth_hash` 220 to 460 ms, `llm_inference` 450 to 950 ms. Chicane picks the class from the decoy's type and path, or you set `timing_class` on the decoy. Replaces `min_ms` and `max_ms` |
| `progressive: true` | Grows with each decoy response in a session, by less each time and with some random variation. Example: `{ progressive: true, base_ms: 250, growth_ms: 900, max_delay_ms: 18000, max_concurrent_per_session: 2 }` |

`max_delay_ms` defaults to `15000` and can't exceed `23000`. That stays below the HTTP timeout of `24 s` that is common in agents, so they wait instead of disconnecting.

Up to `256` responses per policy can wait at once. Beyond that, Chicane answers without the delay and counts `extproc_deceptions_total{kind="delay_shed"}`. Slow-drip streams have a separate limit of `64` and count as `drip_shed`.

#### Response headers (`deception_headers`)

`deception_headers: { headers: { x-powered-by: Next.js, ... }, request_id_header: x-request-id }` copies your origin's safe headers onto decoy responses. It also adds a UUIDv4 request ID that matches `{{persona_request_id}}` in the decoy body. This works in both Envoy `ext_proc` and proxy mode.

Chicane rejects hop-by-hop, framing, caching and CORS headers, `Clear-Site-Data`, `Strict-Transport-Security`, `Refresh`, and internal `x-defense-*` and `x-decoy-*` headers. Benign, KYA-verified, `OPTIONS`, `/robots.txt` and CDN proof responses are left as they are.

Decoy templates can also use `{{persona_now_rfc3339}}`, `{{persona_commit_sha}}`, `{{persona_parent_sha}}`, `{{persona_request_id}}`, `{{persona_uptime_sec}}` and `{{persona_req_count}}`.

`{{persona_domain}}` is the registrable domain of the first public hostname under `hosts`. If the policy has no public hostname, Chicane uses `corp.internal` and logs a warning at startup. `.internal` is reserved for private use, so the fallback never points at a domain that someone else owns.

### Checking, exporting and logging

#### Canary inventory and coverage (`/_extproc/canaries`, `chicane audit-coverage`)

`GET /_extproc/canaries` lists your canaries, and the Prometheus gauge `extproc_canary_armed{policy,decoy_id,decoy_type}` shows which are armed and which are degraded, so a broken decoy doesn't go unnoticed. The endpoint is off until you set `EXTPROC_ADMIN_TOKEN`, and needs `Authorization: Bearer <token>`. Limit the admin port `:9090` (`/metrics`) to a trusted cluster or VPC network. The Helm chart has a `NetworkPolicy` for this.

Run `chicane audit-coverage --min-percent 100 <policy.yaml>` in CI to score how many of the 7 kill-chain phases have a decoy. It also suggests paths that don't clash with yours. The report lists `trap_classes`, the step of an agent's loop each decoy works on (`read`, `reason`, `remember`, `act`, `delegate`, `report`). Trap classes are informational and never change `coverage_percent`.

#### Signs that give a decoy away (`chicane audit-stealth`)

`chicane audit-stealth <policy.yaml>` runs a list of checks for details that expose a decoy. One looks for words such as `honeypot` or `canary` in response bodies, headers and decoy paths. It decodes JWTs too and checks the header, claims and signature, including `\uXXXX` escapes. Add `--target <url>` to check a running deployment.

#### Attacker intel (`/_extproc/intel`, `chicane export-intel`)

Both export confirmed attackers for your WAF or SIEM. The endpoint is `GET /_extproc/intel?format=json|cloudflare|aws-waf|envoy-rbac|crowdsec|stix|txt&min_confidence=high`, with the Bearer `EXTPROC_ADMIN_TOKEN`. Records include IPs, CIDRs and JA4s, how far the attacker got (`trap_depth`), which lures they followed (`lure_placements`), a plain-English `summary` and `human_reasons`, and details of the attack tool. Cross-origin embeds, observe-mode hits and private IPs are left out.

With Valkey and a shared `EXTPROC_HASH_SALT`, replicas share the records in the background. Chicane encrypts them with AES-256-GCM, with keys tied to the salt generation, in a bounded ZSET and HASH. Valkey never holds a raw IP, and Chicane never runs `SCAN`. A cluster-wide `SET NX` prevents duplicate webhooks.

Set `EXTPROC_INTEL_WEBHOOK_URL` and `EXTPROC_INTEL_WEBHOOK_SECRET` to push confirmed high-confidence sightings in the background. Each one has a top-level `summary` and these headers: `X-Chicane-Timestamp`, `X-Chicane-Delivery-ID` (one per event), and `X-Chicane-Signature-V2: sha256=HMAC-SHA256(secret, "<timestamp>.<delivery_id>.<body>")`.

#### Log fields

Defense, entity-graph and async evaluator logs are JSON and share these fields:

- `defense.schema_version` (`"1.0"`), `defense.policy`, `defense.session`, `http.host` and `defense.decoy_id`.
- `defense.is_decoy` is `true` for every decoy, canary, labyrinth, shadow and decoy_vhost hit, including observe-mode sightings.
- `defense.rule_id` is the rule, decoy or check that fired. It is empty when none did.

Async evaluator logs also keep the model's advice apart from what Chicane did:

- `evaluator.model` and `evaluator.recommendation` (`contain`, `benign`, `acknowledged`).
- `evaluator.action_applied` (`phantom`, `shadow`, `advisory_only`, `none`).
- `evaluator.overridden` is `true` when the policy or mode kept a `contain` recommendation advisory.

#### Delegated KYA requests

`chicane kya-sign --principal <id> --scope <scopes>` (or `processor.SignKYAV2HeadersWithDelegation`) adds optional `X-KYA-Principal` and `X-KYA-Scope` headers to a KYA v2 signature. The MAC covers both. Delegated and undelegated signatures use separate domains, so nobody can strip or inject the claims.

A verified delegated request skips the deception stages and logs `kya.key_id` (up to 256 bytes), a salted `kya.principal_hash` (never the raw principal) and `kya.scope`. On writes protected by `entity_graph`, Cedar evaluates it with `context.kyaVerified`, `context.kyaKeyId`, `context.kyaPrincipal` and `context.kyaScope` before Chicane forwards it. KYA requests without delegation bypass checks as before.

---

## 5. Metrics and logs

`EXTPROC_ADMIN_ADDR` serves Prometheus metrics on `/metrics`. Every family tied to a policy has a `policy` label, with one policy or several:

- **Core RED & routing:** `extproc_requests_total{policy,mode}`, `extproc_request_duration_seconds{policy,phase}`, `extproc_host_fallback_total{default_policy}`
- **Actor attribution, bypasses, & CDN form proofs:** `extproc_actor_class_total{policy,class}`, `extproc_bypasses_total{policy,kind}` (`kya`, `monitor`, `scanner_allowlist`), `extproc_cdn_form_proofs_total{policy,stage,method,route}` (`minted`, `checked`, `verified`)
- **Detection & integrity signals:** `extproc_signals_total{policy,signal}` (`tls_name_mismatch`, `ja4_mutation`, `handmade_mozilla_ua`, `tool_read_scripts`, `spa_path_sweep`, `refused_post_burst`, `header_anomaly`, `several_signs`, `swarm_breadth`, `attack_wave`, `error_exploration`, `ip_intel_*`, `attacker_intel_*`, `shibboleth_disclosure`, `two_hop_error_leak`, `jwt_forgery`, `watermark_collision`, `upload_probe`, `ssrf_probe`, `mcp_invalid_params`, `oversized_body`, `body_expansion_limited`, `url_too_long`, `origin_verify_failure`)
- **Active deception & labyrinth:** `extproc_deceptions_total{policy,kind}` (`breadcrumb_*`, `canary_intercept`, `canary_replay`, `labyrinth_404`, `token_waster`, `shadow_response`, `shadow_write`, `near_miss_gate`, `synthetic_{auth,graphql,mcp,cloud}`, `intent_probe_{bait,disclosure}`, `decoy_vhost`, `cognitive_probe_{issued,confirmed}`, `delay_shed`, `drip_shed`), `extproc_estimated_attacker_tokens_burned_total{policy}`
- **Policy actions & cross-policy taint:** `extproc_actions_total{policy,source,outcome}` (`cel/*`, `decision_bus/enforced`, `ja4_campaign/*`, `entity_graph/{hold,eval_error,missing_account}`, `patient_zero/voided`, `block/enforced`), `extproc_cross_policy_taint_total{policy,source_policy}`
- **Tier-2 async evaluator:** `extproc_async_eval_events_total{policy,event}` (`enforced`, `advisory`, `benign`, `acknowledged`, `error`, `confirmation`, `retry`, `fallback`, `rate_limited`, `circuit_open`), `extproc_async_eval_duration_seconds{policy}`
- **Storage, Valkey client, mirrors, & webhooks:** `extproc_storage_events_total{policy,subsystem,kind}` (`redis/error`, `redis_timeout/<op>`, `redis_drop/<keykind>`, `redis_pool/{conn_opened,miss,timeout,conn_removed}`, `mirror_drop/{decision,entity_graph,swarm,attack_wave,intel}`, `entity_graph/eviction`, `intel/corrupt_read`, `intel_webhook/{sent,dropped,deduped,contended}`), `extproc_redis_operation_duration_seconds{policy,operation}`
- **Resident state & readiness gauges:** `extproc_state_entries{policy,store}` (`tracked_sessions`, `active_decisions`, `attacker_intel`, `entity_graph_nodes`, `entity_graph_records`, `redis_pool_connections`), `extproc_canary_armed{policy,decoy_id,decoy_type}`, `extproc_origin_verify_configured{policy}`, `extproc_watch_only{policy}` (`1` while [an operator has stopped trapping](deployment-guides.md#stop-trapping-or-allow-a-visitor))

### Structured log field mapping (OpenTelemetry / OCSF)

| Chicane JSON Log Field | OpenTelemetry Semantic Convention | OCSF (Detection Finding / HTTP Activity) |
| :--- | :--- | :--- |
| `defense.schema_version` | `event.schema_version` | `metadata.version` |
| `defense.policy` | `service.namespace` / custom policy | `metadata.product.feature.name` |
| `defense.session` | `session.id` (pseudonymized) | `actor.session.uid` |
| `http.method` / `http.path` / `http.host` | `http.request.method` / `url.path` / `server.address` | `http_request.http_method` / `http_request.url.path` / `dst_endpoint.hostname` |
| `defense.action` / `defense.rule_id` | `security.rule.name` / `security.rule.uuid` | `finding_info.title` / `finding_info.uid` |
| `kya.key_id` / `kya.principal_hash` / `kya.scope` | `gen_ai.agent.id` / `enduser.pseudo.id` / `auth.scope` | `actor.app_uid` / `actor.user.uid` / `actor.authorizations` |
| `evaluator.model` / `evaluator.mean_risk` | `gen_ai.response.model` / risk score | `analytic.name` / `confidence_score` |
| `evaluator.recommendation` / `evaluator.action_applied` / `evaluator.overridden` | Advisory verdict vs. enforced disposition | `disposition` / `action` / override flag |
