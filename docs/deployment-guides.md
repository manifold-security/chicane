# Deployment guides

Chicane runs as one self-contained Go binary (`chicane`) across three network modes, plus an embeddable Go package (`guardapp`). Every mode runs with in-memory bounded LRUs out of the box (`REDIS_ADDR=""`). Add Valkey or Redis only when you run multiple replicas that need shared session, canary, and entity-graph state.

## Choosing a deployment model

| Mode | Subcommand | What sits in front | Pipeline coverage | Typical p99 overhead |
| --- | --- | --- | --- | --- |
| Standalone reverse proxy | `chicane proxy` | ALB, CloudFront, Cloudflare, L4 LB, or direct | Full request headers, buffered protected-write bodies, GraphQL normalization, response form-proofs, watermarks, Cedar holds | `< 1.5 ms` |
| Envoy `ext_proc` filter | `chicane serve` | Envoy Proxy, Envoy Gateway, Istio | Full request headers, dynamic per-route body buffering (`allow_mode_override`), response headers, watermarks, Cedar holds | `< 2.5 ms` |
| HTTP ForwardAuth | `chicane forward-auth` | NGINX `auth_request`, Traefik `ForwardAuth`, Caddy `forward_auth`, HAProxy | Headers-only: CEL rules, canary decoys, labyrinth triggers, Valkey Decision Bus, KYA v2 signatures | `< 1.0 ms` |
| Custom Go binary | `guardapp.Execute(...)` | Any of the three modes above | Full pipeline plus custom in-process `processor.AsyncEvaluator` providers | Same as chosen mode |

### Modes

| `EXTPROC_MODE` | Decoys and breadcrumbs | Labyrinths | Real routes |
| --- | --- | --- | --- |
| `observe` | Log only | Log only | Untouched |
| `challenge` | Served | Log only | Risky writes get a `422` probe or are refused |
| `decoy_alert` | Served | Served | Untouched, except that a `decoy` or `labyrinth` rule answers what it matches |
| `block` | Off | Off | `403` wherever `shadow` would send a fake answer |
| `shadow` | Served | Served | Flagged writes and reads get a fake answer |

`block` treats a planted token as evidence only: it logs the replay and refuses nothing for it. A `decoy_vhost` host has no backend, so in `block` it answers `403`.

### Rollout order (`observe` -> `challenge` -> `shadow`)

Start every new site in `EXTPROC_MODE=observe`. In `observe` mode, Chicane never alters status codes, headers, or bodies, requires zero secrets, and still emits structured JSON logs plus Prometheus counters on `:9090/metrics`.

Once `/_extproc/stats` confirms `0` unexpected triggers on real traffic, provision `EXTPROC_HASH_SALT` (`>= 32` characters) and switch to `EXTPROC_MODE=shadow` so canary hits, unverified protected writes, and labyrinth routes receive synthetic `200 OK` responses while clean browser traffic continues straight to your origin.

### Header names that origins fold

Origins that map header names to CGI variables read several spellings as one header: PHP, WSGI and Rack read `X_Debug_Token` as `X-Debug-Token`, and PHP reads `X.Debug.Token` that way too. A rule on `header(headers, "x-debug-token")` matches only the hyphen spelling, so the others must not reach the origin. Write header names with hyphens in policies.

| Deployment | Header names with `_` or `.` |
|---|---|
| `chicane proxy` | Dropped before forwarding, with every other name that is not letters, digits and `-`. Rules still see them under their own name, e.g. `"x_debug_token" in headers`. `LOG_LEVEL=debug` logs the dropped names |
| Envoy (`deploy/envoy/envoy.yaml`) | Dropped before rules run, likewise: `headers_with_underscores_action: DROP_HEADER` for `_`, the `header_mutation` filter for the rest |
| Envoy Gateway | A request with `_` in a header name is rejected by default (`ClientTrafficPolicy` `headers.withUnderscoresAction`). That setting does not cover `.` |
| Istio and other Envoy-based gateways | Envoy forwards both unless the gateway configures it otherwise |
| `chicane forward-auth` | Not removed: Chicane answers only the auth subrequest, so the fronting proxy must drop them. NGINX drops both by default, and Caddy does from 2.11.6. HAProxy drops both with `option http-restrict-req-hdr-names delete`. Traefik drops both with `aliasHeadersStrategy: delete` (3.7.12+); on 3.6, `underscoreHeadersStrategy: delete` drops `_` and still forwards `.` |

---

## 1. Standalone HTTP reverse proxy (`chicane proxy`)

Use `chicane proxy` when you want the full active-defense pipeline without running Envoy.

### Single Docker container

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=shadow \
  -e EXTPROC_ADMIN_ADDR=:9090 \
  -e PROXY_UPSTREAM_URL=http://host.docker.internal:3000 \
  -e POLICY_PATH=/etc/chicane/policies/local_demo.yaml \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/manifold-security/chicane:latest proxy
```

### Docker Compose (with optional Valkey)

The root [`docker-compose.yml`](../docker-compose.yml) boots `chicane proxy` on `127.0.0.1:8080` (admin on `127.0.0.1:9090`) in front of a demo upstream:

```bash
# Single-node in-memory state (no Valkey container started):
docker compose up --build -d

# Multi-replica state mirroring with Valkey:
REDIS_ADDR=redis://valkey:6379 docker compose --profile valkey up --build -d
```

### Bare Linux binary & systemd service

Download the signed release tarball from [GitHub Releases](https://github.com/manifold-security/chicane/releases), verify `SHA256SUMS`, and install `/usr/local/bin/chicane`:

```ini
# /etc/systemd/system/chicane.service
[Unit]
Description=Chicane reverse proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
EnvironmentFile=/etc/chicane/chicane.env
ExecStart=/usr/local/bin/chicane proxy
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
```

Example `/etc/chicane/chicane.env`:

```dotenv
EXTPROC_MODE=shadow
PROXY_LISTEN_ADDR=127.0.0.1:8080
PROXY_UPSTREAM_URL=http://127.0.0.1:3000
EXTPROC_ADMIN_ADDR=127.0.0.1:9090
POLICY_PATH=/etc/chicane/site.yaml
EXTPROC_HASH_SALT=replace-with-at-least-32-random-hex-chars
```

### Multi-host routing and zero-upstream decoy subdomains

To serve multiple virtual hosts (including fake `staging-api.*` or `internal-admin.*` honeypot subdomains with `decoy_vhost.enabled: true` that never touch an upstream server), pass comma-separated secondary policies in `EXTRA_POLICY_PATHS` and enable `PROXY_PRESERVE_HOST=true`:

```bash
chicane scaffold-decoy --from-url https://app.example.com --out policies/staging_decoy.yaml

EXTPROC_MODE=shadow \
EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
PROXY_UPSTREAM_URL=http://127.0.0.1:3000 \
PROXY_PRESERVE_HOST=true \
POLICY_PATH=policies/saas_scanner_site.yaml \
EXTRA_POLICY_PATHS=policies/staging_decoy.yaml \
chicane proxy
```

---

## 2. NGINX, Traefik, Caddy, and HAProxy (`chicane forward-auth`)

Use `chicane forward-auth` when you already terminate HTTP in NGINX, Traefik, Caddy, or HAProxy and want subrequest gating without putting another proxy hop in the data path.

### What `forward-auth` covers vs `proxy` / `serve`

`forward-auth` sees only incoming request headers on an internal subrequest (`127.0.0.1:8082`). It runs CEL rules, high-confidence canary path detection, labyrinth route detection, Valkey Decision Bus lookups, and KYA v2 header verification, returning `200 OK` to allow or `403` (`FORWARD_AUTH_BLOCK_STATUS`) when a trap or policy triggers.

Because `forward-auth` never receives request bodies or origin responses, startup rejects policies that declare `routing.protected_writes`, `form_render_routes`, `cdn_form_proof`, `near_miss_gate`, `synthetic_auth_trap`, `synthetic_graphql_trap`, or `synthetic_mcp_trap`. Start from [`policies/forward_auth_example.yaml`](../policies/forward_auth_example.yaml), or switch to `chicane proxy` / `chicane serve` if you want synthetic `200 OK` decoy bodies and shadow CRUD writes.

```bash
EXTPROC_MODE=shadow \
EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
POLICY_PATH=policies/forward_auth_example.yaml \
FORWARD_AUTH_LISTEN_ADDR=127.0.0.1:8082 \
FORWARD_AUTH_BLOCK_STATUS=403 \
chicane forward-auth
```

### Required ingress header stripping

`forward-auth` reads forwarded metadata headers rather than the loopback socket address. Your fronting proxy **must** overwrite the 5 canonical `X-Forwarded-*` headers from trusted connection state and strip the remaining 9 fallback/JA4 aliases from client requests:

- Overwrite: `X-Forwarded-Host`, `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Proto`, `X-Forwarded-For`
- Strip from untrusted clients: `X-Original-Host`, `X-Original-Method`, `X-Original-URI`, `X-Original-Url`, `X-Real-IP`, `X-Envoy-External-Address`, `X-JA4`, `X-TLS-JA4`, `CloudFront-Viewer-JA4-Fingerprint`

### NGINX (`auth_request`)

Keep `FORWARD_AUTH_BLOCK_STATUS` set to `403` or `401` (NGINX turns any other subrequest status into `500 Internal Server Error`).

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    location = /_chicane/auth {
        internal;
        proxy_pass http://127.0.0.1:8082/;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";

        proxy_set_header X-Forwarded-Host   $host;
        proxy_set_header X-Forwarded-Method $request_method;
        proxy_set_header X-Forwarded-Uri    $request_uri;
        proxy_set_header X-Forwarded-Proto  $scheme;
        proxy_set_header X-Forwarded-For    $proxy_add_x_forwarded_for;

        proxy_set_header X-Original-Host                   "";
        proxy_set_header X-Original-Method                 "";
        proxy_set_header X-Original-URI                    "";
        proxy_set_header X-Original-Url                    "";
        proxy_set_header X-Real-IP                         "";
        proxy_set_header X-Envoy-External-Address          "";
        proxy_set_header X-JA4                             "";
        proxy_set_header X-TLS-JA4                         "";
        proxy_set_header CloudFront-Viewer-JA4-Fingerprint "";
    }

    location / {
        auth_request /_chicane/auth;
        proxy_pass http://127.0.0.1:3000;
    }
}
```

### Traefik (`ForwardAuth` middleware)

See [`deploy/traefik/`](../deploy/traefik/) for a runnable Docker Compose example.

```yaml
http:
  middlewares:
    strip-chicane-aliases:
      headers:
        customRequestHeaders:
          X-Original-Host: ""
          X-Original-Method: ""
          X-Original-URI: ""
          X-Original-Url: ""
          X-Real-IP: ""
          X-Envoy-External-Address: ""
          X-JA4: ""
          X-TLS-JA4: ""
          CloudFront-Viewer-JA4-Fingerprint: ""
    chicane-forward-auth:
      forwardAuth:
        address: "http://127.0.0.1:8082/"
        trustForwardHeader: false
        authResponseHeaders:
          - "X-Chicane-Decision"
  routers:
    app:
      rule: "Host(`app.example.com`)"
      middlewares:
        - strip-chicane-aliases
        - chicane-forward-auth
      service: app-origin
```

### Caddy (`forward_auth`)

See [`deploy/caddy/`](../deploy/caddy/) for a runnable Docker Compose example.

```caddyfile
app.example.com {
    forward_auth 127.0.0.1:8082 {
        uri /
        header_up X-Forwarded-Host {http.request.host}
        header_up X-Forwarded-Method {http.request.method}
        header_up X-Forwarded-Uri {http.request.uri}
        header_up X-Forwarded-Proto {http.request.scheme}
        header_up X-Forwarded-For {http.request.remote.host}
        header_up -X-Original-Host
        header_up -X-Original-Method
        header_up -X-Original-URI
        header_up -X-Original-Url
        header_up -X-Real-IP
        header_up -X-Envoy-External-Address
        header_up -X-JA4
        header_up -X-TLS-JA4
        header_up -CloudFront-Viewer-JA4-Fingerprint
    }
    reverse_proxy 127.0.0.1:3000
}
```

### HAProxy (`http-request` subrequest via `haproxy-auth-request` or Lua)

Strip client-supplied aliases at the top of your `frontend` before invoking your auth subrequest:

```haproxy
frontend https_in
    bind :443 ssl crt /etc/haproxy/certs/app.pem
    http-request del-header X-Original-Host
    http-request del-header X-Original-Method
    http-request del-header X-Original-URI
    http-request del-header X-Original-Url
    http-request del-header X-Real-IP
    http-request del-header X-Envoy-External-Address
    http-request del-header X-JA4
    http-request del-header X-TLS-JA4
    http-request del-header CloudFront-Viewer-JA4-Fingerprint
    http-request set-header X-Forwarded-Host   %[req.hdr(Host)]
    http-request set-header X-Forwarded-Method %[method]
    http-request set-header X-Forwarded-Uri    %[capture.req.uri]
    http-request set-header X-Forwarded-Proto  https
    option forwardfor
    http-request lua.auth-request chicane_auth /
    http-request deny if ! { var(txn.auth_response_successful) -m bool }
    default_backend app_origin

backend chicane_auth
    server local 127.0.0.1:8082 check
```

---

## 3. Envoy Proxy and Envoy Gateway (`chicane serve`)

`chicane serve` implements Envoy's v3 External Processing (`ext_proc`) gRPC protocol on `:50051`. Static assets and normal GETs run headers-only (`request_body_mode: NONE`), while protected mutation routes dynamically request `BUFFERED` body inspection via `allow_mode_override: true`.

### Local Envoy Docker Compose

```bash
docker compose -f deploy/envoy/docker-compose.yml up --build -d
task demo:attack
docker compose -f deploy/envoy/docker-compose.yml down
```

### Standalone Envoy `http_filters` configuration

See [`deploy/envoy/envoy.compose.yaml`](../deploy/envoy/envoy.compose.yaml) for a complete bootstrap, which also drops [header names that origins fold](#header-names-that-origins-fold). The minimal filter block is:

```yaml
http_filters:
  - name: envoy.filters.http.ext_proc
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
      grpc_service:
        envoy_grpc:
          cluster_name: chicane_extproc
        timeout: 0.25s
      failure_mode_allow: true
      message_timeout: 0.05s
      allow_mode_override: true
      processing_mode:
        request_header_mode: SEND
        response_header_mode: SEND
        request_body_mode: NONE
        response_body_mode: NONE
        request_trailer_mode: SKIP
        response_trailer_mode: SKIP
```

### Plain Kubernetes + Envoy Gateway manifest

If you do not use Helm, apply [`deploy/envoy/kubernetes-envoy-gateway.yaml`](../deploy/envoy/kubernetes-envoy-gateway.yaml) after creating `Secret/chicane-secrets` and setting `spec.targetRefs` on the `EnvoyExtensionPolicy` to your `HTTPRoute`.

---

## 4. Kubernetes OCI Helm chart (`charts/chicane`)

The OCI Helm chart (`oci://ghcr.io/manifold-security/charts/chicane`) deploys a distroless, read-only-rootfs, non-root `Deployment` with dedicated `/healthz` + `/readyz` probes (`:8081`), `PodDisruptionBudget`, `NetworkPolicy`, optional `HorizontalPodAutoscaler`, optional `PodMonitor`, and native Kubernetes `Secret` support (no External Secrets CRDs required).

Full value documentation lives in [`charts/chicane/README.md`](../charts/chicane/README.md).

### Mode A: Envoy Gateway / Istio `ext_proc` (`deploymentMode=extproc`)

```bash
kubectl -n chicane create namespace chicane
kubectl -n chicane create secret generic chicane-secrets \
  --from-literal=EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  --from-literal=EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)"

helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane \
  --set deploymentMode=extproc \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets
```

### Mode B: Standalone reverse proxy (`deploymentMode=proxy`)

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace \
  --set deploymentMode=proxy \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets \
  --set proxy.upstreamUrl=http://my-app.default.svc.cluster.local:3000 \
  --set-json 'networkPolicy.egressAllowedNamespaces=["istio-system","default"]' \
  --set-json 'networkPolicy.egressExtraPorts=[3000]'
```

### Mode C: `ingress-nginx` or Traefik `ForwardAuth` (`deploymentMode=forward-auth`)

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace \
  --set deploymentMode=forward-auth \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets \
  --set forwardAuth.trustedXffHops=1
```

### Multi-replica Valkey state and Prometheus scraping

Add `--set valkey.addr=redis://valkey.chicane.svc.cluster.local:6379` to synchronize active decisions, canary replays, 404 attack-wave taint, hourly record limits, and Cedar entity-graph counts across pods, and `--set monitoring.podMonitor.enabled=true` if you run Prometheus Operator.

---

## 5. Webhooks, SIEM/WAF export, KYA signing, and Go embedding

### Optional async scoring webhook (`EVALUATOR_PROVIDER=webhook`)

Chicane never calls external networks on the request path. When you configure `EVALUATOR_PROVIDER=webhook`, ambiguous sessions send a bounded `processor.ClusterSnapshot` JSON payload asynchronously to your HTTPS scoring receiver (`EVALUATOR_BASE_URL`).

- Return `200 OK` with `{"mean_risk": 0.90, "ai_attribution": 0.92, "archetype": "scanner"}` to feed a session verdict back into the Decision Bus (enforced when `EVALUATOR_MODE=enforce`, logged only when `EVALUATOR_MODE=observe`).
- Return `202 Accepted` or `204 No Content` to treat the webhook as a pure telemetry sink.

### Confirmed attacker intel export (Cloudflare, AWS WAF, Envoy, CrowdSec, STIX)

Export confirmed decoy/replay attacker IPs, CIDRs, and JA4 fingerprints (excluding observe-mode hits, private IPs, and cross-origin browser embeds) on demand or push them continuously over HMAC-signed webhooks:

```bash
# Pull confirmed high-confidence indicators in your WAF's native format:
EXTPROC_ADMIN_TOKEN="$ADMIN_TOKEN" \
  chicane export-intel --admin-url http://127.0.0.1:9090 --format cloudflare --min-confidence high

# Or stream sightings automatically via EXTPROC_INTEL_WEBHOOK_URL + EXTPROC_INTEL_WEBHOOK_SECRET
# (verify the X-Chicane-Signature-V2 HMAC header and deduplicate on X-Chicane-Delivery-ID).
```

### Allowlisting customer security scanners & pentests (`scanner_allowlist`)

Third-party vulnerability scanners (Qualys, Tenable, Burp, Nuclei) and authorized pentest firms cannot sign per-request `X-KYA-*` headers. Configure `scanner_allowlist` in your site policy so they receive real origin responses instead of tripping decoys:

```yaml
scanner_allowlist:
  cidrs:
    - "198.51.100.0/24"
  allow_token_header: true   # optional: verify stripped X-Chicane-Scanner-Token via EXTPROC_SCANNER_TOKENS
  require_both: false        # set true to require BOTH CIDR match and valid X-Chicane-Scanner-Token
```

CIDR-only allowlists work across `proxy`, `serve`, and `forward-auth`. When `allow_token_header: true` is enabled, provide `EXTPROC_SCANNER_TOKENS='{"qualys":"<>=32-char-secret>"}'` (or policy-scoped `EXTPROC_SCANNER_POLICY_TOKENS`); Chicane strips `X-Chicane-Scanner-Token` before forwarding upstream and logs `authorized_scanner_bypass` with `defense.is_decoy: false`.

### Know-Your-Agent (`KYA` v2) cryptographic bypass

Let authorized internal bots, synthetic monitors, and partner CLIs sign requests so they never trip write gates or traps:

```bash
EXTPROC_KYA_SECRET="$PARTNER_SHARED_SECRET" \
  chicane kya-sign \
  --policy local-demo \
  --key-id partner-ci \
  --method POST \
  --authority app.example.com \
  --path /api/payout \
  --body '{"amount":100}' \
  --format curl
```

Signatures are accepted for 60 seconds on either side of the server clock. A request with a valid signature outside that window gets no bypass. Chicane logs `kya_timestamp_out_of_window` with the clock offset, or `kya_body_timestamp_expired` when the signature expired while the body was arriving. In `shadow` and `block` modes, a write that would get the `idempotency_key` probe gets `401 signature_timestamp_out_of_window` instead. Decoys, rules and holds that act on other evidence still apply.

### Embedding Chicane in your own Go binary (`guardapp`)

If you want to run private ML/LLM session evaluators, custom providers, or internal telemetry hooks without maintaining a fork, wrap `guardapp.Execute` in a tiny `main.go`:

```go
package main

import (
	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/guardapp"
	"github.com/manifold-security/chicane/processor"
)

func main() {
	guardapp.Execute(guardapp.Options{
		BinaryName:         "custom-chicane",
		SupportedProviders: []string{config.ProviderNone, config.ProviderWebhook, "custom-scorer"},
		NewEvaluator: func(cfg config.Config) (processor.AsyncEvaluator, error) {
			// Return your custom processor.AsyncEvaluator (and optionally implement
			// guardapp.ModelSwitchableEvaluator / processor.PolicyRubricAwareEvaluator).
			return newCustomScorer(cfg)
		},
	})
}
```
