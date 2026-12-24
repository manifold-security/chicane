# Chicane Helm chart

Installs [Chicane](https://github.com/manifold-security/chicane) on Kubernetes (`>= 1.26`) from GitHub Container Registry (`oci://ghcr.io/manifold-security/charts/chicane`).

One chart supports all three deployment topologies via `deploymentMode`:

1. `extproc` (default): Envoy Proxy, Envoy Gateway, or Istio gRPC `ext_proc` filter on `:50051`.
2. `proxy`: Standalone HTTP reverse proxy on `:8080` in front of your upstream Kubernetes `Service`.
3. `forward-auth`: HTTP `ForwardAuth` subrequest server on `:8082` for `ingress-nginx` (`auth-url`), Traefik (`ForwardAuth`), Caddy, or HAProxy.

## Install in observe mode (zero secrets required)

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace
```

Without `--version`, Helm installs the latest chart release. Pin `--version X.Y.Z` in production.

Verify live stats:

```bash
kubectl -n chicane port-forward deploy/chicane 9090:9090
curl -sS http://127.0.0.1:9090/_extproc/stats
```

## Enable active shadow deception (`shadow` mode)

Every mode but `observe` requires a `>= 32`-character `EXTPROC_HASH_SALT` in a Kubernetes `Secret` so session watermarks, canary tokens, and KYA v2 signatures stay consistent across replicas:

```bash
kubectl -n chicane create secret generic chicane-secrets \
  --from-literal=EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  --from-literal=EXTPROC_ADMIN_TOKEN="$(openssl rand -hex 24)"

helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets
```

## Deploy in standalone reverse-proxy mode (`deploymentMode=proxy`)

Put Chicane directly in front of an existing Kubernetes `Service` without Envoy:

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace \
  --set deploymentMode=proxy \
  --set proxy.upstreamUrl=http://my-app.default.svc.cluster.local:3000 \
  --set-json 'networkPolicy.egressAllowedNamespaces=["istio-system","default"]' \
  --set-json 'networkPolicy.egressExtraPorts=[3000]'
```

## Deploy in ForwardAuth mode (`deploymentMode=forward-auth`)

Use Chicane with `ingress-nginx` or Traefik `ForwardAuth`:

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace \
  --set deploymentMode=forward-auth \
  --set forwardAuth.trustedXffHops=1
```

Then annotate your NGINX `Ingress`:

```yaml
metadata:
  annotations:
    nginx.ingress.kubernetes.io/auth-url: "http://chicane.chicane.svc.cluster.local:8082/auth"
    nginx.ingress.kubernetes.io/auth-response-headers: "X-Schema-Contract"
```

## Attach to an Envoy Gateway `HTTPRoute`

When Envoy Gateway (`gateway.envoyproxy.io/v1alpha1`) is installed, the chart can render the `EnvoyExtensionPolicy` and cross-namespace `ReferenceGrant` for you:

```yaml
extproc:
  mode: shadow
  policyPath: /etc/chicane/policies/saas_scanner_site.yaml

secret:
  existingSecret: chicane-secrets

referenceGrant:
  enabled: true
  fromNamespaces:
    - default

extensionPolicies:
  - name: app-chicane
    enabled: true
    namespace: default
    targetRouteName: app-public-route
    failOpen: true
    messageTimeout: 50ms
```

## Key values

| Key | Default | Description |
| --- | --- | --- |
| `deploymentMode` | `extproc` | `extproc` (Envoy gRPC `:50051`), `proxy` (HTTP reverse proxy `:8080`), or `forward-auth` (`:8082`). |
| `replicaCount` | `2` | Pod replica count when `autoscaling.enabled=false`. |
| `extproc.mode` | `observe` | `observe`, `challenge`, `decoy_alert`, `block`, or `shadow`. |
| `extproc.policyPath` | `""` (`saas_scanner_site.yaml` in `extproc`/`proxy`, `forwardAuth.policyPath` in `forward-auth`) | Explicit primary policy path override inside the image. |
| `extproc.extraPolicyPaths` | `[]` | Additional policy paths routed by `hosts`. |
| `extproc.customPolicyYaml` | `""` | Inline single-file YAML policy mounted via ConfigMap. |
| `proxy.upstreamUrl` | `""` | Target origin URL (required when `deploymentMode=proxy`). |
| `forwardAuth.blockStatus` | `403` | 4xx block status for `deploymentMode=forward-auth`. |
| `forwardAuth.policyPath` | `/etc/chicane/policies/forward_auth_example.yaml` | Default headers-only policy path when `deploymentMode=forward-auth`. |
| `valkey.addr` | `""` | Optional Valkey or Redis address (`redis://host:6379` or `rediss://...`). |
| `secret.existingSecret` | `""` | Existing Kubernetes `Secret` mounted via `envFrom`. |
| `secret.create` | `false` | Create a Kubernetes `Secret` from `secret.data`. |
| `evaluator.provider` | `none` | `none` or `webhook` (`EVALUATOR_BASE_URL` HTTPS scoring receiver). |
| `intelWebhook.url` | `""` | Optional HTTPS receiver for HMAC-signed confirmed attacker intel. |
| `networkPolicy.enabled` | `true` | Restrict pod ingress to gateway/monitoring namespaces and block IMDS egress (`egressAllowedNamespaces` defaults to `["istio-system"]`). |
| `monitoring.podMonitor.enabled` | `false` | Create a Prometheus Operator `PodMonitor` scraping `:9090/metrics`. |

## Upgrading from 0.1.0 to 0.2.0

- **Default policy:** When `extproc.policyPath` is unset (`""`), `extproc` and `proxy` modes now default to `/etc/chicane/policies/saas_scanner_site.yaml` instead of `/etc/chicane/policies/local_demo.yaml` so `observe` installs boot without `EXTPROC_CDN_ATTESTATION_SECRET`, and `forward-auth` mode defaults to `forwardAuth.policyPath` (`/etc/chicane/policies/forward_auth_example.yaml`). Set `extproc.policyPath=/etc/chicane/policies/local_demo.yaml` explicitly if an existing release relied on `local_demo.yaml`.
- **Container name:** The pod container keeps the `0.1.0` name `extproc` when `deploymentMode=extproc`, and uses `chicane` in the new `proxy` and `forward-auth` modes.
- **Istio egress:** `networkPolicy.egressAllowedNamespaces` defaults to `["istio-system"]` to preserve the Istio Ambient ztunnel return path. Keep `"istio-system"` in the list when overriding `egressAllowedNamespaces` on Istio clusters.
