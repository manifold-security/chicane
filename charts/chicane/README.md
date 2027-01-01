# Chicane Helm chart

Installs [Chicane](https://github.com/manifold-security/chicane) on Kubernetes (`>= 1.26`) from GitHub Container Registry (`oci://ghcr.io/manifold-security/charts/chicane`).

`deploymentMode` picks one of three setups:

1. `extproc` (default): a gRPC `ext_proc` filter on `:50051` for Envoy Proxy, Envoy Gateway or Istio.
2. `proxy`: a standalone HTTP reverse proxy on `:8080` in front of your Kubernetes `Service`.
3. `forward-auth`: an HTTP `ForwardAuth` server on `:8082` for `ingress-nginx` (`auth-url`), Traefik (`ForwardAuth`), Caddy or HAProxy.

## Install in observe mode (no secrets needed)

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace
```

Without `--version`, Helm installs the latest chart release. Pin `--version X.Y.Z` in production.

Check that it's counting traffic:

```bash
kubectl -n chicane port-forward deploy/chicane 9090:9090
curl -sS http://127.0.0.1:9090/_extproc/stats
```

## Turn the decoys on (`shadow` mode)

Every mode but `observe` needs an `EXTPROC_HASH_SALT` of `>= 32` characters in a Kubernetes `Secret`. It keeps session watermarks, canary tokens and KYA v2 signatures the same on every replica:

```bash
kubectl -n chicane create secret generic chicane-secrets \
  --from-literal=EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  --from-literal=EXTPROC_ADMIN_TOKEN="$(openssl rand -hex 24)"

helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets
```

## Run as a reverse proxy (`deploymentMode=proxy`)

This puts Chicane directly in front of an existing Kubernetes `Service`, without Envoy:

```bash
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace \
  --set deploymentMode=proxy \
  --set proxy.upstreamUrl=http://my-app.default.svc.cluster.local:3000 \
  --set-json 'networkPolicy.egressAllowedNamespaces=["istio-system","default"]' \
  --set-json 'networkPolicy.egressExtraPorts=[3000]'
```

## Run with ForwardAuth (`deploymentMode=forward-auth`)

For `ingress-nginx` or Traefik `ForwardAuth`:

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

With Envoy Gateway (`gateway.envoyproxy.io/v1alpha1`) installed, the chart can create the `EnvoyExtensionPolicy` and cross-namespace `ReferenceGrant` for you:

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
| `extproc.policyPath` | `""` (`saas_scanner_site.yaml` in `extproc`/`proxy`, `forwardAuth.policyPath` in `forward-auth`) | Path of the main policy inside the image. |
| `extproc.extraPolicyPaths` | `[]` | More policy paths, chosen by `hosts`. |
| `extproc.customPolicyYaml` | `""` | A single-file YAML policy, mounted from a ConfigMap. |
| `proxy.upstreamUrl` | `""` | Target origin URL (required when `deploymentMode=proxy`). |
| `forwardAuth.blockStatus` | `403` | 4xx block status for `deploymentMode=forward-auth`. |
| `forwardAuth.policyPath` | `/etc/chicane/policies/forward_auth_example.yaml` | Default headers-only policy path when `deploymentMode=forward-auth`. |
| `valkey.addr` | `""` | Optional Valkey or Redis address (`redis://host:6379` or `rediss://...`). |
| `secret.existingSecret` | `""` | Existing Kubernetes `Secret` mounted via `envFrom`. |
| `secret.create` | `false` | Create a Kubernetes `Secret` from `secret.data`. |
| `evaluator.provider` | `none` | `none` or `webhook` (an HTTPS scoring endpoint at `EVALUATOR_BASE_URL`). |
| `intelWebhook.url` | `""` | Optional HTTPS endpoint that receives confirmed attackers, signed with HMAC. |
| `networkPolicy.enabled` | `true` | Allow pod ingress only from gateway and monitoring namespaces, and block IMDS egress (`egressAllowedNamespaces` defaults to `["istio-system"]`). |
| `monitoring.podMonitor.enabled` | `false` | Create a Prometheus Operator `PodMonitor` scraping `:9090/metrics`. |

## Upgrading from 0.1.0 to 0.2.0

- The default policy changed. When `extproc.policyPath` is unset (`""`), `extproc` and `proxy` modes now use `/etc/chicane/policies/saas_scanner_site.yaml` instead of `/etc/chicane/policies/local_demo.yaml`, so `observe` installs start without `EXTPROC_CDN_ATTESTATION_SECRET`. `forward-auth` mode uses `forwardAuth.policyPath` (`/etc/chicane/policies/forward_auth_example.yaml`). If you relied on `local_demo.yaml`, set `extproc.policyPath=/etc/chicane/policies/local_demo.yaml`.
- The container is still called `extproc` when `deploymentMode=extproc`, as in `0.1.0`. In the new `proxy` and `forward-auth` modes it is called `chicane`.
- `networkPolicy.egressAllowedNamespaces` defaults to `["istio-system"]`, which keeps the Istio Ambient ztunnel return path open. On Istio clusters, keep `"istio-system"` in the list when you override it.
