# Envoy `ext_proc` quickstart (zero-Redis default)

Run **Chicane** behind real **Envoy Proxy** locally in one command without Redis or Valkey.

## 1. Local Docker Compose (Envoy Proxy + `chicane serve`)

```bash
# Start Envoy (:8080) -> chicane gRPC (:50051, admin :9090) -> demo-upstream (:3000)
task envoy:up
# or directly:
docker compose -f deploy/envoy/docker-compose.yml up --build -d

# Exercise benign passthrough, /.env canary, paginated labyrinth, GraphQL mutation probe, and /_chicane/proof:
task demo:attack

# Tear down:
task envoy:down
```

### Optional multi-replica state sync (`--profile valkey`)

Single-node deployments keep all session, canary, labyrinth, and 64-shard entity-graph state in bounded in-memory LRUs (`REDIS_ADDR=""`). To enable cross-replica Valkey mirroring locally:

```bash
REDIS_ADDR=redis://valkey:6379 \
  docker compose -f deploy/envoy/docker-compose.yml --profile valkey up --build -d
```

### Optional async scoring webhook (`EVALUATOR_PROVIDER=webhook`)

```bash
EVALUATOR_PROVIDER=webhook \
EVALUATOR_BASE_URL=https://scorer.example.com/v1/evaluate \
EVALUATOR_MODE=observe \
EVALUATOR_API_KEY="$EVALUATOR_API_KEY" \
  docker compose -f deploy/envoy/docker-compose.yml up --build -d
```

## 2. Single-container `docker run`

Pull from GHCR (`ghcr.io/manifold-security/chicane:latest`) or build locally (`docker build -t chicane:local .`), then run either as an Envoy `ext_proc` gRPC server or as a standalone HTTP reverse proxy without Redis:

```bash
# Mode A: Envoy ext_proc gRPC filter on :50051
docker run --rm -p 127.0.0.1:50051:50051 -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=shadow \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  -v "$PWD/policies/local_demo.yaml:/etc/chicane/policies/site.yaml:ro" \
  -e POLICY_PATH=/etc/chicane/policies/site.yaml \
  ghcr.io/manifold-security/chicane:latest serve

# Mode B: Standalone HTTP reverse proxy in front of any local upstream
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=shadow \
  -e PROXY_UPSTREAM_URL=http://host.docker.internal:3000 \
  -e POLICY_PATH=/etc/chicane/policies/local_demo.yaml \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/manifold-security/chicane:latest proxy
```

## 3. Kubernetes & Envoy Gateway

- **Minimal manifest (zero-Redis single replica):** Apply [`kubernetes-envoy-gateway.yaml`](./kubernetes-envoy-gateway.yaml) after creating `Secret/chicane-secrets` (`EXTPROC_HASH_SALT` and `EXTPROC_CDN_ATTESTATION_SECRET`) and pointing `EnvoyExtensionPolicy.spec.targetRefs` at your `HTTPRoute`.
- **OCI Helm chart (`extproc`, `proxy`, or `forward-auth`):** Install [`charts/chicane/`](../../charts/chicane/README.md) from `oci://ghcr.io/manifold-security/charts/chicane`.
- **Other deployment topologies (NGINX, Traefik, Caddy, HAProxy, systemd):** See [`docs/deployment-guides.md`](../../docs/deployment-guides.md).

## Files in this directory

- [`docker-compose.yml`](./docker-compose.yml): local Envoy + `chicane serve` + demo origin stack (`valkey` optional via `--profile valkey`).
- [`envoy.compose.yaml`](./envoy.compose.yaml): Envoy v3 bootstrap wired to `extproc:50051` (`failure_mode_allow: true`, `message_timeout: 0.05s`, `allow_mode_override: true`, headers-only default).
- [`envoy.yaml`](./envoy.yaml): host-loopback Envoy v3 bootstrap (`host.docker.internal:50051` / `:8081`) used by `go test -tags=integration` (`envoytest`).
- [`kubernetes-envoy-gateway.yaml`](./kubernetes-envoy-gateway.yaml): reference Kubernetes `Deployment`, `Service`, and Envoy Gateway `EnvoyExtensionPolicy`.
