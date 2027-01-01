# Envoy `ext_proc` quickstart

Run Chicane behind a real Envoy Proxy on your machine with one command. It doesn't need Redis or Valkey.

## 1. Docker Compose (Envoy and `chicane serve`)

```bash
# Start Envoy (:8080) -> chicane gRPC (:50051, admin :9090) -> demo-upstream (:3000)
task envoy:up
# or directly:
docker compose -f deploy/envoy/docker-compose.yml up --build -d

# Send normal traffic, then hit the /.env canary, a labyrinth, a GraphQL mutation probe and /_chicane/proof:
task demo:attack

# Stop it:
task envoy:down
```

### Share state between replicas (`--profile valkey`, optional)

A single node keeps its session, canary, labyrinth and entity-graph state in bounded memory (`REDIS_ADDR=""`). To share it between replicas through Valkey:

```bash
REDIS_ADDR=redis://valkey:6379 \
  docker compose -f deploy/envoy/docker-compose.yml --profile valkey up --build -d
```

### Score sessions with a webhook (`EVALUATOR_PROVIDER=webhook`, optional)

```bash
EVALUATOR_PROVIDER=webhook \
EVALUATOR_BASE_URL=https://scorer.example.com/v1/evaluate \
EVALUATOR_MODE=observe \
EVALUATOR_API_KEY="$EVALUATOR_API_KEY" \
  docker compose -f deploy/envoy/docker-compose.yml up --build -d
```

## 2. One container with `docker run`

Pull `ghcr.io/manifold-security/chicane:latest` or build it yourself (`docker build -t chicane:local .`). Run it as an Envoy `ext_proc` gRPC server or as an HTTP reverse proxy:

```bash
# Envoy ext_proc gRPC filter on :50051
docker run --rm -p 127.0.0.1:50051:50051 -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=shadow \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  -v "$PWD/policies/local_demo.yaml:/etc/chicane/policies/site.yaml:ro" \
  -e POLICY_PATH=/etc/chicane/policies/site.yaml \
  ghcr.io/manifold-security/chicane:latest serve

# HTTP reverse proxy in front of any local app
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=shadow \
  -e PROXY_UPSTREAM_URL=http://host.docker.internal:3000 \
  -e POLICY_PATH=/etc/chicane/policies/local_demo.yaml \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/manifold-security/chicane:latest proxy
```

## 3. Kubernetes and Envoy Gateway

- For one replica without Redis, create `Secret/chicane-secrets` (`EXTPROC_HASH_SALT` and `EXTPROC_CDN_ATTESTATION_SECRET`), point `EnvoyExtensionPolicy.spec.targetRefs` at your `HTTPRoute`, and apply [`kubernetes-envoy-gateway.yaml`](./kubernetes-envoy-gateway.yaml).
- For Helm, install [`charts/chicane/`](../../charts/chicane/README.md) from `oci://ghcr.io/manifold-security/charts/chicane`. It supports `extproc`, `proxy` and `forward-auth`.
- For NGINX, Traefik, Caddy, HAProxy or systemd, see the [deployment guides](../../docs/deployment-guides.md).

## Files in this directory

- [`docker-compose.yml`](./docker-compose.yml): Envoy, `chicane serve` and a demo app. `--profile valkey` adds `valkey`.
- [`envoy.compose.yaml`](./envoy.compose.yaml): the Envoy v3 config for that stack. It connects to `extproc:50051` with `failure_mode_allow: true`, `message_timeout: 0.05s` and `allow_mode_override: true`, and sends only headers by default.
- [`envoy.yaml`](./envoy.yaml): an Envoy v3 config that reaches the host (`host.docker.internal:50051` and `:8081`), used by `go test -tags=integration` (`envoytest`).
- [`kubernetes-envoy-gateway.yaml`](./kubernetes-envoy-gateway.yaml): an example Kubernetes `Deployment`, `Service` and Envoy Gateway `EnvoyExtensionPolicy`.
