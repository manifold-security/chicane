# Traefik `ForwardAuth` example

Runs Traefik (`127.0.0.1:8080`) with `chicane forward-auth` (`:8082`, admin `127.0.0.1:9090`) in front of `deploy/local/demo_upstream.py`.

```bash
# Start
docker compose -f deploy/traefik/docker-compose.yml up --build -d

# 1. Pass: upstream health endpoint -> 200 OK
curl -i http://127.0.0.1:8080/healthz

# 2. Decoy path blocked: /.env triggers dotenv-canary -> 403 Forbidden (X-Chicane-Decision: blocked)
curl -i http://127.0.0.1:8080/.env

# 3. Normal path allowed: benign page reaches demo-upstream -> 200 OK
curl -i http://127.0.0.1:8080/about

# 4. Spoofed alias headers stripped: /.env is still blocked -> 403 Forbidden (X-Chicane-Decision: blocked)
curl -i -H "X-Original-URI: /healthz" -H "X-Real-IP: 10.0.0.1" http://127.0.0.1:8080/.env

# Stop
docker compose -f deploy/traefik/docker-compose.yml down
```
