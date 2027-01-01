# Standalone VPS Honeypot Deployment (`chicane honeypot`)

Deploy Chicane on a spare subdomain or $5 VPS with **zero upstream application** and **zero risk to production**. Watch automated scanners and autonomous AI agents harvest watermarked credentials, spider cross-linked fake subdomains, and drain context windows in the pagination labyrinth before graduating Chicane inline in front of your real app.

## 1-Command Interactive Setup (Ubuntu / Debian)

```bash
curl -fsSLO https://raw.githubusercontent.com/manifold-security/chicane/main/deploy/vps/setup.sh
chmod +x setup.sh
sudo ./setup.sh
```

What `setup.sh` does:
1. Prompts for your spare domain (e.g. `trap.example.com`), organization persona (`saas`, `fintech`, `cloud`, `healthcare`, or `ci-cd`), optional portal title, wildcard subdomain support (`*.trap.example.com`), and Caddy HTTPS setup.
2. Downloads the latest GitHub Release binary (`chicane_linux_<arch>.tar.gz`) and verifies its SHA-256 digest against `SHA256SUMS`.
3. Generates a persistent 256-bit `EXTPROC_HASH_SALT` in `/etc/chicane/hash_salt` and `EXTPROC_ADMIN_TOKEN` in `/etc/chicane/admin_token` (`0640`, owned by `root:chicane`).
4. Installs, restarts, and verifies readiness of a hardened `systemd` unit (`chicane-honeypot.service`) with the Live Web UI and Prometheus metrics bound strictly to `127.0.0.1:9090` (protected by `EXTPROC_ADMIN_TOKEN`).

## Viewing the Live Web UI Safely

Keep port `9090` bound to loopback and forward it over SSH:

```bash
ssh -L 9090:127.0.0.1:9090 user@your-vps
```

Then open [`http://127.0.0.1:9090/ui`](http://127.0.0.1:9090/ui) locally to inspect the live attack topology, cross-session HMAC canary replay links, labyrinth depth, and estimated attacker token burn.

## Manual Run (No Script Required)

```bash
chicane honeypot \
  --domain trap.example.com \
  --persona fintech \
  --listen 127.0.0.1:8080 \
  --admin 127.0.0.1:9090 \
  --trusted-proxy
```

To verify wire-level stealth after deployment:

```bash
chicane audit-stealth --target https://trap.example.com --session-cookie __Host-chicane-sid --allow-catch-all
```
