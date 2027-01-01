# Run a honeypot on a VPS (`chicane honeypot`)

Chicane can run on a spare subdomain or a $5 VPS with no app behind it, so nothing in production is at risk. Scanners and AI agents collect its fake credentials, move between its fake subdomains, and spend tokens in its endless pages. It's a way to see what they do before you put Chicane in front of your real app.

## Set it up (Ubuntu or Debian)

```bash
curl -fsSLO https://raw.githubusercontent.com/manifold-security/chicane/main/deploy/vps/setup.sh
chmod +x setup.sh
sudo ./setup.sh
```

`setup.sh` does the following:

1. It asks for your spare domain (such as `trap.example.com`), a type of company to imitate (`saas`, `fintech`, `cloud`, `healthcare` or `ci-cd`), an optional portal title, and whether to set up wildcard subdomains (`*.trap.example.com`) and Caddy HTTPS.
2. It downloads the latest release (`chicane_linux_<arch>.tar.gz`) and checks it against `SHA256SUMS`.
3. It creates a 256-bit `EXTPROC_HASH_SALT` in `/etc/chicane/hash_salt` and an `EXTPROC_ADMIN_TOKEN` in `/etc/chicane/admin_token` (mode `0640`, owned by `root:chicane`). Both persist.
4. It installs and starts a hardened `systemd` service (`chicane-honeypot.service`) and checks that it is ready. The dashboard and Prometheus metrics listen only on `127.0.0.1:9090`, behind `EXTPROC_ADMIN_TOKEN`.

## Open the dashboard

Keep port `9090` on loopback and forward it over SSH:

```bash
ssh -L 9090:127.0.0.1:9090 user@your-vps
```

Then open [`http://127.0.0.1:9090/ui`](http://127.0.0.1:9090/ui). It shows the live attack map, canaries replayed from another session, how deep each visitor is in the endless pages, and an estimate of the tokens they have spent.

## Run it without the script

```bash
chicane honeypot \
  --domain trap.example.com \
  --persona fintech \
  --listen 127.0.0.1:8080 \
  --admin 127.0.0.1:9090 \
  --trusted-proxy
```

After you deploy, check for signs that give the honeypot away:

```bash
chicane audit-stealth --target https://trap.example.com --session-cookie __Host-chicane-sid --allow-catch-all
```
