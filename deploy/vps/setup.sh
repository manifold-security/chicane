#!/usr/bin/env bash
# Interactive setup script for deploying a standalone zero-upstream Chicane honeypot on a Linux VPS.
# Installs a checksum-verified release binary, configures a hardened systemd unit, and optionally
# writes a Caddy HTTPS reverse-proxy configuration. The Live Web UI stays bound to 127.0.0.1:9090.
set -euo pipefail

REPO="${CHICANE_REPO:-manifold-security/chicane}"
INSTALL_BIN="${CHICANE_BIN:-/usr/local/bin/chicane}"
CONFIG_DIR="/etc/chicane"
SERVICE_NAME="chicane-honeypot"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: deploy/vps/setup.sh targets Linux servers (detected $(uname -s))." >&2
  echo "For local evaluation on macOS/Linux, run: chicane demo  or  chicane honeypot --domain trap.local" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: run this script with sudo or as root." >&2
  exit 1
fi

for cmd in curl tar sha256sum systemctl openssl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required command '$cmd' is not installed." >&2
    exit 1
  fi
done

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Error: unsupported architecture $(uname -m) (expected amd64 or arm64)." >&2
    exit 1
    ;;
esac

echo "=== Chicane Standalone Honeypot VPS Setup ==="
echo "Zero-upstream decoy honeynet with embedded Live Web UI (loopback-only :9090)."
echo ""

read -r -p "1. Primary spare domain (e.g. trap.example.com) [${CHICANE_DOMAIN:-trap.example.com}]: " INPUT_DOMAIN
DOMAIN="${INPUT_DOMAIN:-${CHICANE_DOMAIN:-trap.example.com}}"
DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
if [[ ! "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
  echo "Error: invalid domain '$DOMAIN'. Provide a multi-label DNS hostname (e.g. trap.example.com)." >&2
  exit 1
fi

read -r -p "2. Organization persona (saas|fintech|cloud|healthcare|ci-cd) [${CHICANE_PERSONA:-saas}]: " INPUT_PERSONA
PERSONA="${INPUT_PERSONA:-${CHICANE_PERSONA:-saas}}"
case "$PERSONA" in
  saas|fintech|cloud|healthcare|ci-cd) ;;
  *)
    echo "Error: persona must be one of saas, fintech, cloud, healthcare, or ci-cd." >&2
    exit 1
    ;;
esac

read -r -p "3. Custom portal title (leave blank for persona default) [${CHICANE_SITE_NAME:-}]: " INPUT_SITE
SITE_NAME="${INPUT_SITE:-${CHICANE_SITE_NAME:-}}"

read -r -p "4. Enable wildcard subdomains (*.${DOMAIN})? [Y/n]: " INPUT_WILDCARD
WILDCARD_FLAG=""
if [[ "${INPUT_WILDCARD:-Y}" =~ ^[Nn]$ ]]; then
  WILDCARD_FLAG="--no-wildcard"
fi

read -r -p "5. Configure Caddy automatic HTTPS fronting 127.0.0.1:8080? [Y/n]: " INPUT_CADDY
USE_CADDY="yes"
if [[ "${INPUT_CADDY:-Y}" =~ ^[Nn]$ ]]; then
  USE_CADDY="no"
fi

# Resolve release version.
VERSION="${CHICANE_VERSION:-}"
if [[ -z "$VERSION" ]]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi
if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]]; then
  echo "Error: could not resolve valid Chicane release tag (got '${VERSION}'). Set CHICANE_VERSION=vX.Y.Z." >&2
  exit 1
fi

ARCHIVE="chicane_linux_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo ""
echo "Downloading Chicane ${VERSION} (${ARCHIVE}) and verifying SHA256SUMS..."
curl -fsSL -o "${TMP_DIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl -fsSL -o "${TMP_DIR}/SHA256SUMS" "${BASE_URL}/SHA256SUMS"
(cd "$TMP_DIR" && grep "  ${ARCHIVE}\$" SHA256SUMS | sha256sum -c -)
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" chicane
install -m 0755 "${TMP_DIR}/chicane" "$INSTALL_BIN"

# Create dedicated unprivileged user and persistent HMAC salt.
if ! id -u chicane >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin chicane
fi
install -d -m 0750 -o chicane -g chicane "$CONFIG_DIR"
if [[ ! -f "${CONFIG_DIR}/hash_salt" ]]; then
  openssl rand -hex 32 > "${CONFIG_DIR}/hash_salt"
  chown chicane:chicane "${CONFIG_DIR}/hash_salt"
  chmod 0600 "${CONFIG_DIR}/hash_salt"
fi

LISTEN_ADDR=":8080"
TRUSTED_FLAG=""
if [[ "$USE_CADDY" == "yes" ]]; then
  LISTEN_ADDR="127.0.0.1:8080"
  TRUSTED_FLAG="--trusted-proxy"
fi

# Build quoted ExecStart arguments safely.
EXEC_ARGS=("$INSTALL_BIN" "honeypot" "--domain" "$DOMAIN" "--persona" "$PERSONA" "--listen" "$LISTEN_ADDR" "--admin" "127.0.0.1:9090" "--mode" "shadow")
if [[ -n "$SITE_NAME" ]]; then
  EXEC_ARGS+=("--site-name" "$SITE_NAME")
fi
if [[ -n "$WILDCARD_FLAG" ]]; then
  EXEC_ARGS+=("$WILDCARD_FLAG")
fi
if [[ -n "$TRUSTED_FLAG" ]]; then
  EXEC_ARGS+=("$TRUSTED_FLAG")
fi

# Escape ExecStart tokens for systemd.
EXEC_START=""
for arg in "${EXEC_ARGS[@]}"; do
  escaped="${arg//\\/\\\\}"
  escaped="${escaped//\"/\\\"}"
  EXEC_START+="\"${escaped}\" "
done

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Chicane Standalone Deception Honeypot (${DOMAIN})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=chicane
Group=chicane
Environment=EXTPROC_HASH_SALT_FILE=${CONFIG_DIR}/hash_salt
ExecStart=${EXEC_START% }
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=${CONFIG_DIR}
CapabilityBoundingSet=
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}.service"

if [[ "$USE_CADDY" == "yes" ]]; then
  if command -v caddy >/dev/null 2>&1; then
    install -d -m 0755 /etc/caddy
    cat > /etc/caddy/Caddyfile <<EOF
${DOMAIN} {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
    }
}
EOF
    if [[ -z "$WILDCARD_FLAG" ]]; then
      cat >> /etc/caddy/Caddyfile <<EOF

# For wildcard HTTPS (*.${DOMAIN}), configure a DNS-01 provider plugin in Caddy, or use
# on-demand TLS with a strict ask endpoint. HTTP wildcard subdomains are served directly:
http://*.${DOMAIN} {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto http
    }
}
EOF
    fi
    systemctl reload caddy || systemctl restart caddy || true
  else
    echo "Note: Caddy is not installed yet. Install Caddy (https://caddyserver.com) and proxy ${DOMAIN} -> 127.0.0.1:8080."
  fi
fi

echo ""
echo "=== Chicane Honeypot Installed ==="
echo "  Service:     systemctl status ${SERVICE_NAME}"
echo "  Logs:        journalctl -u ${SERVICE_NAME} -f"
echo "  Live Web UI: ssh -L 9090:127.0.0.1:9090 root@<your-vps>  ->  http://127.0.0.1:9090/ui"
echo "  Test probe:  curl -sS -H 'Host: ${DOMAIN}' http://127.0.0.1:8080/.env"
