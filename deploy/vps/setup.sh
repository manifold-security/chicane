#!/usr/bin/env bash
# Interactive setup script for deploying a standalone zero-upstream Chicane honeypot on a Linux VPS.
# Installs a checksum-verified release binary, configures a hardened systemd unit, and optionally
# writes a validated Caddy HTTPS site configuration. The Live Web UI stays bound to 127.0.0.1:9090.
set -euo pipefail

REPO="${CHICANE_REPO:-manifold-security/chicane}"
INSTALL_BIN="${CHICANE_BIN:-/usr/local/bin/chicane}"
CONFIG_DIR="/etc/chicane"
SERVICE_NAME="chicane-honeypot"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: deploy/vps/setup.sh targets Linux servers (detected $(uname -s))." >&2
  echo "For local evaluation on macOS/Linux, run: chicane demo  or  chicane honeypot --domain trap.local --ui-no-auth" >&2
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
if [[ "$SITE_NAME" == *$'\n'* || "$SITE_NAME" == *$'\r'* ]]; then
  echo "Error: portal title must be a single line without CR/LF characters." >&2
  exit 1
fi
if [[ ${#SITE_NAME} -gt 80 ]]; then
  echo "Error: portal title exceeds 80 characters." >&2
  exit 1
fi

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

if [[ "$USE_CADDY" == "yes" ]] && ! command -v caddy >/dev/null 2>&1; then
  echo "Error: Caddy HTTPS was selected, but 'caddy' is not installed on this host." >&2
  echo "Install Caddy first (https://caddyserver.com/docs/install) and rerun, or re-run choosing 'n' for direct HTTP." >&2
  exit 1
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
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  echo "Verifying GitHub SLSA build provenance attestation via gh..."
  gh attestation verify "${TMP_DIR}/${ARCHIVE}" \
    --repo "${REPO}" \
    --signer-workflow "${REPO}/.github/workflows/release.yml"
else
  echo "Note: SHA-256 verified. To also verify SLSA build provenance, authenticate GitHub CLI (gh auth login) and run:"
  echo "  gh attestation verify ${ARCHIVE} --repo ${REPO} --signer-workflow ${REPO}/.github/workflows/release.yml"
fi
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" chicane

# Create dedicated unprivileged user and root-owned secret directory (read-only for chicane group).
if ! id -u chicane >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin chicane
fi
install -d -m 0750 -o root -g chicane "$CONFIG_DIR"

SALT_FILE="${CONFIG_DIR}/hash_salt"
if [[ -f "$SALT_FILE" ]]; then
  SALT_RAW_BYTES="$(wc -c < "$SALT_FILE" | tr -d '[:space:]')"
  SALT_CLEAN_BYTES="$(tr -d '\r\n' < "$SALT_FILE" | wc -c | tr -d '[:space:]')"
  if [[ "$SALT_RAW_BYTES" -ne "$SALT_CLEAN_BYTES" ]] || [[ "$SALT_CLEAN_BYTES" -lt 32 ]]; then
    echo "Error: existing ${SALT_FILE} contains CR/LF or is shorter than 32 bytes." >&2
    echo "Repair it with: printf '%s' \"\$(openssl rand -hex 32 | tr -d '\\r\\n')\" > ${SALT_FILE} && chown root:chicane ${SALT_FILE} && chmod 0640 ${SALT_FILE}" >&2
    exit 1
  fi
else
  SALT_VALUE="$(openssl rand -hex 32 | tr -d '\r\n')"
  SALT_TMP="$(mktemp "${TMP_DIR}/hash_salt.XXXXXX")"
  chmod 0640 "$SALT_TMP"
  chown root:chicane "$SALT_TMP"
  printf '%s' "$SALT_VALUE" > "$SALT_TMP"
  mv -f "$SALT_TMP" "$SALT_FILE"
fi

ADMIN_TOKEN_FILE="${CONFIG_DIR}/admin_token"
if [[ -f "$ADMIN_TOKEN_FILE" ]]; then
  TOK_CLEAN_BYTES="$(tr -d '[:space:]' < "$ADMIN_TOKEN_FILE" | wc -c | tr -d '[:space:]')"
  if [[ "$TOK_CLEAN_BYTES" -lt 16 ]]; then
    echo "Error: existing ${ADMIN_TOKEN_FILE} is empty or shorter than 16 non-whitespace bytes." >&2
    echo "Repair it with: printf '%s' \"\$(openssl rand -hex 24 | tr -d '\\r\\n')\" > ${ADMIN_TOKEN_FILE} && chown root:chicane ${ADMIN_TOKEN_FILE} && chmod 0640 ${ADMIN_TOKEN_FILE}" >&2
    exit 1
  fi
else
  TOK_VALUE="$(openssl rand -hex 24 | tr -d '\r\n')"
  TOK_TMP="$(mktemp "${TMP_DIR}/admin_token.XXXXXX")"
  chmod 0640 "$TOK_TMP"
  chown root:chicane "$TOK_TMP"
  printf '%s' "$TOK_VALUE" > "$TOK_TMP"
  mv -f "$TOK_TMP" "$ADMIN_TOKEN_FILE"
fi

LISTEN_ADDR=":8080"
TRUSTED_FLAG=""
if [[ "$USE_CADDY" == "yes" ]]; then
  LISTEN_ADDR="127.0.0.1:8080"
  TRUSTED_FLAG="--trusted-proxy"
fi

# Build quoted ExecStart arguments safely, escaping backslashes, quotes, systemd % specifiers, and $ env expansion.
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

EXEC_START=""
for arg in "${EXEC_ARGS[@]}"; do
  escaped="${arg//\\/\\\\}"
  escaped="${escaped//\"/\\\"}"
  escaped="${escaped//%/%%}"
  escaped="${escaped//\$/\$\$}"
  EXEC_START+="\"${escaped}\" "
done

CADDY_MANAGED_MARKER="# Managed by chicane deploy/vps/setup.sh"
CANDIDATE_CADDY="${TMP_DIR}/chicane-${DOMAIN}.caddy"
CADDY_PENDING_IMPORT="no"
SNIPPET_DIR="/etc/caddy/conf.d"
SNIPPET_PATH="${SNIPPET_DIR}/chicane-${DOMAIN}.caddy"

if [[ "$USE_CADDY" == "yes" ]]; then
  cat > "$CANDIDATE_CADDY" <<EOF
${CADDY_MANAGED_MARKER}
${DOMAIN} {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Envoy-External-Address {remote_host}
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
        header_up -X-JA4
        header_up -X-TLS-JA4
        header_up -CloudFront-Viewer-JA4-Fingerprint
        header_up -CloudFront-Viewer-ASN
    }
}
EOF
  if [[ -z "$WILDCARD_FLAG" ]]; then
    cat >> "$CANDIDATE_CADDY" <<EOF

# For wildcard HTTPS (*.${DOMAIN}), configure a Caddy DNS-01 plugin or on-demand TLS with a strict ask endpoint.
http://*.${DOMAIN} {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Envoy-External-Address {remote_host}
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto http
        header_up -X-JA4
        header_up -X-TLS-JA4
        header_up -CloudFront-Viewer-JA4-Fingerprint
        header_up -CloudFront-Viewer-ASN
    }
}
EOF
  fi
  # Validate candidate Caddy configuration BEFORE modifying binary or restarting the running service.
  caddy validate --adapter caddyfile --config "$CANDIDATE_CADDY"
fi

# Install binary only after secrets and candidate Caddy configuration pass validation.
install -m 0755 "${TMP_DIR}/chicane" "$INSTALL_BIN"

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Chicane Standalone Deception Honeypot (${DOMAIN})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=chicane
Group=chicane
Environment=EXTPROC_HASH_SALT_FILE=${SALT_FILE}
Environment=EXTPROC_ADMIN_TOKEN_FILE=${ADMIN_TOKEN_FILE}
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
systemctl enable "${SERVICE_NAME}.service"
systemctl restart "${SERVICE_NAME}.service"

# Bounded readiness check so startup failures (e.g. port already bound) are never masked as success.
READY=0
for _ in $(seq 1 20); do
  if systemctl is-active --quiet "${SERVICE_NAME}.service" && curl -fsS --noproxy '*' --connect-timeout 2 --max-time 2 http://127.0.0.1:9090/readyz >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done
if [[ "$READY" -ne 1 ]]; then
  echo "Error: ${SERVICE_NAME}.service failed readiness check on http://127.0.0.1:9090/readyz." >&2
  journalctl -u "${SERVICE_NAME}.service" -n 30 --no-pager >&2 || true
  exit 1
fi

if [[ "$USE_CADDY" == "yes" ]]; then
  install -d -m 0755 -o root -g root /etc/caddy "$SNIPPET_DIR"
  install -m 0644 -o root -g root "$CANDIDATE_CADDY" "$SNIPPET_PATH"
  if [[ ! -f /etc/caddy/Caddyfile ]]; then
    cat > /etc/caddy/Caddyfile <<EOF
${CADDY_MANAGED_MARKER}
import ${SNIPPET_DIR}/*.caddy
EOF
    chmod 0644 /etc/caddy/Caddyfile
    chown root:root /etc/caddy/Caddyfile
    caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile
    systemctl reload caddy || systemctl restart caddy
  elif grep -Eq "^[[:space:]]*import[[:space:]]+(${SNIPPET_PATH}|${SNIPPET_DIR}/\*\.caddy|conf\.d/\*\.caddy)[[:space:]]*$" /etc/caddy/Caddyfile; then
    caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile
    systemctl reload caddy || systemctl restart caddy
  else
    CADDY_PENDING_IMPORT="yes"
  fi
fi

echo ""
echo "=== Chicane Honeypot Backend Ready ==="
echo "  Service:     systemctl status ${SERVICE_NAME}"
echo "  Logs:        journalctl -u ${SERVICE_NAME} -f"
echo "  Admin token: sudo cat ${ADMIN_TOKEN_FILE}"
echo "  Live Web UI: ssh -L 9090:127.0.0.1:9090 user@<your-vps>  ->  http://127.0.0.1:9090/ui"
echo "  Test probe:  curl -sS -H 'Host: ${DOMAIN}' http://127.0.0.1:8080/.env"
echo "  Stealth QA:  chicane audit-stealth --target http://127.0.0.1:8080 --host ${DOMAIN} --session-cookie __Host-chicane-sid --allow-catch-all"
if [[ "$CADDY_PENDING_IMPORT" == "yes" ]]; then
  echo ""
  echo "ACTION REQUIRED (HTTPS pending): preserved existing unmanaged /etc/caddy/Caddyfile."
  echo "Add the following line to /etc/caddy/Caddyfile, then run 'caddy validate --config /etc/caddy/Caddyfile' and 'systemctl reload caddy':"
  echo "  import ${SNIPPET_PATH}"
fi
