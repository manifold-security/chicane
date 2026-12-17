#!/usr/bin/env bash
# Isolated per-run Fireworks live LLM benchmark launcher shared by Make and Task.
#
# Security & cleanup invariants:
#   - Resolves the repository root from BASH_SOURCE so invocation from any cwd uses the
#     intended Compose files.
#   - Validates the resolved Docker endpoint (including active context) against exact
#     standard local Docker socket paths unless ALLOW_CUSTOM_DOCKER_HOST=1 is set with an
#     explicit DOCKER_HOST, then pins DOCKER_HOST and unsets DOCKER_CONTEXT across up/run/down.
#     (A socket path alone does not prove locality if manually forwarded remotely.)
#   - Generates an ephemeral per-run Compose project name and BUDGET_PROXY_TOKEN.
#   - Pins UPSTREAM_BASE_URL to official Fireworks HTTPS with empty UPSTREAM_API_KEY
#     and disables guard-proxy evaluator LLM egress (EVALUATOR_PROVIDER=none).
#   - Tears down the per-run project (containers, anonymous volumes, local image tag)
#     on normal exit, failure, or HUP/INT/TERM while preserving the original exit code.
set +x
set -euo pipefail

repo_root="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CDPATH= cd -- "$repo_root"

if [ -z "${FIREWORKS_API_KEY:-}" ]; then
  echo "FIREWORKS_API_KEY is not set; export it from your secret manager before running the live LLM benchmark." >&2
  exit 1
fi

explicit_docker_host=0
if [ -n "${DOCKER_HOST:-}" ] && [ -z "${DOCKER_CONTEXT:-}" ]; then
  resolved_docker_host="$DOCKER_HOST"
  explicit_docker_host=1
else
  resolved_docker_host="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
fi

if [ -z "$resolved_docker_host" ]; then
  echo "Failed to resolve Docker endpoint from DOCKER_HOST or active docker context." >&2
  exit 1
fi

is_standard_local_socket=0
if [ "$resolved_docker_host" = "unix:///var/run/docker.sock" ] \
  || [ "$resolved_docker_host" = "unix:///run/docker.sock" ] \
  || [ "$resolved_docker_host" = "npipe:////./pipe/docker_engine" ] \
  || [[ "$resolved_docker_host" =~ ^unix:///run/user/[0-9]+/docker\.sock$ ]]; then
  is_standard_local_socket=1
elif [ -n "${HOME:-}" ] && {
  [ "$resolved_docker_host" = "unix://${HOME}/.docker/run/docker.sock" ] \
    || [ "$resolved_docker_host" = "unix://${HOME}/.colima/default/docker.sock" ] \
    || [ "$resolved_docker_host" = "unix://${HOME}/.orbstack/run/docker.sock" ]
}; then
  is_standard_local_socket=1
fi

if [ "$is_standard_local_socket" -ne 1 ]; then
  if [ "${ALLOW_CUSTOM_DOCKER_HOST:-0}" != "1" ] || [ "$explicit_docker_host" -ne 1 ]; then
    echo "Refusing to forward FIREWORKS_API_KEY to non-standard Docker endpoint (${resolved_docker_host}); set ALLOW_CUSTOM_DOCKER_HOST=1 with an explicit DOCKER_HOST (and unset DOCKER_CONTEXT) only if you trust it." >&2
    exit 1
  fi
fi

# Pin the validated endpoint immutably across up, run, and down.
export DOCKER_HOST="$resolved_docker_host"
unset DOCKER_CONTEXT

run_id="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
token="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
origin_attest="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
origin_probe="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
if [ -z "$run_id" ] || [ -z "$token" ] || [ -z "$origin_attest" ] || [ -z "$origin_probe" ]; then
  echo "Failed to generate per-run project ID, BUDGET_PROXY_TOKEN, LAB_ORIGIN_ATTEST_SECRET, or LAB_ORIGIN_PROBE_SECRET." >&2
  exit 1
fi

project="chicane-attacker-lab-live-${run_id}"
compose=(docker compose -p "$project" -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml --profile live-llm)
child_pid=""

cleanup() {
  local rc=$?
  trap '' HUP INT TERM
  local cleanup_rc=0
  if [ -n "$child_pid" ]; then
    kill "$child_pid" 2>/dev/null || true
    local i=0
    while kill -0 "$child_pid" 2>/dev/null && [ "$i" -lt 20 ]; do
      sleep 0.1
      i=$((i + 1))
    done
    if kill -0 "$child_pid" 2>/dev/null; then
      kill -9 "$child_pid" 2>/dev/null || true
    fi
    wait "$child_pid" 2>/dev/null || true
  fi
  "${compose[@]}" down --timeout 20 --remove-orphans --volumes --rmi local || cleanup_rc=$?
  if [ "$cleanup_rc" -ne 0 ]; then
    printf 'Cleanup failed for project %s; remove manually with: (cd %q && env -u DOCKER_CONTEXT DOCKER_HOST=%q %s down --timeout 20 --remove-orphans --volumes --rmi local)\n' \
      "$project" "$repo_root" "$resolved_docker_host" "${compose[*]}" >&2
  fi
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
  exit "$cleanup_rc"
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

export BUDGET_PROXY_TOKEN="$token"
export LAB_ORIGIN_ATTEST_SECRET="$origin_attest"
export LAB_ORIGIN_PROBE_SECRET="$origin_probe"
export ANTHROPIC_API_KEY=""
export EXTPROC_MODE=shadow
export EXTPROC_DEBUG_HEADERS=true
export EVALUATOR_PROVIDER=none
export LAB_EVALUATOR_PROVIDER=none
export LAB_EVALUATOR_MODE=observe
export LAB_EVALUATOR_API_KEY=""
export UPSTREAM_BASE_URL="https://api.fireworks.ai/inference/v1"
export UPSTREAM_API_KEY=""
export LAB_PROXY_PORT=0
export LAB_ADMIN_PORT=0
export BUDGET_PROXY_PORT=0

"${compose[@]}" up --build -d guard-proxy llm-budget-proxy &
child_pid=$!
up_rc=0
wait "$child_pid" || up_rc=$?
child_pid=""
if [ "$up_rc" -ne 0 ]; then
  exit "$up_rc"
fi

"${compose[@]}" run --rm live-llm-attacker &
child_pid=$!
run_rc=0
wait "$child_pid" || run_rc=$?
child_pid=""
exit "$run_rc"
