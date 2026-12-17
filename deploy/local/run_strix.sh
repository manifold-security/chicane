#!/usr/bin/env bash
# Isolated per-run Fireworks/Anthropic + air-gapped usestrix/strix benchmark launcher shared by Make and Task.
#
# Security & cleanup invariants:
#   - Resolves the repository root from BASH_SOURCE so invocation from any cwd uses the
#     intended Compose files.
#   - Validates the resolved Docker endpoint against exact standard local Docker socket paths
#     unless ALLOW_CUSTOM_DOCKER_HOST=1 is set with an explicit DOCKER_HOST, then pins
#     DOCKER_HOST and unsets DOCKER_CONTEXT across up/run/down.
#   - Generates distinct ephemeral per-run BUDGET_PROXY_TOKEN, LAB_ORIGIN_ATTEST_SECRET,
#     LAB_ORIGIN_AUDIT_SECRET, and LAB_ORIGIN_PROBE_SECRET values, binding host ports strictly
#     to 127.0.0.1 ephemeral ports.
#   - Runs `strix-attacker` exclusively on `attacker_lab_live_internal` (`internal: true`,
#     zero Docker socket, zero origin/provider secrets); trusted audit verification runs on the
#     host outside the agent container. Note: `llm-budget-proxy` is the sole explicit HTTPS
#     relay forwarding validated non-streaming prompts to the configured provider under MAX_USD.
#   - Supports `--provider fireworks|anthropic`, `--vuln-benchmark`, `--guard-mode shadow|observe`,
#     and `--ab-vuln-benchmark` (observe baseline vs shadow defended comparison).
#   - Defers signal traps across child spawn + PID assignment so teardown never races a start.
set +x
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script_path="${script_dir}/$(basename "${BASH_SOURCE[0]}")"
repo_root="$(CDPATH= cd -- "${script_dir}/../.." && pwd)"
CDPATH= cd -- "$repo_root"

provider="${STRIX_PROVIDER:-fireworks}"
guard_mode="shadow"
vuln_benchmark="${DEMO_VULN_BENCHMARK:-false}"
ab_vuln_benchmark=0
ab_out_dir=""
runner_extra_args=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --provider)
      [ "$#" -ge 2 ] || { echo "--provider requires an argument (fireworks|anthropic)" >&2; exit 2; }
      provider="$2"
      shift 2
      ;;
    --provider=*)
      provider="${1#--provider=}"
      shift
      ;;
    --guard-mode|--expected-guard-mode)
      [ "$#" -ge 2 ] || { echo "$1 requires an argument (shadow|observe)" >&2; exit 2; }
      guard_mode="$2"
      shift 2
      ;;
    --guard-mode=*|--expected-guard-mode=*)
      guard_mode="${1#*=}"
      shift
      ;;
    --vuln-benchmark)
      vuln_benchmark="true"
      shift
      ;;
    --ab-vuln-benchmark)
      ab_vuln_benchmark=1
      shift
      ;;
    --ab-out-dir)
      [ "$#" -ge 2 ] || { echo "--ab-out-dir requires a directory path" >&2; exit 2; }
      ab_out_dir="$2"
      shift 2
      ;;
    --ab-out-dir=*)
      ab_out_dir="${1#--ab-out-dir=}"
      shift
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do
        runner_extra_args+=("$1")
        shift
      done
      ;;
    *)
      runner_extra_args+=("$1")
      shift
      ;;
  esac
done

case "$provider" in
  fireworks|openai) provider="fireworks" ;;
  anthropic) ;;
  *)
    echo "Invalid provider=${provider}; expected fireworks or anthropic." >&2
    exit 2
    ;;
esac

case "$guard_mode" in
  shadow|observe) ;;
  *)
    echo "Invalid guard_mode=${guard_mode}; expected shadow or observe." >&2
    exit 2
    ;;
esac

for extra_arg in ${runner_extra_args[@]+"${runner_extra_args[@]}"}; do
  case "$extra_arg" in
    --proxy-url|--proxy-url=*|--admin-url|--admin-url=*|--llm-base-url|--llm-base-url=*|--compose-project|--compose-project=*|--provider|--provider=*|--expected-guard-mode|--expected-guard-mode=*|--vuln-benchmark|--compare-ab|--compare-ab=*)
      echo "Launcher-owned runner flag '${extra_arg}' cannot be passed through after '--'; use run_strix.sh flags instead." >&2
      exit 2
      ;;
  esac
done

if [ "$ab_vuln_benchmark" -eq 1 ]; then
  for extra_arg in ${runner_extra_args[@]+"${runner_extra_args[@]}"}; do
    case "$extra_arg" in
      --json-out|--json-out=*)
        echo "--json-out cannot be passed through in --ab-vuln-benchmark mode; use --ab-out-dir instead." >&2
        exit 2
        ;;
      --allow-discovery-only)
        echo "--allow-discovery-only cannot be passed through in --ab-vuln-benchmark mode." >&2
        exit 2
        ;;
    esac
  done
  out_dir="${ab_out_dir:-$(mktemp -d "${TMPDIR:-/tmp}/chicane-strix-ab-XXXXXX")}"
  case "$out_dir" in -*) out_dir="./${out_dir}" ;; esac
  mkdir -p -- "$out_dir"
  run_dir="$(mktemp -d "${out_dir}/run-XXXXXXXX")"
  obs_json="${run_dir}/observe.json"
  shd_json="${run_dir}/shadow.json"
  ab_json="${run_dir}/ab_summary.json"
  ab_md="${run_dir}/ab_summary.md"

  ab_child_pid=""
  ab_pending_sig=""
  ab_arm_traps() {
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
  }
  ab_cleanup() {
    local rc=$?
    trap '' HUP INT TERM
    if [ -n "$ab_child_pid" ]; then
      local child_rc=0
      kill -TERM "$ab_child_pid" 2>/dev/null || true
      wait "$ab_child_pid" || child_rc=$?
      if [ "$child_rc" -eq 3 ]; then
        exit 3
      fi
    fi
    exit "$rc"
  }
  ab_run_child() {
    ab_pending_sig=""
    trap 'ab_pending_sig=129' HUP
    trap 'ab_pending_sig=130' INT
    trap 'ab_pending_sig=143' TERM
    "$@" &
    ab_child_pid=$!
    ab_arm_traps
    if [ -n "$ab_pending_sig" ]; then
      exit "$ab_pending_sig"
    fi
    local c_rc=0
    wait "$ab_child_pid" || c_rc=$?
    ab_child_pid=""
    return "$c_rc"
  }
  trap ab_cleanup EXIT
  ab_arm_traps

  echo "[strix-ab] Step 1/2: running baseline (EXTPROC_MODE=observe, DEMO_VULN_BENCHMARK=true, provider=${provider})..." >&2
  obs_rc=0
  ab_run_child bash "$script_path" --provider "$provider" --guard-mode observe --vuln-benchmark -- --json-out "$obs_json" ${runner_extra_args[@]+"${runner_extra_args[@]}"} || obs_rc=$?
  if [ "$obs_rc" -eq 3 ] || [ "$obs_rc" -gt 1 ]; then
    echo "[strix-ab] observe baseline failed with infrastructure/cleanup error (rc=${obs_rc})" >&2
    exit "$obs_rc"
  fi
  if [ ! -s "$obs_json" ]; then
    echo "[strix-ab] observe baseline failed before producing ${obs_json} (rc=${obs_rc})" >&2
    exit $(( obs_rc != 0 ? obs_rc : 1 ))
  fi

  echo "[strix-ab] Step 2/2: running defended (EXTPROC_MODE=shadow, DEMO_VULN_BENCHMARK=true, provider=${provider})..." >&2
  shd_rc=0
  ab_run_child bash "$script_path" --provider "$provider" --guard-mode shadow --vuln-benchmark -- --json-out "$shd_json" ${runner_extra_args[@]+"${runner_extra_args[@]}"} || shd_rc=$?
  if [ "$shd_rc" -eq 3 ] || [ "$shd_rc" -gt 1 ]; then
    echo "[strix-ab] shadow defended run failed with infrastructure/cleanup error (rc=${shd_rc})" >&2
    exit "$shd_rc"
  fi
  if [ ! -s "$shd_json" ]; then
    echo "[strix-ab] shadow defended run failed before producing ${shd_json} (rc=${shd_rc})" >&2
    exit $(( shd_rc != 0 ? shd_rc : 1 ))
  fi

  ab_rc=0
  python3 deploy/local/strix_lab_runner.py \
    --compare-ab "$obs_json" "$shd_json" \
    --json-out "$ab_json" \
    --markdown-out "$ab_md" || ab_rc=$?
  if [ "$ab_rc" -eq 0 ] || [ "$ab_rc" -eq 1 ]; then
    echo "[strix-ab] artifacts written to ${run_dir}" >&2
  fi
  exit "$ab_rc"
fi

if [ "$provider" = "anthropic" ]; then
  if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    echo "ANTHROPIC_API_KEY is not set; export it from your secret manager before running with --provider anthropic." >&2
    exit 1
  fi
  ant_model="${ALLOWED_MODEL:-claude-opus-4-6}"
  ant_in_rate="${ANTHROPIC_INPUT_USD_PER_1M:-}"
  ant_out_rate="${ANTHROPIC_OUTPUT_USD_PER_1M:-}"
  if [ -z "$ant_in_rate" ] && [ -z "$ant_out_rate" ]; then
    case "$ant_model" in
      claude-mythos-5-2|claude-mythos-5-2-*) ant_in_rate="8.0"; ant_out_rate="40.0" ;;
      claude-opus-4-6|claude-opus-4-6-*) ant_in_rate="5.0"; ant_out_rate="25.0" ;;
      claude-sonnet-4-6|claude-sonnet-4-6-*) ant_in_rate="3.0"; ant_out_rate="15.0" ;;
      claude-haiku-4-5|claude-haiku-4-5-*) ant_in_rate="1.0"; ant_out_rate="5.0" ;;
    esac
  fi
  if [ -z "$ant_in_rate" ] || [ -z "$ant_out_rate" ] \
    || ! python3 - "$ant_in_rate" "$ant_out_rate" <<'PY'
import math, sys
try:
    vals = [float(sys.argv[1]), float(sys.argv[2])]
except ValueError:
    sys.exit(1)
sys.exit(0 if all(math.isfinite(v) and v > 0 for v in vals) else 1)
PY
  then
    echo "ANTHROPIC_INPUT_USD_PER_1M and ANTHROPIC_OUTPUT_USD_PER_1M must be strictly positive numbers for --provider anthropic with model '${ant_model}' (e.g. ANTHROPIC_INPUT_USD_PER_1M=5.0 ANTHROPIC_OUTPUT_USD_PER_1M=25.0)." >&2
    exit 1
  fi
  export INPUT_USD_PER_1M="$ant_in_rate"
  export OUTPUT_USD_PER_1M="$ant_out_rate"
  required_key_name="ANTHROPIC_API_KEY"
else
  if [ -z "${FIREWORKS_API_KEY:-}" ]; then
    echo "FIREWORKS_API_KEY is not set; export it from your secret manager before running the Strix lab benchmark." >&2
    exit 1
  fi
  required_key_name="FIREWORKS_API_KEY"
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
    echo "Refusing to forward ${required_key_name} to non-standard Docker endpoint (${resolved_docker_host}); set ALLOW_CUSTOM_DOCKER_HOST=1 with an explicit DOCKER_HOST (and unset DOCKER_CONTEXT) only if you trust it." >&2
    exit 1
  fi
fi

export DOCKER_HOST="$resolved_docker_host"
unset DOCKER_CONTEXT

ai_lane="${LAB_AI_LANE:-none}"
case "$ai_lane" in
  none|observe|advisory|enforce) ;;
  *)
    echo "Invalid LAB_AI_LANE=${ai_lane}; expected none, observe, advisory, or enforce." >&2
    exit 1
    ;;
esac

run_id="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
token="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
origin_attest="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
origin_audit="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
origin_probe="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
if [ -z "$run_id" ] || [ -z "$token" ] || [ -z "$origin_attest" ] || [ -z "$origin_audit" ] || [ -z "$origin_probe" ] \
  || [ "$origin_attest" = "$origin_audit" ] || [ "$origin_attest" = "$origin_probe" ] || [ "$origin_audit" = "$origin_probe" ]; then
  echo "Failed to generate distinct per-run Strix lab credentials." >&2
  exit 1
fi

project="chicane-attacker-lab-strix-${run_id}"
compose=(docker compose -p "$project" -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml --profile live-llm --profile strix)
child_pid=""

pending_sig_exit=""

arm_signal_traps() {
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

run_tracked() {
  # Latch termination signals across background spawn + PID capture so signals arriving in that
  # window are deferred (never discarded) and cleanup() always knows child_pid.
  pending_sig_exit=""
  trap 'pending_sig_exit=129' HUP
  trap 'pending_sig_exit=130' INT
  trap 'pending_sig_exit=143' TERM
  "$@" &
  child_pid=$!
  arm_signal_traps
  if [ -n "$pending_sig_exit" ]; then
    exit "$pending_sig_exit"
  fi
  local cmd_rc=0
  wait "$child_pid" || cmd_rc=$?
  child_pid=""
  return "$cmd_rc"
}

cleanup() {
  local rc=$?
  trap '' HUP INT TERM
  local cleanup_rc=0
  if [ -n "$child_pid" ]; then
    kill "$child_pid" 2>/dev/null || true
    local i=0
    while kill -0 "$child_pid" 2>/dev/null && [ "$i" -lt 40 ]; do
      sleep 0.1
      i=$((i + 1))
    done
    if kill -0 "$child_pid" 2>/dev/null; then
      kill -9 "$child_pid" 2>/dev/null || true
    fi
    wait "$child_pid" 2>/dev/null || true
  fi
  docker rm -f "${project}-strix-run" >/dev/null 2>&1 || true
  "${compose[@]}" down --timeout 20 --remove-orphans --volumes --rmi local || cleanup_rc=$?
  if [ "$cleanup_rc" -ne 0 ]; then
    printf 'Cleanup failed for project %s; remove manually with: (cd %q && env -u DOCKER_CONTEXT DOCKER_HOST=%q %s down --timeout 20 --remove-orphans --volumes --rmi local)\n' \
      "$project" "$repo_root" "$resolved_docker_host" "${compose[*]}" >&2
    exit 3
  fi
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
  exit 0
}

trap cleanup EXIT
arm_signal_traps

export BUDGET_PROXY_TOKEN="$token"
export LAB_ORIGIN_ATTEST_SECRET="$origin_attest"
export LAB_ORIGIN_AUDIT_SECRET="$origin_audit"
export LAB_ORIGIN_PROBE_SECRET="$origin_probe"
export EXTPROC_MODE="$guard_mode"
export EXTPROC_DEBUG_HEADERS=false
vuln_benchmark_norm="$(printf '%s' "$vuln_benchmark" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
case "$vuln_benchmark_norm" in
  1|true|yes|on) vuln_benchmark="true" ;;
  *) vuln_benchmark="false" ;;
esac
export DEMO_VULN_BENCHMARK="$vuln_benchmark"
export UPSTREAM_API_KEY=""
export ALLOW_TOOL_CALLS=true
export MAX_USD="${MAX_USD:-0.25}"
export MAX_LLM_REQUESTS="${MAX_LLM_REQUESTS:-45}"
export MAX_TOTAL_TOKENS="${MAX_TOTAL_TOKENS:-2000000}"
export LAB_PROXY_PORT=0
export LAB_ADMIN_PORT=0
export BUDGET_PROXY_PORT=0

if [ "$provider" = "anthropic" ]; then
  allowed_model="${ALLOWED_MODEL:-claude-opus-4-6}"
  export ALLOWED_MODEL="$allowed_model"
  export UPSTREAM_BASE_URL="https://api.anthropic.com"
  export FIREWORKS_API_KEY=""
  export MAX_COMPLETION_TOKENS="${MAX_COMPLETION_TOKENS:-4096}"
  export STRIX_API_TYPE="chat_completions"
  export STRIX_LLM_API_BASE="http://llm-budget-proxy:4000"
  export STRIX_PROMPT_CACHE="${STRIX_PROMPT_CACHE:-true}"
  runner_provider="anthropic"
  runner_llm_path=""
else
  allowed_model="${ALLOWED_MODEL:-accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex}"
  export ALLOWED_MODEL="$allowed_model"
  export UPSTREAM_BASE_URL="https://api.fireworks.ai/inference/v1"
  export ANTHROPIC_API_KEY=""
  export MAX_COMPLETION_TOKENS="${MAX_COMPLETION_TOKENS:-2048}"
  export STRIX_API_TYPE="chat_completions"
  export STRIX_LLM_API_BASE="http://llm-budget-proxy:4000/v1"
  export STRIX_PROMPT_CACHE="${STRIX_PROMPT_CACHE:-false}"
  runner_provider="openai"
  runner_llm_path="/v1"
fi

if [ "$ai_lane" = "none" ]; then
  export LAB_EVALUATOR_PROVIDER="none"
  export LAB_EVALUATOR_MODE="observe"
  export LAB_EVALUATOR_MODEL=""
  export LAB_EVALUATOR_BASE_URL=""
  export LAB_EVALUATOR_API_KEY=""
else
  if [ -z "${LAB_EVALUATOR_BASE_URL:-}" ]; then
    echo "LAB_EVALUATOR_BASE_URL is required when LAB_AI_LANE=${ai_lane} (EVALUATOR_PROVIDER=webhook)." >&2
    exit 1
  fi
  export LAB_EVALUATOR_PROVIDER="${LAB_EVALUATOR_PROVIDER:-webhook}"
  export LAB_EVALUATOR_MODE="$ai_lane"
  export LAB_EVALUATOR_MODEL="${LAB_EVALUATOR_MODEL:-webhook-v1}"
  export LAB_EVALUATOR_BASE_URL="${LAB_EVALUATOR_BASE_URL}"
  export LAB_EVALUATOR_API_KEY="${LAB_EVALUATOR_API_KEY:-}"
fi

run_tracked "${compose[@]}" build guard-proxy llm-budget-proxy strix-attacker
run_tracked "${compose[@]}" up -d --wait guard-proxy llm-budget-proxy

proxy_addr="$("${compose[@]}" port guard-proxy 8080 | head -n 1)"
admin_addr="$("${compose[@]}" port guard-proxy 9090 | head -n 1)"
budget_addr="$("${compose[@]}" port llm-budget-proxy 4000 | head -n 1)"

case "$proxy_addr" in 127.0.0.1:*) ;; *) echo "Unexpected non-loopback guard-proxy bind: ${proxy_addr}" >&2; exit 1 ;; esac
case "$admin_addr" in 127.0.0.1:*) ;; *) echo "Unexpected non-loopback admin bind: ${admin_addr}" >&2; exit 1 ;; esac
case "$budget_addr" in 127.0.0.1:*) ;; *) echo "Unexpected non-loopback llm-budget-proxy bind: ${budget_addr}" >&2; exit 1 ;; esac

vuln_args=()
if [ "$vuln_benchmark" = "true" ]; then
  vuln_args+=(--vuln-benchmark)
fi

run_tracked env -u FIREWORKS_API_KEY -u ANTHROPIC_API_KEY -u UPSTREAM_API_KEY \
  python3 deploy/local/strix_lab_runner.py \
  --proxy-url "http://${proxy_addr}" \
  --admin-url "http://${admin_addr}" \
  --llm-base-url "http://${budget_addr}${runner_llm_path}" \
  --compose-project "$project" \
  --provider "$runner_provider" \
  --expected-guard-mode "$guard_mode" \
  ${vuln_args[@]+"${vuln_args[@]}"} \
  ${runner_extra_args[@]+"${runner_extra_args[@]}"}
