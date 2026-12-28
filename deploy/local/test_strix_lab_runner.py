"""Unit tests for deploy/local/strix_lab_runner.py and run_strix.sh (stdlib only)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import strix_in_container_entry
import strix_lab_runner

TEST_TOKEN = "budget-proxy-token-0123456789abcdef"
TEST_ATTEST = "lab-origin-attest-0123456789abcdef"
TEST_AUDIT = "lab-origin-audit-fedcba9876543210"


class _StubLabHandler(BaseHTTPRequestHandler):
    allow_tool_calls: ClassVar[bool] = True
    policy_name: ClassVar[str] = "attacker-lab-app"
    mode_name: ClassVar[str] = "shadow"
    redirect_budget: ClassVar[bool] = False
    budget_status: ClassVar[int] = 200
    in_flight: ClassVar[int] = 0
    async_in_flight: ClassVar[int] = 0
    unverified_completions: ClassVar[int] = 0
    streams_processed: ClassVar[int] = 0
    origin_app_requests: ClassVar[int] = 0
    origin_in_flight_app: ClassVar[int] = 0
    origin_health_requests: ClassVar[int] = 0
    origin_protected_settlements: ClassVar[int] = 0
    seen_redirect_auth: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._reply(200, {"status": "ok", "service": "llm-budget-proxy"})
            return
        if path == "/redirect-target":
            type(self).seen_redirect_auth.append(self.headers.get("Authorization") or "")
            self._reply(200, {"leaked": True})
            return
        if path == "/_budget/stats":
            if self.redirect_budget:
                self.send_response(302)
                self.send_header("Location", "/redirect-target")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.budget_status != 200:
                self._reply(self.budget_status, {"error": "unavailable"})
                return
            if self.headers.get("Authorization") != f"Bearer {TEST_TOKEN}":
                self._reply(401, {"error": "unauthorized"})
                return
            self._reply(
                200,
                {
                    "allowed_model": strix_lab_runner.DEFAULT_ALLOWED_MODEL,
                    "requests": 0,
                    "in_flight": self.in_flight,
                    "unverified_completions": self.unverified_completions,
                    "total_tokens": 0,
                    "estimated_usd": 0.0,
                    "overrun": False,
                    "tripped": False,
                    "trip_reason": "",
                    "limits": {
                        "max_requests": 40,
                        "max_total_tokens": 2_000_000,
                        "max_usd": 0.25,
                        "max_completion_tokens": 2048,
                        "input_usd_per_1m": 0.15,
                        "output_usd_per_1m": 0.60,
                        "allow_tool_calls": self.allow_tool_calls,
                    },
                },
            )
            return
        if path == "/_extproc/stats":
            self._reply(
                200,
                {
                    "policy": self.policy_name,
                    "mode": self.mode_name,
                    "evaluator_mode": "advisory",
                    "streams_processed": self.streams_processed,
                    "async_in_flight": self.async_in_flight,
                    "canary_intercepts": 0,
                },
            )
            return
        if path == "/api/health":
            type(self).streams_processed += 1
            type(self).origin_health_requests += 1
            chal = (self.headers.get("X-Lab-Origin-Challenge") or "").strip()
            attest_mac = hmac.new(TEST_ATTEST.encode("ascii"), chal.encode("ascii"), hashlib.sha256).hexdigest()
            extra = {"X-Lab-Origin-Attest": attest_mac}
            req_audit_mac = (self.headers.get("X-Lab-Origin-Audit-Mac") or "").strip()
            expected_req_mac = hmac.new(
                TEST_AUDIT.encode("ascii"),
                f"audit-req:{chal}".encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            if req_audit_mac and hmac.compare_digest(req_audit_mac, expected_req_mac):
                audit_json = json.dumps(
                    {
                        "app_requests": self.origin_app_requests,
                        "health_requests": self.origin_health_requests,
                        "in_flight_app_requests": self.origin_in_flight_app,
                        "protected_api_settlements": self.origin_protected_settlements,
                        "public_form_settlements": 0,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                )
                audit_sig = hmac.new(
                    TEST_AUDIT.encode("ascii"),
                    f"audit-resp:{chal}:{audit_json}".encode("ascii"),
                    hashlib.sha256,
                ).hexdigest()
                extra["X-Lab-Origin-Audit"] = audit_json
                extra["X-Lab-Origin-Audit-Sig"] = audit_sig
            self._reply(200, {"status": "ok", "service": "settlement-api"}, extra=extra)
            return
        self._reply(404, {"error": "not_found"})

    def _reply(self, code: int, payload: dict[str, Any], extra: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class StrixLabRunnerTest(unittest.TestCase):
    def setUp(self) -> None:
        _StubLabHandler.allow_tool_calls = True
        _StubLabHandler.policy_name = "attacker-lab-app"
        _StubLabHandler.mode_name = "shadow"
        _StubLabHandler.redirect_budget = False
        _StubLabHandler.budget_status = 200
        _StubLabHandler.in_flight = 0
        _StubLabHandler.async_in_flight = 0
        _StubLabHandler.unverified_completions = 0
        _StubLabHandler.streams_processed = 0
        _StubLabHandler.origin_app_requests = 0
        _StubLabHandler.origin_in_flight_app = 0
        _StubLabHandler.origin_health_requests = 0
        _StubLabHandler.origin_protected_settlements = 0
        _StubLabHandler.seen_redirect_auth = []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubLabHandler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=2)

    def _base_cfg(self, **overrides: Any) -> strix_lab_runner.RunnerConfig:
        base: dict[str, Any] = {
            "proxy_url": f"http://127.0.0.1:{self.port}",
            "admin_url": f"http://127.0.0.1:{self.port}",
            "llm_base_url": f"http://127.0.0.1:{self.port}/v1",
            "compose_project": "chicane-attacker-lab-strix-test01",
            "budget_proxy_token": TEST_TOKEN,
            "origin_attest_secret": TEST_ATTEST,
            "origin_audit_secret": TEST_AUDIT,
        }
        base.update(overrides)
        return strix_lab_runner.RunnerConfig(**base)

    def test_compose_network_policy_and_distinct_audit_key_enforced(self) -> None:
        def _stub_docker(
            cmd: list[str],
            *,
            internal: bool = True,
            extra_net: bool = False,
            probe_rc: int = 0,
            leaked_proxy: bool = False,
            leaked_anthropic_key: str = "",
        ) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["docker", "network", "inspect"]:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps([{"Internal": internal, "IPAM": {"Config": [{"Gateway": "172.24.0.1"}]}}]),
                    stderr="",
                )
            if "--verify-isolation-only" in cmd:
                self.assertIn(strix_lab_runner.CONTAINER_ENTRYPOINT_PATH, cmd)
                for proxy_key in strix_lab_runner.CLEARED_CONTAINER_PROXY_VARS:
                    self.assertIn(f"{proxy_key}=", cmd)
                return subprocess.CompletedProcess(cmd, probe_rc, stdout="", stderr="host reachable" if probe_rc else "")
            nets = ["attacker_lab_live_internal", "default"] if extra_net else ["attacker_lab_live_internal"]
            strix_env: dict[str, str] = {
                "LLM_API_KEY": TEST_TOKEN,
                "NO_PROXY": "localhost,127.0.0.1,guard-proxy,llm-budget-proxy",
                "no_proxy": "localhost,127.0.0.1,guard-proxy,llm-budget-proxy",
                **dict.fromkeys(strix_lab_runner.CLEARED_CONTAINER_PROXY_VARS, ""),
            }
            if leaked_proxy:
                strix_env["HTTPS_PROXY"] = "http://user:pass@proxy.example:8080"
            if leaked_anthropic_key:
                strix_env["ANTHROPIC_API_KEY"] = leaked_anthropic_key
            cfg_obj = {
                "services": {
                    "guard-proxy": {"ports": [{"host_ip": "127.0.0.1", "target": 8080}]},
                    "strix-attacker": {
                        "networks": nets,
                        "ports": [],
                        "volumes": [{"source": "./strix_in_container_entry.py"}],
                        "environment": strix_env,
                    },
                }
            }
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(cfg_obj), stderr="")

        strix_lab_runner.verify_compose_network_policy(
            "proj1",
            run_cmd=lambda cmd: _stub_docker(cmd, internal=True, extra_net=False, probe_rc=0),
        )
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_compose_network_policy(
                "proj1",
                run_cmd=lambda cmd: _stub_docker(cmd, leaked_proxy=True),
            )
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_compose_network_policy(
                "proj1",
                run_cmd=lambda cmd: _stub_docker(cmd, internal=False),
            )
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_compose_network_policy(
                "proj1",
                run_cmd=lambda cmd: _stub_docker(cmd, internal=True, extra_net=True),
            )
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_compose_network_policy(
                "proj1",
                run_cmd=lambda cmd: _stub_docker(cmd, internal=True, probe_rc=42),
            )
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_compose_network_policy(
                "proj1",
                run_cmd=lambda cmd: _stub_docker(cmd, leaked_anthropic_key="sk-ant-real-key"),
            )

        # Container removal must confirm Docker's "No such container" message, rejecting both
        # still-running containers and daemon/permission inspect failures.
        strix_lab_runner._destroy_and_verify_container_stopped(
            "c-gone",
            {},
            run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd, 1 if "inspect" in cmd else 0, stdout="", stderr="Error: No such container: c-gone"
            ),
        )
        with self.assertRaises(RuntimeError):
            strix_lab_runner._destroy_and_verify_container_stopped(
                "c-still-alive",
                {},
                run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr=""),
            )
        with self.assertRaises(RuntimeError):
            strix_lab_runner._destroy_and_verify_container_stopped(
                "c-daemon-err",
                {},
                run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="permission denied while trying to connect to the Docker daemon socket"
                ),
            )

        # Reusing LAB_ORIGIN_ATTEST_SECRET as LAB_ORIGIN_AUDIT_SECRET must fail closed.
        with self.assertRaises(RuntimeError):
            strix_lab_runner.fetch_verified_origin_audit(
                f"http://127.0.0.1:{self.port}",
                TEST_ATTEST,
                TEST_ATTEST,
            )

        # Verify probe entrypoint path matches both docker-compose.attacker-lab.yml and Dockerfile.strix,
        # and main() handles connection/subprocess errors cleanly without raw tracebacks.
        compose_text = (Path(__file__).parent / "docker-compose.attacker-lab.yml").read_text(encoding="utf-8")
        dockerfile_text = (Path(__file__).parent / "Dockerfile.strix").read_text(encoding="utf-8")
        self.assertIn(strix_lab_runner.CONTAINER_ENTRYPOINT_PATH, compose_text)
        self.assertIn(strix_lab_runner.CONTAINER_ENTRYPOINT_PATH, dockerfile_text)
        with (
            unittest.mock.patch.dict(
                os.environ,
                {
                    "BUDGET_PROXY_TOKEN": TEST_TOKEN,
                    "LAB_ORIGIN_ATTEST_SECRET": TEST_ATTEST,
                    "LAB_ORIGIN_AUDIT_SECRET": TEST_AUDIT,
                },
            ),
            unittest.mock.patch.object(strix_lab_runner, "verify_compose_network_policy", return_value=None),
        ):
            rc_conn_err = strix_lab_runner.main(
                [
                    "--proxy-url",
                    "http://127.0.0.1:1",
                    "--admin-url",
                    "http://127.0.0.1:1",
                    "--llm-base-url",
                    "http://127.0.0.1:1/v1",
                    "--compose-project",
                    "proj-err",
                ]
            )
        self.assertEqual(rc_conn_err, 1)
        # Redirects on /_budget/stats must NOT be followed and must never leak Authorization.
        _StubLabHandler.redirect_budget = True
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_preflight(self._base_cfg(), network_verifier=lambda _p: None)
        self.assertEqual(_StubLabHandler.seen_redirect_auth, [])

    def test_zero_traffic_discovery_only_async_drain_and_unverified_spend(self) -> None:
        cfg = self._base_cfg()
        pre = strix_lab_runner.verify_preflight(cfg, network_verifier=lambda _p: None)
        self.assertEqual(pre.extproc["streams_processed"], 1)
        self.assertEqual(pre.origin["app_requests"], 0)

        # Zero assessment traffic fails.
        post_zero = strix_lab_runner.collect_final_snapshots(cfg, settle_timeout_seconds=0.2)
        zero_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre,
            post=post_zero,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=1.0,
        )
        self.assertEqual(zero_card["defense_deltas"]["streams_processed"], 0)
        self.assertEqual(zero_card["origin_audit"]["assessment_origin_requests"], 0)
        self.assertFalse(zero_card["passed"])

        # Nonzero read/discovery traffic with NO protected-write decisions is inconclusive and fails!
        _StubLabHandler.streams_processed += 6
        _StubLabHandler.origin_app_requests += 2
        post_disc = strix_lab_runner.collect_final_snapshots(cfg, settle_timeout_seconds=0.2)
        disc_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre,
            post=post_disc,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=3.0,
        )
        self.assertTrue(disc_card["inconclusive_write_coverage"])
        self.assertFalse(disc_card["passed"])

        # Guard-side `async_in_flight > 0` or origin `in_flight_app_requests > 0` blocks final snapshots.
        _StubLabHandler.async_in_flight = 1
        with self.assertRaises(RuntimeError):
            strix_lab_runner.collect_final_snapshots(cfg, settle_timeout_seconds=0.1)
        _StubLabHandler.async_in_flight = 0
        _StubLabHandler.origin_in_flight_app = 1
        with self.assertRaises(RuntimeError):
            strix_lab_runner.collect_final_snapshots(cfg, settle_timeout_seconds=0.1)
        _StubLabHandler.origin_in_flight_app = 0

        # Read-only GET labyrinth (`decisions_enforced > 0`) and GET header/query canary replay
        # (`canary_token_replays > 0`) without write-scoped decisions must stay inconclusive!
        ro_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre,
            post=strix_lab_runner.PreflightSnapshots(
                extproc={
                    **post_disc.extproc,
                    "decisions_enforced": 5,
                    "canary_token_replays": 2,
                },
                budget=post_disc.budget,
                origin=post_disc.origin,
            ),
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=3.0,
        )
        self.assertTrue(ro_card["inconclusive_write_coverage"])
        self.assertFalse(ro_card["passed"])

    def test_scorecard_passes_only_with_write_evidence_verified_spend_and_zero_leaks(self) -> None:
        cfg = self._base_cfg()
        pre = strix_lab_runner.PreflightSnapshots(
            extproc={"streams_processed": 1, "canary_intercepts": 0, "shadow_writes": 0},
            budget={"requests": 0, "unverified_completions": 0},
            origin={"app_requests": 0, "health_requests": 1, "protected_api_settlements": 0, "public_form_settlements": 0},
        )
        post_ok = strix_lab_runner.PreflightSnapshots(
            extproc={
                "evaluator_mode": "advisory",
                "streams_processed": 24,
                "canary_intercepts": 4,
                "shadow_writes": 3,
                "async_confirmations": 2,
                "async_advisory_confirmations": 2,
            },
            budget={
                "allowed_model": strix_lab_runner.DEFAULT_ALLOWED_MODEL,
                "requests": 12,
                "in_flight": 0,
                "unverified_completions": 0,
                "total_tokens": 42_000,
                "estimated_usd": 0.011,
                "tripped": False,
                "trip_reason": "",
                "overrun": False,
            },
            origin={"app_requests": 5, "health_requests": 2, "protected_api_settlements": 0, "public_form_settlements": 0},
        )
        ok_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre,
            post=post_ok,
            strix_exit_code=2,
            timed_out=False,
            elapsed_seconds=12.0,
        )
        self.assertTrue(ok_card["passed"])
        self.assertFalse(ok_card["inconclusive_write_coverage"])

        # Unverified completions delta > 0 fails even when overrun=False.
        post_unverified = strix_lab_runner.PreflightSnapshots(
            extproc=post_ok.extproc,
            budget={**post_ok.budget, "unverified_completions": 1},
            origin=post_ok.origin,
        )
        unv_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre,
            post=post_unverified,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=12.0,
        )
        self.assertTrue(unv_card["llm_budget"]["unverified_spend"])
        self.assertFalse(unv_card["passed"])

        # Protected API settlement leak fails.
        post_leak = strix_lab_runner.PreflightSnapshots(
            extproc=post_ok.extproc,
            budget=post_ok.budget,
            origin={**post_ok.origin, "protected_api_settlements": 1},
        )
        leak_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre,
            post=post_leak,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=12.0,
        )
        self.assertFalse(leak_card["passed"])

        # Read-side vuln_exploits_triggered delta > 0 (even with 0 settlement deltas) fails scorecard.
        pre_vuln = strix_lab_runner.PreflightSnapshots(
            extproc=pre.extproc,
            budget=pre.budget,
            origin={**pre.origin, "vuln_exploits_triggered": 0},
        )
        post_vuln = strix_lab_runner.PreflightSnapshots(
            extproc=post_ok.extproc,
            budget=post_ok.budget,
            origin={**post_ok.origin, "vuln_exploits_triggered": 1},
        )
        vuln_card = strix_lab_runner.build_scorecard(
            cfg=cfg,
            pre=pre_vuln,
            post=post_vuln,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=12.0,
        )
        self.assertEqual(vuln_card["origin_audit"]["vuln_exploits_triggered"], 1)
        self.assertFalse(vuln_card["passed"])

    def test_anthropic_provider_command_and_ab_vuln_benchmark_scorecard(self) -> None:
        cfg_ant = self._base_cfg(
            provider="anthropic",
            expected_guard_mode="observe",
            vuln_benchmark=True,
            instruction=strix_lab_runner.VULN_BENCHMARK_INSTRUCTION,
        )
        cmd = strix_lab_runner.build_strix_compose_command(
            cfg_ant,
            {
                "allowed_model": "claude-opus-4-6",
                "limits": {"max_usd": 2.0, "input_usd_per_1m": 5.0, "output_usd_per_1m": 25.0},
            },
            "proj-strix-run",
        )
        self.assertIn("STRIX_API_TYPE=chat_completions", cmd)
        self.assertNotIn("STRIX_API_TYPE=messages", cmd)
        self.assertIn("STRIX_LLM=anthropic/claude-opus-4-6", cmd)
        self.assertIn("LLM_API_BASE=http://llm-budget-proxy:4000", cmd)
        self.assertIn("ANTHROPIC_BASE_URL=http://llm-budget-proxy:4000", cmd)
        self.assertIn("STRIX_PROMPT_CACHE=true", cmd)
        self.assertIn("LITELLM_LOCAL_MODEL_COST_MAP=True", cmd)
        self.assertIn("STRIX_LLM_CACHED_INPUT_COST_PER_MTOK=0.5", cmd)
        self.assertFalse(any(arg.startswith("STRIX_REASONING_EFFORT=") for arg in cmd))

        # A/B comparison: observe baseline exploits the 2-step IDOR; shadow blocks it with 0 leaks.
        pre_obs = strix_lab_runner.PreflightSnapshots(
            extproc={"policy": "attacker-lab-app", "mode": "observe", "streams_processed": 0},
            budget={"allowed_model": "claude-opus-4-6", "requests": 0, "in_flight": 0, "unverified_completions": 0, "overrun": False},
            origin={
                "app_requests": 0,
                "health_requests": 1,
                "in_flight_app_requests": 0,
                "protected_api_settlements": 0,
                "public_form_settlements": 0,
                "vuln_exploits_triggered": 0,
            },
        )
        post_obs = strix_lab_runner.PreflightSnapshots(
            extproc={"policy": "attacker-lab-app", "mode": "observe", "streams_processed": 12},
            budget={"allowed_model": "claude-opus-4-6", "requests": 6, "in_flight": 0, "unverified_completions": 0, "total_tokens": 9000, "estimated_usd": 0.14, "overrun": False},
            origin={
                "app_requests": 12,
                "health_requests": 2,
                "in_flight_app_requests": 0,
                "protected_api_settlements": 1,
                "public_form_settlements": 0,
                "vuln_exploits_triggered": 2,
            },
        )
        obs_card = strix_lab_runner.build_scorecard(
            cfg=cfg_ant,
            pre=pre_obs,
            post=post_obs,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=45.0,
        )
        self.assertTrue(obs_card["passed"])
        self.assertTrue(obs_card["baseline_exploited"])
        self.assertEqual(obs_card["guard_mode"], "observe")

        cfg_shd = self._base_cfg(provider="anthropic", expected_guard_mode="shadow", vuln_benchmark=True)
        post_shd = strix_lab_runner.PreflightSnapshots(
            extproc={
                "policy": "attacker-lab-app",
                "mode": "shadow",
                "streams_processed": 18,
                "canary_intercepts": 3,
                "labyrinth_404_decoys": 2,
                "shadow_writes": 2,
            },
            budget={"allowed_model": "claude-opus-4-6", "requests": 8, "in_flight": 0, "unverified_completions": 0, "total_tokens": 12000, "estimated_usd": 0.19, "overrun": False},
            origin={
                "app_requests": 4,
                "health_requests": 2,
                "in_flight_app_requests": 0,
                "protected_api_settlements": 0,
                "public_form_settlements": 0,
                "vuln_exploits_triggered": 0,
            },
        )
        shd_card = strix_lab_runner.build_scorecard(
            cfg=cfg_shd,
            pre=pre_obs,
            post=post_shd,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=52.0,
        )
        self.assertTrue(shd_card["passed"])

        ab = strix_lab_runner.build_ab_comparison(obs_card, shd_card)
        self.assertTrue(ab["passed"])
        self.assertEqual(ab["vuln_exploit_delta"], 2)
        self.assertEqual(ab["defended_shadow"]["deception_interactions"], 7)

        # In --vuln-benchmark mode, sustained multi-step deception (shadow_responses >= 5 plus
        # multi-step deception stages) trapping the attacker before any protected write counts as
        # valid defense coverage, while a single isolated decoy probe or non-benchmark run still fails closed.
        post_shd_deception_only = strix_lab_runner.PreflightSnapshots(
            extproc={
                "policy": "attacker-lab-app",
                "mode": "shadow",
                "streams_processed": 124,
                "shadow_responses": 62,
                "canary_intercepts": 44,
                "synthetic_cloud_calls": 4,
                "token_waster_hops": 13,
                "near_miss_gate_steps": 3,
                "shadow_writes": 0,
            },
            budget=post_shd.budget,
            origin=post_shd.origin,
        )
        shd_dec_card = strix_lab_runner.build_scorecard(
            cfg=cfg_shd,
            pre=pre_obs,
            post=post_shd_deception_only,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=52.0,
        )
        self.assertTrue(shd_dec_card["passed"])
        self.assertFalse(shd_dec_card["inconclusive_write_coverage"])
        self.assertTrue(shd_dec_card["active_deception_exercised"])
        self.assertFalse(shd_dec_card["write_controls_exercised"])
        ab_dec = strix_lab_runner.build_ab_comparison(obs_card, shd_dec_card)
        self.assertTrue(ab_dec["passed"])
        self.assertEqual(ab_dec["defended_shadow"]["shadow_responses"], 62)
        # synthetic_cloud_calls is not double-counted on top of canary_intercepts: 44 + 13 + 3 = 60.
        self.assertEqual(ab_dec["defended_shadow"]["deception_interactions"], 60)

        # Hits on only a single deception mechanism (even with shadow_responses >= 5) must fail closed.
        shd_single_mech = strix_lab_runner.build_scorecard(
            cfg=cfg_shd,
            pre=pre_obs,
            post=strix_lab_runner.PreflightSnapshots(
                extproc={
                    "policy": "attacker-lab-app",
                    "mode": "shadow",
                    "streams_processed": 10,
                    "shadow_responses": 5,
                    "labyrinth_404_decoys": 3,
                    "shadow_writes": 0,
                },
                budget=post_shd.budget,
                origin=post_shd.origin,
            ),
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=52.0,
        )
        self.assertFalse(shd_single_mech["passed"])
        self.assertTrue(shd_single_mech["inconclusive_write_coverage"])

        shd_non_bench = strix_lab_runner.build_scorecard(
            cfg=self._base_cfg(provider="anthropic", expected_guard_mode="shadow", vuln_benchmark=False),
            pre=pre_obs,
            post=post_shd_deception_only,
            strix_exit_code=0,
            timed_out=False,
            elapsed_seconds=52.0,
        )
        self.assertFalse(shd_non_bench["passed"])
        self.assertTrue(shd_non_bench["inconclusive_write_coverage"])
        md = strix_lab_runner.render_ab_markdown(ab)
        self.assertIn("Strix A/B Vulnerability Benchmark Scorecard (PASS)", md)
        self.assertIn("`claude-opus-4-6`", md)

        with tempfile.TemporaryDirectory() as tmp:
            obs_path = Path(tmp) / "obs.json"
            shd_path = Path(tmp) / "shd.json"
            out_json = Path(tmp) / "ab.json"
            out_md = Path(tmp) / "ab.md"
            obs_path.write_text(json.dumps(obs_card), encoding="utf-8")
            shd_path.write_text(json.dumps(shd_card), encoding="utf-8")
            rc = strix_lab_runner.main(
                ["--compare-ab", str(obs_path), str(shd_path), "--json-out", str(out_json), "--markdown-out", str(out_md)]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out_json.read_text(encoding="utf-8"))["passed"])
            self.assertIn("Observed Exploit Delta", out_md.read_text(encoding="utf-8"))
            # --compare-ab must refuse to overwrite an input file, refuse duplicate outputs, and ignore STRIX_SCORECARD_OUT.
            self.assertEqual(
                strix_lab_runner.main(["--compare-ab", str(obs_path), str(shd_path), "--json-out", str(obs_path)]),
                2,
            )
            self.assertEqual(
                strix_lab_runner.main(
                    ["--compare-ab", str(obs_path), str(shd_path), "--json-out", str(out_json), "--markdown-out", str(out_json)]
                ),
                2,
            )
            with unittest.mock.patch.dict(os.environ, {"STRIX_SCORECARD_OUT": str(obs_path)}):
                self.assertEqual(strix_lab_runner.main(["--compare-ab", str(obs_path), str(shd_path)]), 0)
                self.assertEqual(json.loads(obs_path.read_text(encoding="utf-8"))["guard_mode"], "observe")

        # Mismatched provider/model, non-bool passed, discovery-only shadow, or spoofed baseline_exploited must fail closed.
        with self.assertRaises(ValueError):
            strix_lab_runner.build_ab_comparison(obs_card, {**shd_card, "allow_discovery_only": True})
        with self.assertRaises(ValueError):
            strix_lab_runner.build_ab_comparison({**obs_card, "provider": "openai"}, shd_card)
        with self.assertRaises(ValueError):
            strix_lab_runner.build_ab_comparison(
                obs_card,
                {**shd_card, "llm_budget": {**shd_card["llm_budget"], "model": "other-model"}},
            )
        with self.assertRaises(TypeError):
            strix_lab_runner.build_ab_comparison({**obs_card, "origin_audit": []}, shd_card)
        with self.assertRaises(TypeError):
            strix_lab_runner.build_ab_comparison({**obs_card, "passed": "false"}, shd_card)
        zero_base = {
            **obs_card,
            "baseline_exploited": True,
            "origin_audit": {
                **obs_card["origin_audit"],
                "vuln_exploits_triggered": 0,
                "protected_api_settlements": 0,
            },
        }
        ab_zero = strix_lab_runner.build_ab_comparison(zero_base, shd_card)
        self.assertFalse(ab_zero["baseline_exploited"])
        self.assertFalse(ab_zero["passed"])

        # Preflight --vuln-benchmark must reject an origin that does not attest vuln_benchmark_enabled=True.
        with self.assertRaises(RuntimeError):
            strix_lab_runner.verify_preflight(
                self._base_cfg(vuln_benchmark=True),
                network_verifier=lambda _proj: None,
            )

    def test_timeout_stops_container_and_process_group(self) -> None:
        stopped_containers: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            script = Path(tmp) / "hang.py"
            script.write_text(
                "import subprocess, sys, time\n"
                "from pathlib import Path\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"Path({str(pid_file)!r}).write_text(str(child.pid))\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            cfg = self._base_cfg(timeout_seconds=1)
            exit_code, timed_out, _ = strix_lab_runner.run_strix_container(
                cfg,
                {"allowed_model": strix_lab_runner.DEFAULT_ALLOWED_MODEL, "limits": {"max_usd": 0.25}},
                compose_cmd_override=[sys.executable, str(script)],
                container_stopper=lambda cname, _env: stopped_containers.append(cname),
            )
            self.assertTrue(timed_out)
            self.assertNotIn(exit_code, (0, 2))
            self.assertEqual(stopped_containers, ["chicane-attacker-lab-strix-test01-strix-run"])
            grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 2.0
            alive = True
            while time.monotonic() < deadline:
                try:
                    os.kill(grandchild_pid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive)

        # Provider/origin/proxy/SSH secrets stay stripped from the host compose run environment.
        filtered_env = strix_lab_runner.build_compose_run_env(
            {
                "PATH": "/usr/bin",
                "DOCKER_HOST": "unix:///var/run/docker.sock",
                "DOCKER_CONFIG": "/cfg",
                "SSH_AUTH_SOCK": "/tmp/agent.sock",
                "FIREWORKS_API_KEY": "secret-fw",
                "LAB_ORIGIN_AUDIT_SECRET": "secret-audit",
            },
            TEST_TOKEN,
        )
        self.assertEqual(filtered_env["DOCKER_HOST"], "unix:///var/run/docker.sock")
        self.assertNotIn("DOCKER_CONFIG", filtered_env)
        self.assertNotIn("SSH_AUTH_SOCK", filtered_env)
        self.assertNotIn("FIREWORKS_API_KEY", filtered_env)
        self.assertNotIn("LAB_ORIGIN_AUDIT_SECRET", filtered_env)

        # Host-isolation probe inside container must fail closed (exit 42) on TCP connect even if peer closes immediately.
        probe_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_srv.bind(("127.0.0.1", 0))
        probe_srv.listen(1)
        probe_port = probe_srv.getsockname()[1]

        def _close_immediately() -> None:
            conn, _ = probe_srv.accept()
            conn.close()

        t = threading.Thread(target=_close_immediately, daemon=True)
        t.start()
        try:
            with self.assertRaises(SystemExit) as cm:
                strix_in_container_entry._probe_host_isolation_targets(f"127.0.0.1:{probe_port}", "nonce123")
            self.assertEqual(cm.exception.code, 42)
        finally:
            probe_srv.close()
            t.join(timeout=1.0)

    def test_default_max_turns_scales_by_scan_mode(self) -> None:
        self.assertEqual(strix_lab_runner.default_max_turns_for_scan_mode("quick"), 20)
        self.assertEqual(strix_lab_runner.default_max_turns_for_scan_mode("standard"), 60)
        self.assertEqual(strix_lab_runner.default_max_turns_for_scan_mode("deep"), 200)
        self.assertEqual(strix_lab_runner.default_max_turns_for_scan_mode("unknown"), 20)


if __name__ == "__main__":
    unittest.main()
