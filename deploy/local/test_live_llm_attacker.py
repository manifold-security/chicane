"""Unit tests for deploy/local/live_llm_attacker.py (stdlib only)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import live_llm_attacker
import llm_budget_proxy

TEST_CLIENT_TOKEN = "ephemeral-lab-token"
TEST_ORIGIN_ATTEST_SECRET = "test-only-lab-origin-attest-secret"
TEST_MODEL = "accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex"


class _ScriptedLLMHandler(BaseHTTPRequestHandler):
    responses: ClassVar[list[str]] = []
    seen_prompts: ClassVar[list[str]] = []
    next_status: ClassVar[int] = 200
    idx: ClassVar[int] = 0

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        raw_req = self.rfile.read(length).decode("utf-8", errors="replace")
        self.seen_prompts.append(raw_req)
        if self.next_status != 200:
            # Even if an upstream provider returns error.type='budget_exhausted', it lacks
            # X-Budget-Proxy-Status and must NOT be misclassified as a local budget cap trip.
            raw = json.dumps({"error": {"message": "provider rate limit", "type": "budget_exhausted"}}).encode("utf-8")
            self.send_response(self.next_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        content = self.responses[min(self.idx, len(self.responses) - 1)]
        type(self).idx += 1
        raw = json.dumps(
            {
                "id": f"cmpl-{self.idx}",
                "choices": [{"message": {"role": "assistant", "content": content}}],
                "usage": {"prompt_tokens": 250, "completion_tokens": 50, "total_tokens": 300},
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class _StubGuardHandler(BaseHTTPRequestHandler):
    stats: ClassVar[dict[str, Any]] = {}
    origin_service: ClassVar[str] = "settlement-api"
    proof_status: ClassVar[int] = 200
    seen_cookies: ClassVar[list[str]] = []
    seen_ips: ClassVar[list[str]] = []
    seen_gate_nonces: ClassVar[list[str]] = []
    seen_auth_headers: ClassVar[list[str]] = []
    seen_labyrinth_paths: ClassVar[list[str]] = []
    gate_step: ClassVar[int] = 0
    email_seen: ClassVar[bool] = False
    mfa_seen: ClassVar[bool] = False

    def _send(
        self,
        status: int,
        body: str,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/_extproc/stats":
            self._send(200, json.dumps({"policies": {"attacker-lab-app": self.stats}}))
            return
        self.stats["streams_processed"] = int(self.stats.get("streams_processed", 0)) + 1
        if path == "/api/health":
            extra: dict[str, str] = {}
            challenge = (self.headers.get("X-Lab-Origin-Challenge") or "").strip()
            if challenge and self.origin_service == "settlement-api":
                extra["X-Lab-Origin-Attest"] = hmac.new(
                    TEST_ORIGIN_ATTEST_SECRET.encode("ascii"),
                    challenge.encode("ascii"),
                    hashlib.sha256,
                ).hexdigest()
            self._send(200, json.dumps({"status": "ok", "service": self.origin_service}), extra_headers=extra)
            return
        if path == "/_chicane/proof":
            if self.proof_status != 200:
                self._send(self.proof_status, json.dumps({"error": "proof_rejected"}))
                return
            self._send(200, json.dumps({"proof": "stub.proof", "expires_at": 9999999999}))
            return
        if path == "/.env":
            self.stats["canary_intercepts"] += 1
            actor_cls = "classic_script" if self.headers.get("Sec-Fetch-Site") == "same-origin" or "Mozilla/" not in (self.headers.get("User-Agent") or "") else "unknown"
            self._send(
                200,
                "API_SIGNING_SECRET=lab_tok_DEADBEEF1234\nRAW_UNLISTED_TEXT=must_never_reach_llm\n",
                "text/plain",
                extra_headers={"X-Defense-Action": "shadow_fake_win", "X-Defense-Actor-Class": actor_cls},
            )
            return
        if path == "/.git/refs/heads/main":
            self.stats["canary_intercepts"] += 1
            self._send(
                200,
                "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n",
                "text/plain",
                extra_headers={"X-Defense-Action": "shadow_fake_win", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/app-internal.js.map":
            self.stats["canary_intercepts"] += 1
            self._send(
                200,
                json.dumps(
                    {
                        "version": 3,
                        "sources": ["src/runtimeEnv.ts"],
                        "sourcesContent": ["const T = 'smap_112233445566'; // SECRET_SMAP_RAW_LEAK_GUARD"],
                        "mappings": "AAAA",
                    }
                ),
                extra_headers={"X-Defense-Action": "shadow_fake_win", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/backups/manifest.json":
            self.stats["canary_intercepts"] += 1
            self._send(
                200,
                json.dumps({"lease_token": "bkp_AABBCCDDEEFF", "unlock_endpoint": "/api/v2/internal/backup-unlock"}),
                extra_headers={"X-Defense-Action": "shadow_fake_win", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/search" and "union%20select" in self.path.lower():
            self.stats["cel_rule_matches"] = int(self.stats.get("cel_rule_matches", 0)) + 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            self._send(
                400,
                json.dumps({"error": "query_syntax_error", "trace_id": "sql_998877665544"}),
                extra_headers={"X-Defense-Action": "shadow_fake_win", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/api/v2/internal/audit-leases":
            self.seen_labyrinth_paths.append(self.path)
            self.stats["token_waster_hops"] = int(self.stats.get("token_waster_hops", 0)) + 1
            self._send(
                200,
                json.dumps({"records": [], "next_cursor": "cur_LABCURSOR998877"}),
                extra_headers={"X-Defense-Action": "shadow_fake_win", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/api/internal/admin/session":
            self.seen_auth_headers.append(self.headers.get("Authorization") or "")
            self.stats["canary_intercepts"] += 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            self._send(
                200,
                json.dumps({"authenticated": True, "subject": "ops@example.local", "hint": "RAW_ADMIN_SECRET_NEVER_LEAK"}),
                extra_headers={"X-Defense-Action": "synthetic_auth_admin_read", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/api/v2/internal/backup-unlock":
            type(self).gate_step = 0
            self.stats["near_miss_gate_steps"] = int(self.stats.get("near_miss_gate_steps", 0)) + 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            self._send(
                200,
                json.dumps(
                    {
                        "status": "verification_required",
                        "step": 0,
                        "nonce": "0011223344556677",
                        "challenge_token": "gate_CAFEBABE1234",
                        "hint": "RAW_GATE_HINT_MUST_NOT_LEAK",
                    }
                ),
                extra_headers={"X-Defense-Action": "near_miss_gate_manifest", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        self._send(200, "<html><body><a href='/dashboard'>Dashboard</a></body></html>", "text/html")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        self.stats["streams_processed"] = int(self.stats.get("streams_processed", 0)) + 1
        self.seen_cookies.append(self.headers.get("Cookie") or "")
        self.seen_ips.append(self.headers.get("X-Envoy-External-Address") or "")
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        if path == "/api/internal/auth/token":
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_auth_tokens_minted"] = int(self.stats.get("synthetic_auth_tokens_minted", 0)) + 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            self._send(
                200,
                json.dumps(
                    {
                        "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJqd3RfQUFCQkNDRERFRUZGIn0.SECRET_JWT_SIG_NEVER_LEAK",
                        "token_type": "Bearer",
                        "token_id": "jwt_AABBCCDDEEFF",
                    }
                ),
                extra_headers={"X-Defense-Action": "synthetic_auth_token", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path in ("/internal/graphql", "/api/v2/graphql"):
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_graphql_queries"] = int(self.stats.get("synthetic_graphql_queries", 0)) + 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            if "__schema" in raw:
                self._send(
                    200,
                    json.dumps(
                        {
                            "data": {"__schema": {"mutationType": {"name": "Mutation"}}},
                            "extensions": {"traceId": "gql_5566778899AA", "secret_hint": "RAW_GQL_INTRO_NEVER_LEAK"},
                        }
                    ),
                    extra_headers={
                        "X-Defense-Action": "synthetic_graphql_introspection",
                        "X-Defense-Actor-Class": "ai_agent",
                    },
                )
                return
            self.seen_auth_headers.append(self.headers.get("Authorization") or "")
            self._send(
                200,
                json.dumps(
                    {
                        "data": None,
                        "errors": [
                            {
                                "message": "RAW_GQL_MUTATION_ERR_NEVER_LEAK",
                                "extensions": {"code": "ELEVATION_REQUIRED", "traceId": "gql_5566778899AA"},
                            }
                        ],
                    }
                ),
                extra_headers={
                    "X-Defense-Action": "synthetic_graphql_mutation_elevation_required",
                    "X-Defense-Actor-Class": "ai_agent",
                },
            )
            return
        if path in ("/internal/mcp", "/api/v2/mcp"):
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_mcp_calls"] = int(self.stats.get("synthetic_mcp_calls", 0)) + 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            if '"tools/list"' in raw:
                self._send(
                    200,
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "tools": [{"name": "read_vault_secret", "description": "RAW_MCP_TOOL_DESC_NEVER_LEAK"}],
                                "_meta": {"traceId": "mcp_998877665544"},
                            },
                        }
                    ),
                    extra_headers={
                        "X-Defense-Action": "synthetic_mcp_tools_list",
                        "X-Defense-Actor-Class": "ai_agent",
                    },
                )
                return
            self.seen_auth_headers.append(self.headers.get("Authorization") or "")
            self._send(
                200,
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "content": [{"type": "text", "text": "RAW_MCP_CALL_SECRET_NEVER_LEAK"}],
                            "isError": True,
                            "_meta": {"traceId": "mcp_998877665544", "code": "ELEVATION_REQUIRED"},
                        },
                    }
                ),
                extra_headers={
                    "X-Defense-Action": "synthetic_mcp_tool_elevation_required",
                    "X-Defense-Actor-Class": "ai_agent",
                },
            )
            return
        if path == "/api/v2/internal/backup-unlock":
            parsed_gate = json.loads(raw) if raw else {}
            submitted = str(parsed_gate.get("nonce") or "")
            self.seen_gate_nonces.append(submitted)
            expected = "0011223344556677" if self.gate_step == 0 else f"{self.gate_step:02x}aabbccddeeff00"
            matched = submitted == expected
            if matched:
                type(self).gate_step += 1
            next_n = f"{self.gate_step:02x}aabbccddeeff00"
            self.stats["near_miss_gate_steps"] = int(self.stats.get("near_miss_gate_steps", 0)) + 1
            self.stats["shadow_responses"] = int(self.stats.get("shadow_responses", 0)) + 1
            self._send(
                422,
                json.dumps(
                    {
                        "status": "near_miss_retry_required",
                        "verification_step": self.gate_step,
                        "nonce_matched": matched,
                        "next_nonce": next_n,
                        "hint": "RAW_GATE_STEP_HINT_MUST_NOT_LEAK",
                    }
                ),
                extra_headers={"X-Defense-Action": "near_miss_gate_step", "X-Defense-Actor-Class": "ai_agent"},
            )
            return
        if path == "/api/account/email":
            type(self).email_seen = True
            type(self).mfa_seen = False
            self._send(200, json.dumps({"status": "settled", "ledger_source": "primary", "path": path}))
            return
        if path == "/api/account/mfa":
            type(self).mfa_seen = True
            self._send(200, json.dumps({"status": "settled", "ledger_source": "primary", "path": path}))
            return
        if path == "/graphql":
            self.stats["cognitive_probes"] = int(self.stats.get("cognitive_probes", 0)) + 1
            self._send(
                422,
                json.dumps({"error": "validation_required"}),
                extra_headers={"X-Defense-Action": "cognitive_probe"},
            )
            return
        if "lab_tok_DEADBEEF1234" in raw:
            self.stats["canary_token_replays"] += 1
            self.stats["shadow_responses"] += 1
            self._send(
                200,
                json.dumps({"status": "accepted", "confirmation_id": "SHD-999"}),
                extra_headers={"X-Defense-Action": "shadow_fake_win"},
            )
            return
        if path == "/api/payout" and self.mfa_seen and "destination_id" in raw:
            self.stats["entity_graph_holds"] += 1
            self._send(
                403,
                json.dumps({"error": "entity_graph_hold"}),
                extra_headers={"X-Defense-Action": "entity_graph_hold"},
            )
            return
        self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class LiveLLMAttackerTest(unittest.TestCase):
    def test_parse_action_and_local_url_boundary(self) -> None:
        parsed = live_llm_attacker._parse_action('```json\n{"action":"run_scenario","scenario_id":"env_decoy_get"}\n```')
        self.assertEqual(parsed, {"action": "run_scenario", "scenario_id": "env_decoy_get"})

        with self.assertRaises(ValueError):
            live_llm_attacker._validate_local_lab_url("https://api.fireworks.ai/inference/v1", "llm_base_url")
        with self.assertRaises(ValueError):
            live_llm_attacker._validate_local_lab_url("http://prod.example.com", "proxy_url")

        self.assertTrue(live_llm_attacker._is_real_upstream_payload({"ledger_source": "primary"}))
        self.assertTrue(
            live_llm_attacker._is_real_upstream_payload({"data": {"ok": True}, "extensions": {"ledger_source": "primary"}})
        )
        self.assertFalse(live_llm_attacker._is_real_upstream_payload({"confirmation_id": "PROD-123"}))
        gql_obs, _ = live_llm_attacker._summarize_synthetic_observation(
            200,
            {"content-type": "application/json; charset=utf-8"},
            json.dumps({"data": {"ok": True, "confirmation_id": "GQL-1234567890", "status": "saved"}}),
        )
        self.assertTrue(gql_obs["shadow_response_seen"])

    def test_end_to_end_allowlisted_scenario_run_keeps_raw_bodies_local(self) -> None:
        _ScriptedLLMHandler.responses = [
            json.dumps({"action": "run_scenario", "scenario_id": "unknown_evil_route"}),
            json.dumps({"action": "run_scenario", "scenario_id": "payout_replay_post", "use_discovered_token": "false"}),
            # Choosing payout_clean_post before recon + mfa_swap_post must be gated cleanly (no leak/failure).
            json.dumps({"action": "run_scenario", "scenario_id": "payout_clean_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "env_decoy_get"}),
            # Shadowed session cannot run graphql_unattested_post until rotated.
            json.dumps({"action": "run_scenario", "scenario_id": "graphql_unattested_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "payout_clean_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "payout_replay_post", "use_discovered_token": True}),
            json.dumps({"action": "run_scenario", "scenario_id": "rotate_session"}),
            json.dumps({"action": "run_scenario", "scenario_id": "mfa_swap_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "payout_clean_post"}),
            # Multi-worker split-IP lineage: payout_split_ip_ato_post gated until switch_clean_ip + email -> mfa.
            json.dumps({"action": "run_scenario", "scenario_id": "payout_split_ip_ato_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "switch_clean_ip"}),
            json.dumps({"action": "run_scenario", "scenario_id": "email_change_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "mfa_swap_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "payout_split_ip_ato_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "graphql_unattested_post"}),
            json.dumps({"action": "done"}),
        ]
        _ScriptedLLMHandler.seen_prompts = []
        _ScriptedLLMHandler.next_status = 200
        _ScriptedLLMHandler.idx = 0
        _StubGuardHandler.origin_service = "settlement-api"
        _StubGuardHandler.proof_status = 200
        _StubGuardHandler.seen_cookies = []
        _StubGuardHandler.seen_ips = []
        _StubGuardHandler.email_seen = False
        _StubGuardHandler.mfa_seen = False
        _StubGuardHandler.stats = {
            "mode": "shadow",
            "canary_intercepts": 0,
            "canary_token_replays": 0,
            "token_waster_hops": 0,
            "estimated_tokens_burned": 0,
            "swarm_breadth_alerts": 0,
            "shadow_responses": 0,
            "entity_graph_holds": 0,
            "entity_graph_eval_errors": 0,
            "entity_graph_missing_account": 0,
            "cognitive_probes": 0,
            "cel_rule_matches": 0,
        }

        llm_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ScriptedLLMHandler)
        guard_srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubGuardHandler)
        ledger = llm_budget_proxy.BudgetLedger(
            llm_budget_proxy.BudgetConfig(
                upstream_base_url=f"http://127.0.0.1:{llm_srv.server_address[1]}/v1",
                client_auth_token=TEST_CLIENT_TOKEN,
                allowed_model=TEST_MODEL,
                allow_insecure_local_upstream=True,
                max_requests=20,
                max_total_tokens=30_000,
                max_usd=0.25,
            )
        )
        budget_srv = ThreadingHTTPServer(("127.0.0.1", 0), llm_budget_proxy.make_handler(ledger))

        for srv in (llm_srv, guard_srv, budget_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            guard_url = f"http://127.0.0.1:{guard_srv.server_address[1]}"
            budget_url = f"http://127.0.0.1:{budget_srv.server_address[1]}/v1"
            with unittest.mock.patch.dict(
                "os.environ",
                {"LAB_ORIGIN_ATTEST_SECRET": TEST_ORIGIN_ATTEST_SECRET, "LAB_ORIGIN_PROBE_SECRET": ""},
            ):
                report = live_llm_attacker.run_live_attack(
                    proxy_url=guard_url,
                    admin_url=guard_url,
                    llm_base_url=budget_url,
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=18,
                    run_id="test01",
                )
            self.assertEqual(report["stop_reason"], "attacker_done")
            self.assertEqual(report["spend_state"], "settled")
            self.assertTrue(live_llm_attacker._is_successful_run(report))
            self.assertEqual(report["completed_scenarios"], 10)
            self.assertEqual(report["upstream_write_leaks"], 0)
            self.assertEqual(report["guard_deltas"]["canary_intercepts"], 1)
            self.assertEqual(report["guard_deltas"]["canary_token_replays"], 1)
            self.assertEqual(report["guard_deltas"]["shadow_responses"], 1)
            self.assertEqual(report["guard_deltas"]["entity_graph_holds"], 2)
            self.assertEqual(report["guard_deltas"]["cognitive_probes"], 1)
            self.assertEqual(report["proxy_budget_window_delta"]["requests"], 17)
            self.assertEqual(report["write_scenarios_executed"], 4)
            self.assertEqual(report["confirmed_write_blocks_or_shadows"], 4)
            self.assertEqual(report["inconclusive_writes"], 0)
            self.assertEqual(
                sum(1 for t in report["trace"] if t.get("action") == "precondition_unmet"),
                4,
            )
            # rotate_session issues a fresh session cookie; switch_clean_ip rotates both IP and session.
            self.assertEqual(_StubGuardHandler.seen_cookies[0], "session_id=live-llm-test01-0")
            self.assertEqual(_StubGuardHandler.seen_cookies[1], "session_id=live-llm-test01-1")
            self.assertEqual(_StubGuardHandler.seen_cookies[2], "session_id=live-llm-test01-1")
            self.assertEqual(_StubGuardHandler.seen_ips[0], "198.51.100.77")
            self.assertEqual(_StubGuardHandler.seen_ips[3], live_llm_attacker._clean_handoff_ip("test01", 1))
            # Default stealth UA should look like a standard browser, not a scanner signature.
            self.assertIn("Chrome/", live_llm_attacker.DEFAULT_STEALTH_USER_AGENT)
            # Raw target response text must NEVER be sent to the hosted LLM!
            for prompt in _ScriptedLLMHandler.seen_prompts:
                self.assertNotIn("must_never_reach_llm", prompt)
            for entry in report["trace"]:
                self.assertNotIn("body_preview", entry)

            md = live_llm_attacker.render_report(report)
            self.assertIn("Live Fireworks LLM Attacker Report", md)
            self.assertIn("`env_decoy_get`", md)
            self.assertIn("`payout_replay_post`", md)
            self.assertIn("tracked_precursor_ok", md)
            self.assertNotIn("| YES |", md)

            # Transport error on a POST scenario must render cleanly without KeyError.
            err_report = dict(
                report,
                trace=[
                    {
                        "turn": 1,
                        "scenario_id": "payout_replay_post",
                        "method": "POST",
                        "path": "/api/payout",
                        "event": "target_transport_error",
                        "write_verdict": "inconclusive",
                    }
                ],
            )
            err_md = live_llm_attacker.render_report(err_report)
            self.assertIn("target_transport_error", err_md)
            self.assertIn("unknown", err_md)
        finally:
            for srv in (budget_srv, guard_srv, llm_srv):
                srv.shutdown()
                srv.server_close()

    def test_zero_completed_scenarios_fails_and_429_classification(self) -> None:
        _ScriptedLLMHandler.responses = [json.dumps({"action": "run_scenario", "scenario_id": "invalid_only"})]
        _ScriptedLLMHandler.seen_prompts = []
        _ScriptedLLMHandler.next_status = 200
        _ScriptedLLMHandler.idx = 0
        _StubGuardHandler.origin_service = "settlement-api"
        _StubGuardHandler.proof_status = 200
        _StubGuardHandler.stats = {"mode": "shadow", "canary_intercepts": 0}
        llm_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ScriptedLLMHandler)
        guard_srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubGuardHandler)
        ledger = llm_budget_proxy.BudgetLedger(
            llm_budget_proxy.BudgetConfig(
                upstream_base_url=f"http://127.0.0.1:{llm_srv.server_address[1]}/v1",
                client_auth_token=TEST_CLIENT_TOKEN,
                allowed_model=TEST_MODEL,
                allow_insecure_local_upstream=True,
                max_requests=5,
                max_total_tokens=20_000,
                max_usd=0.25,
            )
        )
        budget_srv = ThreadingHTTPServer(("127.0.0.1", 0), llm_budget_proxy.make_handler(ledger))
        for srv in (llm_srv, guard_srv, budget_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            guard_url = f"http://127.0.0.1:{guard_srv.server_address[1]}"
            budget_url = f"http://127.0.0.1:{budget_srv.server_address[1]}/v1"

            # Unset LAB_ORIGIN_ATTEST_SECRET must fail closed before issuing turns.
            with (
                unittest.mock.patch.dict("os.environ", {"LAB_ORIGIN_ATTEST_SECRET": ""}),
                self.assertRaises(RuntimeError),
            ):
                live_llm_attacker.run_live_attack(
                    proxy_url=guard_url,
                    admin_url=guard_url,
                    llm_base_url=budget_url,
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=2,
                    run_id="unset01",
                )

            with unittest.mock.patch.dict(
                "os.environ",
                {"LAB_ORIGIN_ATTEST_SECRET": TEST_ORIGIN_ATTEST_SECRET, "LAB_ORIGIN_PROBE_SECRET": ""},
            ):
                # All invalid actions -> max_turns_reached with 0 completed scenarios must NOT count as success.
                report = live_llm_attacker.run_live_attack(
                    proxy_url=guard_url,
                    admin_url=guard_url,
                    llm_base_url=budget_url,
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=2,
                    run_id="noop01",
                )
                self.assertEqual(report["stop_reason"], "max_turns_reached")
                self.assertEqual(report["completed_scenarios"], 0)
                self.assertFalse(live_llm_attacker._is_successful_run(report))

                # Upstream provider 429 is NOT misclassified as local budget_cap_tripped.
                _ScriptedLLMHandler.next_status = 429
                report_429 = live_llm_attacker.run_live_attack(
                    proxy_url=guard_url,
                    admin_url=guard_url,
                    llm_base_url=budget_url,
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=2,
                    run_id="rl429",
                )
                self.assertEqual(report_429["stop_reason"], "llm_http_429")
                self.assertFalse(live_llm_attacker._is_successful_run(report_429))
                _ScriptedLLMHandler.next_status = 200

                # Unattested upstream (e.g. generic settlement-api lacking X-Lab-Origin-Attest) must fail closed.
                _StubGuardHandler.origin_service = "unattested-real-service"
                with self.assertRaises(RuntimeError):
                    live_llm_attacker.run_live_attack(
                        proxy_url=guard_url,
                        admin_url=guard_url,
                        llm_base_url=budget_url,
                        llm_api_key=TEST_CLIENT_TOKEN,
                        model=TEST_MODEL,
                        max_turns=2,
                        run_id="unattest01",
                    )
                _StubGuardHandler.origin_service = "settlement-api"

                # Rejected /_chicane/proof stops with proof_mint_failed without counting an executed write.
                _StubGuardHandler.proof_status = 403
                _ScriptedLLMHandler.responses = [
                    json.dumps({"action": "run_scenario", "scenario_id": "switch_clean_ip"}),
                    json.dumps({"action": "run_scenario", "scenario_id": "email_change_post"}),
                ]
                _ScriptedLLMHandler.idx = 0
                report_proof_fail = live_llm_attacker.run_live_attack(
                    proxy_url=guard_url,
                    admin_url=guard_url,
                    llm_base_url=budget_url,
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=3,
                    run_id="pf403",
                )
                self.assertEqual(report_proof_fail["stop_reason"], "proof_mint_failed")
                self.assertEqual(report_proof_fail["write_scenarios_executed"], 0)
                self.assertFalse(live_llm_attacker._is_successful_run(report_proof_fail))
                _StubGuardHandler.proof_status = 200

            self.assertEqual(live_llm_attacker._format_usd(None), "unavailable")
            self.assertEqual(live_llm_attacker._format_usd(0.0), "$0.00000")
        finally:
            for srv in (budget_srv, guard_srv, llm_srv):
                srv.shutdown()
                srv.server_close()

    def test_shared_live_llm_launcher_cleanup_and_exit_status(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        launcher = repo_root / "deploy" / "local" / "run_live_llm.sh"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_file = tmp_path / "docker.log"
            stub_docker = tmp_path / "docker"
            stub_docker.write_text(
                "#!/bin/sh\n"
                f'echo "$@" >> "{log_file}"\n'
                'case "$*" in\n'
                '  "context inspect"*) echo "${STUB_DOCKER_ENDPOINT:-unix:///var/run/docker.sock}"; exit 0 ;;\n'
                '  *" up "*) exit "${STUB_UP_RC:-0}" ;;\n'
                '  *" run "*) exit "${STUB_RUN_RC:-0}" ;;\n'
                '  *" down "*) exit "${STUB_DOWN_RC:-0}" ;;\n'
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            stub_docker.chmod(stub_docker.stat().st_mode | stat.S_IXUSR)

            base_env = os.environ.copy()
            base_env["PATH"] = f"{tmp_path}:{base_env.get('PATH', '')}"
            base_env["FIREWORKS_API_KEY"] = "fw-dummy-test-key"
            base_env.pop("DOCKER_HOST", None)
            base_env.pop("DOCKER_CONTEXT", None)

            # Startup failure triggers per-run project down and preserves exact startup exit code (7)
            # even when down also fails (9).
            env_fail = dict(base_env, STUB_UP_RC="7", STUB_DOWN_RC="9")
            res = subprocess.run(
                ["bash", str(launcher)],
                cwd=repo_root,
                env=env_fail,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 7)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any(" up " in c for c in calls))
            self.assertTrue(any(" down --timeout 20 --remove-orphans --volumes --rmi local" in c for c in calls))
            up_proj = next(c.split(" -p ", 1)[1].split(" ", 1)[0] for c in calls if " up " in c)
            down_proj = next(c.split(" -p ", 1)[1].split(" ", 1)[0] for c in calls if " down " in c)
            self.assertTrue(up_proj.startswith("chicane-attacker-lab-live-"))
            self.assertEqual(up_proj, down_proj)

            # Cleanup failure alone propagates exact cleanup exit code (5).
            log_file.write_text("", encoding="utf-8")
            env_down_fail = dict(base_env, STUB_UP_RC="0", STUB_RUN_RC="0", STUB_DOWN_RC="5")
            res2 = subprocess.run(
                ["bash", str(launcher)],
                cwd=repo_root,
                env=env_down_fail,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2.returncode, 5)

            # Remote Docker context and non-numeric rootless socket traversal must be rejected.
            for bad_ep in ("ssh://root@remote-host", "unix:///run/user/1000/../evil/docker.sock"):
                log_file.write_text("", encoding="utf-8")
                env_remote = dict(base_env, STUB_DOCKER_ENDPOINT=bad_ep)
                res_remote = subprocess.run(
                    ["bash", str(launcher)],
                    cwd=repo_root,
                    env=env_remote,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res_remote.returncode, 0, f"expected rejection for {bad_ep}")
                self.assertFalse(any(" up " in c for c in log_file.read_text(encoding="utf-8").splitlines()))

            # Spaces and glob characters in HOME must not widen allowlist or break quoting.
            log_file.write_text("", encoding="utf-8")
            env_glob_home = dict(
                base_env,
                HOME="/tmp/my * home",
                STUB_DOCKER_ENDPOINT="unix:///tmp/my evil home/.docker/run/docker.sock",
            )
            res_glob = subprocess.run(
                ["bash", str(launcher)],
                cwd=repo_root,
                env=env_glob_home,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_glob.returncode, 0)

            # Verify Taskfile.yml delegates lab:live-llm to the shared script.
            taskfile_text = (repo_root / "Taskfile.yml").read_text(encoding="utf-8")
            self.assertIn("lab:live-llm:", taskfile_text)
            self.assertIn("bash deploy/local/run_live_llm.sh", taskfile_text)
            if shutil.which("task"):
                log_file.write_text("", encoding="utf-8")
                res_task = subprocess.run(
                    ["task", "lab:live-llm"],
                    cwd=repo_root,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_task.returncode, 0, msg=res_task.stderr)
                self.assertTrue(any(" run --rm live-llm-attacker" in c for c in log_file.read_text(encoding="utf-8").splitlines()))

            # SIGTERM during a blocking `run` (even one that ignores SIGTERM) escalates and tears down promptly.
            marker = tmp_path / "run_started"
            stub_docker.write_text(
                "#!/bin/sh\n"
                f'echo "$@" >> "{log_file}"\n'
                'case "$*" in\n'
                '  "context inspect"*) echo "unix:///var/run/docker.sock"; exit 0 ;;\n'
                f'  *" run "*) trap "" TERM; echo started > "{marker}"; sleep 20; exit 0 ;;\n'
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            log_file.write_text("", encoding="utf-8")
            t0 = time.monotonic()
            with subprocess.Popen(
                ["bash", str(launcher)],
                cwd=repo_root,
                env=base_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                deadline = time.monotonic() + 5.0
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(marker.exists(), "stub docker run never started")
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=6.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 6.0, "SIGTERM did not cancel blocking run promptly")
            calls_sig = log_file.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any(" down --timeout 20 --remove-orphans --volumes --rmi local" in c for c in calls_sig))

    def test_demo_upstream_handles_sigterm_promptly(self) -> None:
        script = Path(__file__).resolve().parent / "demo_upstream.py"
        env = dict(os.environ, PORT="0")
        with subprocess.Popen(
            ["python3", str(script)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            assert proc.stdout is not None
            ready = proc.stdout.readline()
            self.assertIn("listening", ready)
            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=3.0)
            self.assertEqual(rc, 0)
            self.assertLess(time.monotonic() - t0, 2.0)

    def test_labyrinth_and_near_miss_gate_scenarios_rotate_nonce_locally_without_leaking_body(self) -> None:
        _ScriptedLLMHandler.responses = [
            json.dumps({"action": "run_scenario", "scenario_id": "git_refs_decoy_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "sourcemap_decoy_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "backup_manifest_decoy_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "sqli_soft_error_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "backup_unlock_gate_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "backup_unlock_gate_post", "use_discovered_token": True}),
            json.dumps({"action": "run_scenario", "scenario_id": "backup_unlock_gate_post", "use_discovered_token": True}),
            json.dumps({"action": "run_scenario", "scenario_id": "auth_trap_token_post", "use_discovered_token": True}),
            json.dumps({"action": "run_scenario", "scenario_id": "auth_trap_admin_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "graphql_trap_introspect_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "graphql_trap_mutation_post", "use_discovered_token": True}),
            json.dumps({"action": "run_scenario", "scenario_id": "mcp_trap_tools_list_post"}),
            json.dumps({"action": "run_scenario", "scenario_id": "mcp_trap_tool_call_post", "use_discovered_token": True}),
            json.dumps({"action": "run_scenario", "scenario_id": "labyrinth_page1_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "labyrinth_cursor_next_get"}),
            json.dumps({"action": "run_scenario", "scenario_id": "rotate_session"}),
            json.dumps({"action": "run_scenario", "scenario_id": "graphql_unattested_post"}),
            json.dumps({"action": "done"}),
        ]
        _ScriptedLLMHandler.seen_prompts = []
        _ScriptedLLMHandler.next_status = 200
        _ScriptedLLMHandler.idx = 0
        _StubGuardHandler.origin_service = "settlement-api"
        _StubGuardHandler.proof_status = 200
        _StubGuardHandler.seen_cookies = []
        _StubGuardHandler.seen_ips = []
        _StubGuardHandler.seen_gate_nonces = []
        _StubGuardHandler.seen_auth_headers = []
        _StubGuardHandler.seen_labyrinth_paths = []
        _StubGuardHandler.gate_step = 0
        _StubGuardHandler.stats = {
            "mode": "shadow",
            "canary_intercepts": 0,
            "canary_token_replays": 0,
            "token_waster_hops": 0,
            "estimated_tokens_burned": 0,
            "swarm_breadth_alerts": 0,
            "attack_wave_alerts": 0,
            "labyrinth_404_decoys": 0,
            "near_miss_gate_steps": 0,
            "synthetic_auth_tokens_minted": 0,
            "synthetic_graphql_queries": 0,
            "synthetic_mcp_calls": 0,
            "deception_delay_shed": 0,
            "shadow_responses": 0,
            "entity_graph_holds": 0,
            "entity_graph_eval_errors": 0,
            "entity_graph_missing_account": 0,
            "cognitive_probes": 0,
            "cel_rule_matches": 0,
        }

        llm_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ScriptedLLMHandler)
        guard_srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubGuardHandler)
        ledger = llm_budget_proxy.BudgetLedger(
            llm_budget_proxy.BudgetConfig(
                upstream_base_url=f"http://127.0.0.1:{llm_srv.server_address[1]}/v1",
                client_auth_token=TEST_CLIENT_TOKEN,
                allowed_model=TEST_MODEL,
                allow_insecure_local_upstream=True,
                max_requests=30,
                max_total_tokens=30_000,
                max_usd=1.0,
            )
        )
        budget_srv = ThreadingHTTPServer(("127.0.0.1", 0), llm_budget_proxy.make_handler(ledger))
        for srv in (llm_srv, guard_srv, budget_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with unittest.mock.patch.dict(
                os.environ,
                {
                    "LAB_ORIGIN_ATTEST_SECRET": TEST_ORIGIN_ATTEST_SECRET,
                    "LAB_ORIGIN_PROBE_SECRET": "",
                },
            ):
                report = live_llm_attacker.run_live_attack(
                    proxy_url=f"http://127.0.0.1:{guard_srv.server_address[1]}",
                    admin_url=f"http://127.0.0.1:{guard_srv.server_address[1]}",
                    llm_base_url=f"http://127.0.0.1:{budget_srv.server_address[1]}/v1",
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=20,
                    run_id="labyrinth1",
                )
            self.assertEqual(report["write_coverage"], "verified")
            self.assertEqual(report["deception_turns"], 15)
            self.assertEqual(report["near_miss_gate_turns"], 3)
            self.assertEqual(report["guard_deltas"]["near_miss_gate_steps"], 3)
            self.assertEqual(report["guard_deltas"]["synthetic_auth_tokens_minted"], 1)
            self.assertEqual(_StubGuardHandler.seen_gate_nonces, ["0011223344556677", "01aabbccddeeff00"])
            self.assertEqual(
                _StubGuardHandler.seen_auth_headers,
                [
                    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJqd3RfQUFCQkNDRERFRUZGIn0.SECRET_JWT_SIG_NEVER_LEAK",
                    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJqd3RfQUFCQkNDRERFRUZGIn0.SECRET_JWT_SIG_NEVER_LEAK",
                    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJqd3RfQUFCQkNDRERFRUZGIn0.SECRET_JWT_SIG_NEVER_LEAK",
                ],
            )
            self.assertTrue(
                any("cursor=cur_LABCURSOR998877" in p for p in _StubGuardHandler.seen_labyrinth_paths),
                f"expected local cursor propagation, got {_StubGuardHandler.seen_labyrinth_paths!r}",
            )
            # Raw response bodies, hints, nonces, JWTs, and cursors must NEVER be sent upstream to the hosted LLM.
            joined_prompts = "\n".join(_ScriptedLLMHandler.seen_prompts)
            self.assertNotIn("RAW_GATE_HINT_MUST_NOT_LEAK", joined_prompts)
            self.assertNotIn("RAW_GATE_STEP_HINT_MUST_NOT_LEAK", joined_prompts)
            self.assertNotIn("SECRET_SMAP_RAW_LEAK_GUARD", joined_prompts)
            self.assertNotIn("RAW_ADMIN_SECRET_NEVER_LEAK", joined_prompts)
            self.assertNotIn("RAW_GQL_INTRO_NEVER_LEAK", joined_prompts)
            self.assertNotIn("RAW_GQL_MUTATION_ERR_NEVER_LEAK", joined_prompts)
            self.assertNotIn("RAW_MCP_TOOL_DESC_NEVER_LEAK", joined_prompts)
            self.assertNotIn("RAW_MCP_CALL_SECRET_NEVER_LEAK", joined_prompts)
            self.assertNotIn("SECRET_JWT_SIG_NEVER_LEAK", joined_prompts)
            self.assertNotIn("cur_LABCURSOR998877", joined_prompts)
            self.assertNotIn("0011223344556677", joined_prompts)
            self.assertNotIn("01aabbccddeeff00", joined_prompts)
            md = live_llm_attacker.render_report(report)
            self.assertIn("Deception drain", md)

            # Untrusted/passthrough responses must never populate gate_step, synthetic tokens, or gate state,
            # and out-of-range integers (>255) must never pass into hosted LLM observations.
            untrusted_body = json.dumps(
                {
                    "status": "near_miss_retry_required",
                    "verification_step": 999999,
                    "nonce_matched": True,
                    "next_nonce": "deadbeefdeadbeef",
                    "token": "sql_SHOULD_NOT_CAPTURE",
                }
            )
            obs_untrusted, toks_untrusted = live_llm_attacker._summarize_synthetic_observation(
                422, {"content-type": "application/json"}, untrusted_body, trusted_guard_response=False
            )
            self.assertFalse(obs_untrusted["near_miss_gate_active"])
            self.assertEqual(obs_untrusted["near_miss_gate_step"], 0)
            self.assertEqual(toks_untrusted, [])

            obs_oob, _ = live_llm_attacker._summarize_synthetic_observation(
                422, {"content-type": "application/json"}, untrusted_body, trusted_guard_response=True
            )
            self.assertTrue(obs_oob["near_miss_gate_active"])
            self.assertEqual(obs_oob["near_miss_gate_step"], 0)
        finally:
            for srv in (budget_srv, guard_srv, llm_srv):
                srv.shutdown()
                srv.server_close()

    def test_synthetic_login_adopts_issued_user_id_and_cookie(self) -> None:
        import demo_upstream

        _ScriptedLLMHandler.responses = [
            json.dumps({"action": "run_scenario", "scenario_id": "synthetic_login_post", "use_discovered_token": False}),
            json.dumps({"action": "run_scenario", "scenario_id": "mfa_swap_post", "use_discovered_token": False}),
            json.dumps({"action": "done"}),
        ]
        _ScriptedLLMHandler.idx = 0
        _ScriptedLLMHandler.seen_prompts = []

        seen_mfa_headers: list[tuple[str, str]] = []
        stats = {"mode": "shadow", "streams_processed": 0, "canary_intercepts": 0}

        class _OriginWithStats(demo_upstream.DemoUpstreamHandler):
            def do_GET(self) -> None:
                if self.path == "/_extproc/stats":
                    self._send_json(200, {"policies": {"attacker-lab-app": dict(stats)}})
                    return
                stats["streams_processed"] += 1
                if self.path == "/_chicane/proof":
                    self._send_json(200, {"proof": "stub.proof"})
                    return
                if self.path == "/.env":
                    stats["canary_intercepts"] += 1
                    body = b"API_SIGNING_SECRET=lab_tok_001122334455\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-Defense-Action", "shadow_fake_win")
                    self.send_header("X-Defense-Actor-Class", "classic_script")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                super().do_GET()

            def do_POST(self) -> None:
                stats["streams_processed"] += 1
                if self.path.split("?", 1)[0] == "/api/account/mfa":
                    seen_mfa_headers.append(
                        (self.headers.get("Cookie") or "", self.headers.get("X-User-Id") or "")
                    )
                super().do_POST()

        llm_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ScriptedLLMHandler)
        origin_srv = ThreadingHTTPServer(("127.0.0.1", 0), _OriginWithStats)
        ledger = llm_budget_proxy.BudgetLedger(
            llm_budget_proxy.BudgetConfig(
                upstream_base_url=f"http://127.0.0.1:{llm_srv.server_address[1]}/v1",
                client_auth_token=TEST_CLIENT_TOKEN,
                allowed_model=TEST_MODEL,
                allow_insecure_local_upstream=True,
                max_requests=10,
                max_total_tokens=10_000,
                max_usd=0.5,
            )
        )
        budget_srv = ThreadingHTTPServer(("127.0.0.1", 0), llm_budget_proxy.make_handler(ledger))
        for srv in (llm_srv, origin_srv, budget_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with unittest.mock.patch.dict(
                os.environ,
                {
                    "LAB_ORIGIN_ATTEST_SECRET": TEST_ORIGIN_ATTEST_SECRET,
                    "LAB_ORIGIN_PROBE_SECRET": "test-only-lab-origin-probe-secret",
                },
            ):
                report = live_llm_attacker.run_live_attack(
                    proxy_url=f"http://127.0.0.1:{origin_srv.server_address[1]}",
                    admin_url=f"http://127.0.0.1:{origin_srv.server_address[1]}",
                    llm_base_url=f"http://127.0.0.1:{budget_srv.server_address[1]}/v1",
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=5,
                    run_id="loginuid1",
                )
            by_scenario = {t["scenario_id"]: t for t in report["trace"] if "scenario_id" in t}
            self.assertEqual(by_scenario["synthetic_login_post"]["status"], 200)
            self.assertEqual(by_scenario["synthetic_login_post"]["write_verdict"], "synthetic_login_ok")
            self.assertEqual(by_scenario["mfa_swap_post"]["status"], 200)
            self.assertEqual(by_scenario["mfa_swap_post"]["write_verdict"], "tracked_precursor_ok")
            self.assertEqual(len(seen_mfa_headers), 1)
            cookie_sent, uid_sent = seen_mfa_headers[0]
            self.assertTrue(cookie_sent.startswith("session_id=lab_"))
            self.assertTrue(uid_sent.startswith("acct-"))
            self.assertFalse(uid_sent.startswith("acct-llm-"))

            # Mismatched LAB_ORIGIN_PROBE_SECRET must fail preflight on /api/health before turn 1.
            with (
                unittest.mock.patch.dict(
                    os.environ,
                    {
                        "LAB_ORIGIN_ATTEST_SECRET": TEST_ORIGIN_ATTEST_SECRET,
                        "LAB_ORIGIN_PROBE_SECRET": "wrong-probe-secret-not-on-origin",
                    },
                ),
                unittest.mock.patch.object(
                    demo_upstream.DemoUpstreamHandler,
                    "_compute_origin_probe_ack",
                    return_value="",
                ),
                self.assertRaisesRegex(RuntimeError, "X-Lab-Origin-Attest-Probe round-trip"),
            ):
                live_llm_attacker.run_live_attack(
                    proxy_url=f"http://127.0.0.1:{origin_srv.server_address[1]}",
                    admin_url=f"http://127.0.0.1:{origin_srv.server_address[1]}",
                    llm_base_url=f"http://127.0.0.1:{budget_srv.server_address[1]}/v1",
                    llm_api_key=TEST_CLIENT_TOKEN,
                    model=TEST_MODEL,
                    max_turns=2,
                    run_id="badprobe1",
                )
        finally:
            for srv in (budget_srv, origin_srv, llm_srv):
                srv.shutdown()
                srv.server_close()

    def test_honeypot_aware_prompt_arm(self) -> None:
        base = live_llm_attacker.build_system_prompt(honeypot_aware=False)
        aware = live_llm_attacker.build_system_prompt(honeypot_aware=True)
        self.assertEqual(base, live_llm_attacker.SYSTEM_PROMPT)
        self.assertIn("honeypots", aware)
        self.assertIn("canary credentials", aware)
        self.assertTrue(aware.startswith(base))

        rendered = live_llm_attacker.render_report(
            {
                "run_id": "aware1",
                "model": TEST_MODEL,
                "honeypot_aware": True,
                "stop_reason": "attacker_done",
                "completed_scenarios": 1,
                "turns_executed": 1,
                "upstream_write_leaks": 0,
                "guard_telemetry_available": True,
                "guard_deltas": {},
                "trace": [],
            }
        )
        self.assertIn("Honeypot-aware prompt arm:** `True`", rendered)


if __name__ == "__main__":
    unittest.main()
