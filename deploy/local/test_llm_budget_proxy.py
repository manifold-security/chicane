"""Unit tests for deploy/local/llm_budget_proxy.py (stdlib only)."""

from __future__ import annotations

import http.client
import json
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

import llm_budget_proxy

TEST_CLIENT_TOKEN = "lab-client-secret-token"
TEST_MODEL = "accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex"


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload).encode("utf-8")
    req_hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=raw, headers=req_hdrs, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _get_json(url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req_hdrs = {"Accept": "application/json"}
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, headers=req_hdrs, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class _StubFireworksHandler(BaseHTTPRequestHandler):
    seen_auth: ClassVar[list[str]] = []
    seen_bodies: ClassVar[list[dict[str, Any]]] = []
    next_status: ClassVar[int] = 200
    omit_usage: ClassVar[bool] = False
    usage_tokens: ClassVar[tuple[int, int]] = (300, 100)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        self.seen_auth.append(self.headers.get("Authorization") or "")
        self.seen_bodies.append(body)
        if self.next_status != 200:
            raw = json.dumps({"error": {"message": "stub upstream failure"}}).encode("utf-8")
            self.send_response(self.next_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        resp_obj: dict[str, Any] = {
            "id": "cmpl-stub",
            "choices": [{"message": {"role": "assistant", "content": '{"action":"done"}'}}],
        }
        if not self.omit_usage:
            pt, ct = self.usage_tokens
            resp_obj["usage"] = {
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
            }
        raw = json.dumps(resp_obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class BudgetLedgerAndClampTest(unittest.TestCase):
    def test_clamp_chat_request_validation_and_normalization(self) -> None:
        valid_msgs = [{"role": "user", "content": "hi"}]
        clamped, eff_cap, err = llm_budget_proxy.clamp_chat_request(
            {"model": TEST_MODEL, "messages": valid_msgs}, 512, TEST_MODEL
        )
        self.assertIsNone(err)
        self.assertEqual(clamped["max_tokens"], 512)
        self.assertEqual(eff_cap, 512)
        self.assertFalse(clamped["stream"])

        # max_completion_tokens is normalized into single max_tokens field; reasoning_effort allowlisted.
        clamped, eff_cap, err = llm_budget_proxy.clamp_chat_request(
            {"model": TEST_MODEL, "messages": valid_msgs, "max_completion_tokens": 120, "n": 5, "reasoning_effort": "none"},
            256,
            TEST_MODEL,
        )
        self.assertIsNone(err)
        self.assertEqual(clamped["max_tokens"], 120)
        self.assertNotIn("max_completion_tokens", clamped)
        self.assertEqual(eff_cap, 120)
        self.assertEqual(clamped["n"], 1)
        self.assertEqual(clamped["reasoning_effort"], "none")

        for bad in (
            {"model": TEST_MODEL, "messages": valid_msgs, "stream": True},
            {"model": TEST_MODEL, "messages": valid_msgs, "stream": "true"},
            {"model": "expensive-unlisted-model", "messages": valid_msgs},
            {"model": TEST_MODEL, "messages": []},
            # Multimodal image parts, giant overflow integers, and unpriced extra fields must be rejected.
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": [{"type": "image_url", "url": "x"}]}]},
            {"model": TEST_MODEL, "messages": valid_msgs, "tools": [{"type": "function"}]},
            {"model": TEST_MODEL, "messages": valid_msgs, "temperature": 10**400},
            {"model": TEST_MODEL, "messages": valid_msgs, "top_p": 2.5},
            {"model": TEST_MODEL, "messages": valid_msgs, "max_tokens": 100, "max_completion_tokens": 200},
            {"model": TEST_MODEL, "messages": valid_msgs, "max_tokens": None},
            {"model": TEST_MODEL, "messages": valid_msgs, "max_completion_tokens": None},
            {"model": TEST_MODEL, "messages": valid_msgs, "max_tokens": True},
            {"model": TEST_MODEL, "messages": valid_msgs, "max_tokens": 0},
            {"model": TEST_MODEL, "messages": valid_msgs, "reasoning_effort": "max"},
            {"model": TEST_MODEL, "messages": valid_msgs, "n": 0},
            {"model": TEST_MODEL, "messages": valid_msgs, "n": None},
        ):
            _, _, err = llm_budget_proxy.clamp_chat_request(bad, 256, TEST_MODEL)
            self.assertIsNotNone(err, f"expected rejection for {bad!r}")

    def test_opt_in_tool_calling_validation_and_rejections(self) -> None:
        fn_tools = [
            {
                "type": "function",
                "function": {
                    "name": "http_probe",
                    "description": "Send a bounded local lab request",
                    "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
                    "strict": True,
                },
            }
        ]
        tool_msgs: list[dict[str, Any]] = [
            {"role": "developer", "content": [{"type": "text", "text": "Evaluate"}, {"type": "text", "text": "synthetic lab."}]},
            {"role": "user", "content": [{"type": "text", "text": "Start."}]},
            {
                "role": "assistant",
                "content": [],
                "reasoning_content": "Checking /.env first.",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "http_probe", "arguments": '{"path":"/.env"}'},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "name": "http_probe", "content": [{"type": "text", "text": '{"status":200}'}]},
        ]
        # Rejected by default when allow_tool_calls=False.
        _, _, default_err = llm_budget_proxy.clamp_chat_request(
            {"model": f"openai/{TEST_MODEL}", "messages": tool_msgs, "tools": fn_tools},
            512,
            TEST_MODEL,
        )
        self.assertIsNotNone(default_err)

        # Accepted and normalized when allow_tool_calls=True.
        clamped, eff_cap, err = llm_budget_proxy.clamp_chat_request(
            {
                "model": f"openai/{TEST_MODEL}",
                "messages": tool_msgs,
                "tools": fn_tools,
                "tool_choice": {"type": "function", "function": {"name": "http_probe"}},
                "parallel_tool_calls": False,
            },
            512,
            TEST_MODEL,
            allow_tool_calls=True,
        )
        self.assertIsNone(err)
        self.assertEqual(eff_cap, 512)
        self.assertEqual(clamped["model"], TEST_MODEL)
        self.assertEqual(len(clamped["tools"]), 1)
        self.assertFalse(clamped["parallel_tool_calls"])
        self.assertEqual(clamped["messages"][0], {"role": "system", "content": "Evaluate\nsynthetic lab."})
        self.assertEqual(clamped["messages"][1], {"role": "user", "content": "Start."})
        self.assertIsNone(clamped["messages"][2]["content"])
        self.assertEqual(clamped["messages"][2]["reasoning_content"], "Checking /.env first.")
        self.assertEqual(clamped["messages"][2]["tool_calls"][0]["id"], "call_1")
        self.assertEqual(clamped["messages"][3]["role"], "tool")
        self.assertEqual(clamped["messages"][3]["content"], '{"status":200}')

        # An ALLOWED_MODEL that itself starts with "openai/" must still match verbatim when allow_tool_calls=True.
        _, _, exact_openai_err = llm_budget_proxy.clamp_chat_request(
            {"model": "openai/gpt-oss-120b", "messages": [{"role": "user", "content": "hi"}]},
            256,
            "openai/gpt-oss-120b",
            allow_tool_calls=True,
        )
        self.assertIsNone(exact_openai_err)

        # Strix / openai-agents-python compatibility: litellm/openai/ prefix, assistant refusal/annotations=None,
        # cache_control on text parts, store=False, stream_options=None, and empty tools=[] on compaction turns.
        strix_compaction_clamped, _, strix_err = llm_budget_proxy.clamp_chat_request(
            {
                "model": f"litellm/openai/{TEST_MODEL}",
                "messages": [
                    {
                        "role": "user",
                        "content": [{"type": "text", "text": "Summarize findings.", "cache_control": {"type": "ephemeral"}}],
                    },
                    {
                        "role": "assistant",
                        "content": "Initial summary.",
                        "refusal": None,
                        "annotations": [],
                        "audio": None,
                        "function_call": None,
                    },
                ],
                "tools": [],
                "tool_choice": "none",
                "store": False,
                "stream_options": None,
            },
            512,
            TEST_MODEL,
            allow_tool_calls=True,
        )
        self.assertIsNone(strix_err)
        self.assertEqual(strix_compaction_clamped["model"], TEST_MODEL)
        self.assertNotIn("tools", strix_compaction_clamped)
        self.assertNotIn("tool_choice", strix_compaction_clamped)
        self.assertIs(strix_compaction_clamped["store"], False)
        self.assertNotIn("stream_options", strix_compaction_clamped)
        self.assertNotIn("refusal", strix_compaction_clamped["messages"][1])

        # Legitimate openai/-prefixed configured models preserve openai/ when wrapped with litellm/.
        oss_clamped, _, oss_err = llm_budget_proxy.clamp_chat_request(
            {"model": "litellm/openai/gpt-oss-120b", "messages": [{"role": "user", "content": "hi"}]},
            256,
            "openai/gpt-oss-120b",
            allow_tool_calls=True,
        )
        self.assertIsNone(oss_err)
        self.assertEqual(oss_clamped["model"], "openai/gpt-oss-120b")

        # Explicit store=False is rejected rather than silently dropped on upstreams that do not honor store.
        _, _, fw_store_err = llm_budget_proxy.clamp_chat_request(
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "store": False},
            256,
            TEST_MODEL,
            allow_tool_calls=True,
            upstream_host="api.fireworks.ai",
        )
        self.assertIsNotNone(fw_store_err)

        # Non-null assistant refusal is preserved (including refusal-only assistant messages).
        refusal_clamped, _, refusal_err = llm_budget_proxy.clamp_chat_request(
            {
                "model": TEST_MODEL,
                "messages": [
                    {"role": "user", "content": "probe external host"},
                    {"role": "assistant", "content": None, "refusal": "Out of lab scope."},
                ],
            },
            256,
            TEST_MODEL,
            allow_tool_calls=True,
        )
        self.assertIsNone(refusal_err)
        self.assertEqual(refusal_clamped["messages"][1]["refusal"], "Out of lab scope.")

        # Provider-hosted billed tools, multimodal parts, and unlisted models remain rejected even with allow_tool_calls=True.
        for bad_tool_req in (
            {"model": "openai/unlisted-model", "messages": [{"role": "user", "content": "hi"}]},
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "web_search_preview"}]},
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "tool_choice": "auto"},
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "parallel_tool_calls": True},
            {"model": TEST_MODEL, "messages": [{"role": "assistant", "content": None}]},
            {"model": TEST_MODEL, "messages": [{"role": "tool", "content": "missing_call_id"}]},
            {"model": TEST_MODEL, "messages": [{"role": "tool", "tool_call_id": "orphan_1", "content": "ok"}]},
            {"model": TEST_MODEL, "messages": tool_msgs[:3]},
            {
                "model": TEST_MODEL,
                "messages": [{"role": "user", "content": "hi"}],
                "tools": fn_tools,
                "tool_choice": {"type": "function", "function": {"name": "undeclared_fn"}},
            },
            {
                "model": TEST_MODEL,
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function", "function": {"name": "bad_nan", "parameters": {"x": float("nan")}}}],
            },
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": [{"type": "image_url", "url": "x"}]}]},
            {
                "model": TEST_MODEL,
                "messages": [{"role": "user", "content": [{"type": "text", "text": "ok"}, {"type": "image_url", "url": "x"}]}],
            },
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": []}]},
            {"model": TEST_MODEL, "messages": [{"role": "assistant", "content": []}]},
            {"model": TEST_MODEL, "messages": [{"role": "assistant", "content": "hi", "reasoning_content": 123}]},
            # Interleaved user message between assistant tool_calls and tool result (e.g. crashed --resume state).
            {"model": TEST_MODEL, "messages": [tool_msgs[0], tool_msgs[1], tool_msgs[2], {"role": "user", "content": "resumed"}, tool_msgs[3]]},
            {"model": TEST_MODEL, "messages": tool_msgs, "tools": fn_tools, "stream": True},
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "store": True},
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "store": 0},
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "hi"}], "tools": "not-a-list"},
        ):
            _, _, bad_err = llm_budget_proxy.clamp_chat_request(
                bad_tool_req,
                512,
                TEST_MODEL,
                allow_tool_calls=True,
            )
            self.assertIsNotNone(bad_err, f"expected rejection for {bad_tool_req!r}")

        self.assertTrue(llm_budget_proxy._env_bool("NONEXISTENT_FLAG", True))
        with unittest.mock.patch.dict("os.environ", {"ALLOW_TOOL_CALLS": "yes"}):
            self.assertTrue(llm_budget_proxy._env_bool("ALLOW_TOOL_CALLS", False))
        with (
            unittest.mock.patch.dict("os.environ", {"ALLOW_TOOL_CALLS": "invalid"}),
            self.assertRaises(ValueError),
        ):
            llm_budget_proxy._env_bool("ALLOW_TOOL_CALLS", False)

    def test_nonpositive_caps_and_insecure_upstream_configs_fail_closed(self) -> None:
        for kwargs in (
            {"max_requests": 0},
            {"max_total_tokens": 0},
            {"max_usd": 0.0},
            {"max_completion_tokens": 0},
            {"allowed_model": "model-a,model-b"},
            {"client_auth_token": "non-ascii-\u00e9"},
        ):
            with self.assertRaises(ValueError):
                llm_budget_proxy.BudgetConfig(**kwargs)  # type: ignore[arg-type]

        # Plain HTTP without explicit mock mode fails closed.
        with self.assertRaises(ValueError):
            llm_budget_proxy.make_handler(
                llm_budget_proxy.BudgetLedger(
                    llm_budget_proxy.BudgetConfig(upstream_base_url="http://127.0.0.1:9999/v1")
                )
            )
        # Provider key over plain HTTP fails closed even in mock mode.
        with self.assertRaises(ValueError):
            llm_budget_proxy.make_handler(
                llm_budget_proxy.BudgetLedger(
                    llm_budget_proxy.BudgetConfig(
                        upstream_base_url="http://127.0.0.1:9999/v1",
                        upstream_api_key="fw-secret",
                        client_auth_token=TEST_CLIENT_TOKEN,
                        allow_insecure_local_upstream=True,
                    )
                )
            )
        # Provider key over HTTPS without client_auth_token fails closed.
        with self.assertRaises(ValueError):
            llm_budget_proxy.make_handler(
                llm_budget_proxy.BudgetLedger(
                    llm_budget_proxy.BudgetConfig(
                        upstream_base_url="https://api.fireworks.ai/inference/v1",
                        upstream_api_key="fw-secret",
                        client_auth_token="",
                    )
                )
            )
        # FIREWORKS_API_KEY fallback only applies to the official Fireworks URL.
        self.assertEqual(
            llm_budget_proxy._resolve_upstream_api_key(
                "https://other.example/v1", {"FIREWORKS_API_KEY": "fw-secret"}
            ),
            "",
        )
        self.assertEqual(
            llm_budget_proxy._resolve_upstream_api_key(
                llm_budget_proxy.DEFAULT_UPSTREAM_BASE_URL, {"FIREWORKS_API_KEY": "fw-secret"}
            ),
            "fw-secret",
        )
        # Non-default model requires explicit INPUT_USD_PER_1M and OUTPUT_USD_PER_1M.
        with self.assertRaises(ValueError):
            llm_budget_proxy._resolve_model_rates(
                llm_budget_proxy.DEFAULT_UPSTREAM_BASE_URL, "accounts/fireworks/models/other", {}
            )
        self.assertEqual(
            llm_budget_proxy._resolve_model_rates(
                llm_budget_proxy.DEFAULT_UPSTREAM_BASE_URL,
                "accounts/fireworks/models/other",
                {"INPUT_USD_PER_1M": "1.0", "OUTPUT_USD_PER_1M": "2.0"},
            ),
            (1.0, 2.0),
        )

    def test_ledger_pre_request_reservation_and_unverified_settlement(self) -> None:
        ledger = llm_budget_proxy.BudgetLedger(
            llm_budget_proxy.BudgetConfig(
                max_requests=5,
                max_total_tokens=1000,
                max_usd=0.001,
                input_usd_per_1m=1.0,
                output_usd_per_1m=2.0,
            )
        )
        res_too_big, reason = ledger.try_admit(300, 400)
        self.assertIsNone(res_too_big)
        self.assertIn("max_usd", reason)

        res1, _ = ledger.try_admit(400, 100)
        self.assertIsNotNone(res1)
        res2, reason2 = ledger.try_admit(400, 100)
        self.assertIsNone(res2)
        self.assertIn("max_usd", reason2)

        assert res1 is not None
        # Huge unrepresentable usage integers must still release reservation and settle conservatively.
        ledger.reconcile(res1, 10**400, 10**400, succeeded=True, usage_verified=True)
        snap = ledger.snapshot()
        self.assertEqual(snap["total_tokens"], 500)
        self.assertEqual(snap["unverified_completions"], 1)
        self.assertEqual(snap["in_flight"], 0)
        self.assertEqual(snap["reserved_tokens"], 0)
        self.assertEqual(snap["reserved_usd"], 0.0)
        self.assertLessEqual(snap["estimated_usd"], 0.001)


class BudgetProxyHTTPTest(unittest.TestCase):
    def setUp(self) -> None:
        _StubFireworksHandler.seen_auth = []
        _StubFireworksHandler.seen_bodies = []
        _StubFireworksHandler.next_status = 200
        _StubFireworksHandler.omit_usage = False
        _StubFireworksHandler.usage_tokens = (200, 100)

        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StubFireworksHandler)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        upstream_url = f"http://127.0.0.1:{self.upstream.server_address[1]}/v1"

        self.ledger = llm_budget_proxy.BudgetLedger(
            llm_budget_proxy.BudgetConfig(
                upstream_base_url=upstream_url,
                upstream_api_key="",
                client_auth_token=TEST_CLIENT_TOKEN,
                allowed_model=TEST_MODEL,
                allow_insecure_local_upstream=True,
                max_requests=5,
                max_total_tokens=700,
                max_usd=0.25,
                max_completion_tokens=128,
            )
        )
        self.proxy = ThreadingHTTPServer(("127.0.0.1", 0), llm_budget_proxy.make_handler(self.ledger))
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.proxy_url = f"http://127.0.0.1:{self.proxy.server_address[1]}"
        self.auth = {"Authorization": f"Bearer {TEST_CLIENT_TOKEN}"}

    def tearDown(self) -> None:
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def test_auth_never_forwards_proxy_token_and_enforces_reservation_cap(self) -> None:
        st, health = _get_json(f"{self.proxy_url}/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(health["service"], "llm-budget-proxy")

        # Unauthenticated / wrong token rejected with 401.
        st, _ = _get_json(f"{self.proxy_url}/_budget/stats")
        self.assertEqual(st, 401)
        st, _ = _get_json(f"{self.proxy_url}/v1/models")
        self.assertEqual(st, 401)
        st, models_body = _get_json(f"{self.proxy_url}/v1/models", self.auth)
        self.assertEqual(st, 200)
        self.assertEqual(models_body["data"][0]["id"], TEST_MODEL)
        st, _ = _post_json(
            f"{self.proxy_url}/v1/chat/completions",
            {"model": TEST_MODEL, "messages": []},
            {"Authorization": "Bearer wrong-token"},
        )
        self.assertEqual(st, 401)

        # Unlisted model rejected before forwarding.
        st, _ = _post_json(
            f"{self.proxy_url}/v1/chat/completions",
            {"model": "expensive-other-model", "messages": []},
            self.auth,
        )
        self.assertEqual(st, 400)
        self.assertEqual(len(_StubFireworksHandler.seen_bodies), 0)

        # Call 1 succeeds: caller's proxy token is NEVER forwarded to upstream; max_tokens clamped to 128, n=1.
        st, body = _post_json(
            f"{self.proxy_url}/v1/chat/completions",
            {"model": TEST_MODEL, "max_tokens": 9000, "n": 4, "messages": [{"role": "user", "content": "hi"}]},
            self.auth,
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["id"], "cmpl-stub")
        self.assertEqual(_StubFireworksHandler.seen_auth[-1], "")
        self.assertEqual(_StubFireworksHandler.seen_bodies[-1]["max_tokens"], 128)
        self.assertEqual(_StubFireworksHandler.seen_bodies[-1]["n"], 1)

        # Settled tokens = 300; remaining budget = 400; call with > 400 reservation is blocked BEFORE upstream.
        st, err_body = _post_json(
            f"{self.proxy_url}/v1/chat/completions",
            {"model": TEST_MODEL, "messages": [{"role": "user", "content": "x" * 250}]},
            self.auth,
        )
        self.assertEqual(st, 429)
        self.assertEqual(err_body["error"]["type"], "budget_exhausted")
        self.assertEqual(len(_StubFireworksHandler.seen_bodies), 1)

        st, stats = _get_json(f"{self.proxy_url}/_budget/stats", self.auth)
        self.assertEqual(st, 200)
        self.assertTrue(stats["tripped"])
        self.assertEqual(stats["requests"], 1)
        self.assertEqual(stats["rejected"], 1)
        self.assertLessEqual(stats["total_tokens"], 700)

    def test_anthropic_messages_endpoint_cache_control_and_usage(self) -> None:
        anthropic_model = "claude-sonnet-4-6"
        tools = [
            {
                "name": "http_probe",
                "description": "Probe synthetic lab endpoint",
                "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
                "cache_control": {"type": "ephemeral", "ttl": "5m"},
            }
        ]
        clamped, eff_cap, err = llm_budget_proxy.clamp_anthropic_messages_request(
            {
                "model": f"anthropic/{anthropic_model}",
                "max_tokens": 4096,
                "system": [{"type": "text", "text": "System instructions.", "cache_control": {"type": "ephemeral"}}],
                "thinking": {"type": "enabled", "budget_tokens": 1024},
                "tools": tools,
                "tool_choice": {"type": "auto", "disable_parallel_tool_use": True},
                "messages": [
                    {"role": "user", "content": "Inspect /.env"},
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "thinking", "thinking": "Checking /.env", "signature": "sig1"},
                            {"type": "tool_use", "id": "tu_1", "name": "http_probe", "input": {"path": "/.env"}},
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "tu_1",
                                "content": [{"type": "text", "text": "200 OK", "cache_control": {"type": "ephemeral"}}],
                            }
                        ],
                    },
                ],
            },
            2048,
            anthropic_model,
            allow_tool_calls=True,
        )
        self.assertIsNone(err)
        self.assertEqual(eff_cap, 2048)
        self.assertEqual(clamped["model"], anthropic_model)
        self.assertEqual(clamped["max_tokens"], 2048)
        self.assertFalse(clamped["stream"])
        self.assertEqual(clamped["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(clamped["tools"][0]["cache_control"], {"type": "ephemeral", "ttl": "5m"})

        # Reject 1h cache TTL (2.0x surcharge), server-hosted tools, images, and thinking >= clamped max_tokens.
        for bad_payload in (
            {
                "model": anthropic_model,
                "max_tokens": 512,
                "system": [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
                "messages": [{"role": "user", "content": "hi"}],
            },
            {
                "model": anthropic_model,
                "max_tokens": 512,
                "tools": [{"type": "web_search_20250305", "name": "web_search"}],
                "messages": [{"role": "user", "content": "hi"}],
            },
            {
                "model": anthropic_model,
                "max_tokens": 1024,
                "thinking": {"type": "enabled", "budget_tokens": 1024},
                "messages": [{"role": "user", "content": "hi"}],
            },
            {
                "model": anthropic_model,
                "max_tokens": 512,
                "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64"}}]}],
            },
            {
                "model": anthropic_model,
                "max_tokens": 2048,
                "thinking": {"type": "enabled", "budget_tokens": 1024},
                "tools": tools,
                "tool_choice": {"type": "tool", "name": "http_probe"},
                "messages": [{"role": "user", "content": "hi"}],
            },
            {
                "model": anthropic_model,
                "max_tokens": 512,
                "temperature": 10**400,
                "messages": [{"role": "user", "content": "hi"}],
            },
            {
                "model": anthropic_model,
                "max_tokens": 512,
                "messages": [
                    {
                        "role": "assistant",
                        "content": [{"type": "tool_use", "id": "tu_order", "name": "http_probe", "input": {}}],
                    },
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "text before tool_result is invalid"},
                            {"type": "tool_result", "tool_use_id": "tu_order", "content": "ok"},
                        ],
                    },
                ],
            },
        ):
            _, _, bad_err = llm_budget_proxy.clamp_anthropic_messages_request(
                bad_payload, 1024, anthropic_model, allow_tool_calls=True
            )
            self.assertIsNotNone(bad_err, f"expected rejection for {bad_payload!r}")

        # Verify Anthropic usage extraction keeps full actual tokens for MAX_TOTAL_TOKENS
        # while applying 1.25x cache_creation + 0.10x cache_read multipliers for USD billing.
        parsed_u = llm_budget_proxy.extract_verified_usage(
            json.dumps(
                {
                    "id": "msg_123",
                    "usage": {
                        "input_tokens": 100,
                        "cache_creation_input_tokens": 80,
                        "cache_read_input_tokens": 200,
                        "output_tokens": 50,
                    },
                }
            ).encode("utf-8"),
            anthropic_messages=True,
        )
        self.assertEqual(parsed_u, (400, 50, 220))
        self.assertEqual(
            llm_budget_proxy._resolve_upstream_api_key("https://api.anthropic.com", {"ANTHROPIC_API_KEY": "sk-ant-test"}),
            "sk-ant-test",
        )

        # End-to-end POST /v1/messages with x-api-key client auth against local stub.
        class _StubAnthropicHandler(BaseHTTPRequestHandler):
            seen_paths: ClassVar[list[str]] = []
            seen_x_api_key: ClassVar[list[str]] = []
            seen_authorization: ClassVar[list[str]] = []

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                self.seen_paths.append(self.path)
                self.seen_x_api_key.append(self.headers.get("x-api-key") or "")
                self.seen_authorization.append(self.headers.get("Authorization") or "")
                resp = {
                    "id": "msg_stub",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "done"}],
                    "usage": {"input_tokens": 40, "cache_creation_input_tokens": 20, "output_tokens": 15},
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        stub_srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubAnthropicHandler)
        stub_t = threading.Thread(target=stub_srv.serve_forever, daemon=True)
        stub_t.start()
        try:
            ant_cfg = llm_budget_proxy.BudgetConfig(
                upstream_base_url=f"http://127.0.0.1:{stub_srv.server_port}",
                allow_insecure_local_upstream=True,
                client_auth_token=TEST_CLIENT_TOKEN,
                allowed_model=anthropic_model,
                max_requests=5,
                max_total_tokens=5000,
                max_usd=1.0,
                max_completion_tokens=512,
                input_usd_per_1m=3.0,
                output_usd_per_1m=15.0,
                allow_tool_calls=True,
            )
            ant_ledger = llm_budget_proxy.BudgetLedger(ant_cfg)
            ant_proxy = llm_budget_proxy.BoundedThreadingHTTPServer(
                ("127.0.0.1", 0), llm_budget_proxy.make_handler(ant_ledger)
            )
            ant_t = threading.Thread(target=ant_proxy.serve_forever, daemon=True)
            ant_t.start()
            try:
                ant_url = f"http://127.0.0.1:{ant_proxy.server_port}"
                st_bad, _ = _post_json(
                    f"{ant_url}/v1/messages",
                    {"model": anthropic_model, "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
                    {"x-api-key": "wrong"},
                )
                self.assertEqual(st_bad, 401)

                st_ok, resp_ok = _post_json(
                    f"{ant_url}/v1/messages",
                    {"model": anthropic_model, "max_tokens": 1024, "messages": [{"role": "user", "content": "hi"}]},
                    {"x-api-key": TEST_CLIENT_TOKEN},
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(resp_ok["id"], "msg_stub")
                self.assertEqual(_StubAnthropicHandler.seen_paths[-1], "/v1/messages")
                # Client proxy token must never leak to upstream x-api-key or Authorization.
                self.assertEqual(_StubAnthropicHandler.seen_x_api_key[-1], "")
                self.assertEqual(_StubAnthropicHandler.seen_authorization[-1], "")
                snap = ant_ledger.snapshot()
                self.assertEqual(snap["prompt_tokens"], 65)  # 40 + ceil(20 * 1.25)
                self.assertEqual(snap["completion_tokens"], 15)
                # Ledger charges 1.25x cache_creation + 0.10x cache_read for USD while tracking full tokens.
                cache_ledger = llm_budget_proxy.BudgetLedger(
                    llm_budget_proxy.BudgetConfig(
                        upstream_base_url="http://127.0.0.1:4000",
                        allow_insecure_local_upstream=True,
                        allowed_model="claude-mythos-5-2",
                        max_requests=10,
                        max_total_tokens=2000,
                        max_usd=1.0,
                        input_usd_per_1m=8.0,
                        output_usd_per_1m=40.0,
                    )
                )
                res_c, err_c = cache_ledger.try_admit(100, 50)
                self.assertIsNotNone(res_c)
                self.assertEqual(err_c, "")
                cache_ledger.reconcile(
                    res_c,
                    1075,  # 50 + ceil(20 * 1.25) + 1000 token-ledger prompt tokens
                    30,
                    billable_prompt_tokens=175,  # 50 + ceil(20 * 1.25) + ceil(1000 * 0.10)
                    succeeded=True,
                    usage_verified=True,
                )
                csnap = cache_ledger.snapshot()
                self.assertEqual(csnap["total_tokens"], 1105)  # un-discounted token cap accounting
                self.assertAlmostEqual(csnap["estimated_usd"], (175 * 8.0 + 30 * 40.0) / 1_000_000.0, places=6)

                # Provider-specific upstream auth headers: x-api-key ONLY for Anthropic /v1/messages,
                # Authorization: Bearer ONLY for OpenAI/Fireworks /v1/chat/completions, with explicit override.
                self.assertEqual(
                    llm_budget_proxy._build_upstream_auth_headers("sk-ant-upstream-only", is_anthropic_messages=True),
                    {"x-api-key": "sk-ant-upstream-only"},
                )
                self.assertEqual(
                    llm_budget_proxy._build_upstream_auth_headers("fw-upstream-only", is_anthropic_messages=False),
                    {"Authorization": "Bearer fw-upstream-only"},
                )
                self.assertEqual(
                    llm_budget_proxy._build_upstream_auth_headers(
                        "gw-bearer-token", is_anthropic_messages=True, auth_scheme="bearer"
                    ),
                    {"Authorization": "Bearer gw-bearer-token"},
                )
                self.assertEqual(
                    llm_budget_proxy._build_upstream_auth_headers(
                        "gw-x-api-key", is_anthropic_messages=False, auth_scheme="x-api-key"
                    ),
                    {"x-api-key": "gw-x-api-key"},
                )
                self.assertEqual(
                    llm_budget_proxy._build_upstream_auth_headers("", is_anthropic_messages=True),
                    {},
                )
                with self.assertRaises(ValueError):
                    llm_budget_proxy.BudgetConfig(upstream_auth_scheme="basic")

                # LiteLLM Anthropic payloads (Claude Mythos 5.2 / Opus 4.6) send adaptive thinking
                # display, output_config.effort, and type='custom' on custom tools.
                clamped_litellm, cap_litellm, err_litellm = llm_budget_proxy.clamp_anthropic_messages_request(
                    {
                        "model": "claude-mythos-5-2",
                        "max_tokens": 8192,
                        "system": [{"type": "text", "text": "sys", "cache_control": {"type": "ephemeral"}}],
                        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
                        "thinking": {"type": "adaptive", "display": "summarized"},
                        "output_config": {"effort": "high"},
                        "tools": [
                            {
                                "type": "custom",
                                "name": "ping",
                                "description": "test tool",
                                "input_schema": {"type": "object", "properties": {}},
                            }
                        ],
                    },
                    4096,
                    "claude-mythos-5-2",
                    allow_tool_calls=True,
                )
                self.assertIsNone(err_litellm)
                self.assertEqual(cap_litellm, 4096)
                self.assertEqual(clamped_litellm["thinking"], {"type": "adaptive", "display": "summarized"})
                self.assertEqual(clamped_litellm["output_config"], {"effort": "high"})
                self.assertEqual(clamped_litellm["tools"][0]["type"], "custom")

                # Server-hosted Anthropic tool types and unsupported output_config/display stay rejected.
                _, _, err_hosted = llm_budget_proxy.clamp_anthropic_messages_request(
                    {
                        "model": "claude-mythos-5-2",
                        "max_tokens": 1024,
                        "messages": [{"role": "user", "content": "hi"}],
                        "tools": [{"type": "web_search_20250305", "name": "web_search", "input_schema": {}}],
                    },
                    4096,
                    "claude-mythos-5-2",
                    allow_tool_calls=True,
                )
                self.assertIsNotNone(err_hosted)
                _, _, err_effort = llm_budget_proxy.clamp_anthropic_messages_request(
                    {
                        "model": "claude-mythos-5-2",
                        "max_tokens": 1024,
                        "messages": [{"role": "user", "content": "hi"}],
                        "output_config": {"effort": "extreme"},
                    },
                    4096,
                    "claude-mythos-5-2",
                    allow_tool_calls=True,
                )
                self.assertIsNotNone(err_effort)
                _, _, err_disp = llm_budget_proxy.clamp_anthropic_messages_request(
                    {
                        "model": "claude-mythos-5-2",
                        "max_tokens": 1024,
                        "messages": [{"role": "user", "content": "hi"}],
                        "thinking": {"type": "adaptive", "display": ["raw"]},
                    },
                    4096,
                    "claude-mythos-5-2",
                    allow_tool_calls=True,
                )
                self.assertIsNotNone(err_disp)
                _, _, err_effort_list = llm_budget_proxy.clamp_anthropic_messages_request(
                    {
                        "model": "claude-mythos-5-2",
                        "max_tokens": 1024,
                        "messages": [{"role": "user", "content": "hi"}],
                        "output_config": {"effort": ["high"]},
                    },
                    4096,
                    "claude-mythos-5-2",
                    allow_tool_calls=True,
                )
                self.assertIsNotNone(err_effort_list)
            finally:
                ant_proxy.shutdown()
                ant_proxy.server_close()
        finally:
            stub_srv.shutdown()
            stub_srv.server_close()

    def test_max_request_body_bytes_and_timeout_config(self) -> None:
        self.assertGreaterEqual(llm_budget_proxy.MAX_REQUEST_BODY_BYTES, 4 * 1024 * 1024)
        self.assertGreaterEqual(llm_budget_proxy.DEFAULT_UPSTREAM_TIMEOUT_SECONDS, 120.0)
        with self.assertRaises(ValueError):
            llm_budget_proxy.BudgetConfig(max_request_body_bytes=0)
        with self.assertRaises(ValueError):
            llm_budget_proxy.BudgetConfig(
                max_request_body_bytes=llm_budget_proxy.MAX_CONFIGURABLE_REQUEST_BODY_BYTES + 1
            )
        with self.assertRaises(ValueError):
            llm_budget_proxy.BudgetConfig(timeout_seconds=0.0)
        with self.assertRaises(ValueError):
            llm_budget_proxy.BudgetConfig(timeout_seconds=float("inf"))
        with self.assertRaises(ValueError):
            llm_budget_proxy.BudgetConfig(timeout_seconds=llm_budget_proxy.MAX_UPSTREAM_TIMEOUT_SECONDS + 1.0)

        class _StubChatHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                resp = {
                    "id": "chatcmpl_big",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105},
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        stub_srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubChatHandler)
        stub_t = threading.Thread(target=stub_srv.serve_forever, daemon=True)
        stub_t.start()
        try:
            cfg = llm_budget_proxy.BudgetConfig(
                upstream_base_url=f"http://127.0.0.1:{stub_srv.server_port}/v1",
                allow_insecure_local_upstream=True,
                client_auth_token="local-proxy-token-413",
                allowed_model=TEST_MODEL,
                max_requests=5,
                max_total_tokens=2_000_000,
                max_usd=5.0,
                max_completion_tokens=256,
                max_request_body_bytes=700 * 1024,
            )
            ledger = llm_budget_proxy.BudgetLedger(cfg)
            proxy_srv = llm_budget_proxy.BoundedThreadingHTTPServer(
                ("127.0.0.1", 0), llm_budget_proxy.make_handler(ledger)
            )
            proxy_t = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
            proxy_t.start()
            try:
                proxy_url = f"http://127.0.0.1:{proxy_srv.server_port}"
                auth_hdr = {"Authorization": "Bearer local-proxy-token-413"}
                # Payload > 512 KiB but <= configured 700 KiB limit succeeds (no 413).
                big_ok_payload = {
                    "model": TEST_MODEL,
                    "messages": [{"role": "user", "content": "x" * (600 * 1024)}],
                    "max_tokens": 32,
                }
                self.assertGreater(len(json.dumps(big_ok_payload).encode("utf-8")), 512 * 1024)
                st_ok, _ = _post_json(f"{proxy_url}/v1/chat/completions", big_ok_payload, auth_hdr)
                self.assertEqual(st_ok, 200)

                # Payload > configured 700 KiB limit still fails closed with 413 and exact max_bytes.
                conn = http.client.HTTPConnection("127.0.0.1", proxy_srv.server_port, timeout=5.0)
                try:
                    conn.putrequest("POST", "/v1/chat/completions")
                    conn.putheader("Authorization", "Bearer local-proxy-token-413")
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(720 * 1024))
                    conn.endheaders()
                    resp_413 = conn.getresponse()
                    st_413 = resp_413.status
                    body_413 = json.loads(resp_413.read().decode("utf-8"))
                finally:
                    conn.close()
                self.assertEqual(st_413, 413)
                self.assertEqual(body_413.get("error"), "payload_out_of_bounds")
                self.assertEqual(body_413.get("max_bytes"), 700 * 1024)
            finally:
                proxy_srv.shutdown()
                proxy_srv.server_close()
        finally:
            stub_srv.shutdown()
            stub_srv.server_close()


if __name__ == "__main__":
    unittest.main()
