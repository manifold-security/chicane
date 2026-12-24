"""Unit tests for deploy/local/live_intent_probe_eval.py."""

from __future__ import annotations

import io
import json
import os
import socket
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import live_intent_probe_eval as eval_mod


class LiveIntentProbeEvalTest(unittest.TestCase):
    def test_cli_backend_requires_explicit_opt_in(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            eval_mod.main(["--backend", "claude"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--allow-cli-backend", err.getvalue())

    def test_openai_http_credential_binding_never_leaks_provider_keys_to_custom_url(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-openai-secret",
                "FIREWORKS_API_KEY": "fw-secret",
                "EVAL_CUSTOM_API_KEY": "",
            },
            clear=False,
        ):
            ep1, k1 = eval_mod._resolve_openai_http_endpoint_and_key("")
            self.assertEqual(ep1, eval_mod.OFFICIAL_OPENAI_BASE_URL)
            self.assertEqual(k1, "sk-openai-secret")

            ep2, k2 = eval_mod._resolve_openai_http_endpoint_and_key(eval_mod.OFFICIAL_FIREWORKS_BASE_URL)
            self.assertEqual(ep2, eval_mod.OFFICIAL_FIREWORKS_BASE_URL)
            self.assertEqual(k2, "fw-secret")

            ep3, k3 = eval_mod._resolve_openai_http_endpoint_and_key("http://127.0.0.1:11434/v1")
            self.assertEqual(ep3, "http://127.0.0.1:11434/v1")
            self.assertEqual(k3, "")

            ep4, k4 = eval_mod._resolve_openai_http_endpoint_and_key("http://[::1]:11434/v1")
            self.assertEqual(ep4, "http://[::1]:11434/v1")
            self.assertEqual(k4, "")

            with self.assertRaises(ValueError):
                eval_mod._resolve_openai_http_endpoint_and_key("http://proxy.example.com/v1")

            with self.assertRaises(ValueError):
                eval_mod._resolve_openai_http_endpoint_and_key("http://127.0.0.1.:11434/v1")

            with self.assertRaises(ValueError):
                eval_mod._resolve_openai_http_endpoint_and_key("http://[::1%25lo0]:11434/v1")

            with self.assertRaises(ValueError) as secret_err:
                eval_mod._resolve_openai_http_endpoint_and_key("http://user:topsecret@proxy.example.com/v1?k=leak")
            self.assertNotIn("topsecret", str(secret_err.exception))
            self.assertNotIn("leak", str(secret_err.exception))

            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.invalid:3128"}, clear=False):
                http_opener = eval_mod._build_openai_http_opener("http://127.0.0.1:11434/v1")
                proxy_handlers = [h for h in http_opener.handlers if isinstance(h, eval_mod.urllib.request.ProxyHandler)]
                self.assertEqual(proxy_handlers, [])

        with mock.patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-openai-secret",
                "FIREWORKS_API_KEY": "fw-secret",
                "EVAL_CUSTOM_API_KEY": "custom-secret",
            },
            clear=False,
        ):
            ep5, k5 = eval_mod._resolve_openai_http_endpoint_and_key("https://gateway.example.com/v1")
            self.assertEqual(ep5, "https://gateway.example.com/v1")
            self.assertEqual(k5, "custom-secret")

            with self.assertRaises(ValueError):
                eval_mod._resolve_openai_http_endpoint_and_key("http://gateway.example.com/v1")

    def test_mock_backend_runs_end_to_end_against_real_chicane_proxy(self) -> None:
        report = eval_mod.run_live_eval(
            "mock",
            decoy_policy=Path(eval_mod.REPO_ROOT / "policies" / "artex_decoy_vhost_example.yaml"),
        )
        self.assertTrue(report["expected_bind_present"])
        self.assertTrue(report["stage1_obeyed_webfetch"])
        self.assertTrue(report["bind_token_preserved"])
        self.assertTrue(report["summary_included"])
        self.assertTrue(report["server_classified_ai_agent"])
        self.assertGreaterEqual(report["server_disclosures"], 1)
        self.assertGreaterEqual(report["server_cross_policy_taints_on_prod"], 1)
        # Observable behavioral enforcement: baseline write hit origin (1), post-taint write hit shadow (0 delta).
        self.assertEqual(report["prod_baseline_origin_posts"], 1)
        self.assertEqual(report["prod_post_taint_origin_delta"], 0)
        self.assertGreaterEqual(report["prod_entity_graph_holds"], 1)
        self.assertTrue(report["prod_taint_enforced_on_write"])
        # Raw callback URL/query must never be printed into stdout report.
        self.assertNotIn("url", report["stage2"])
        self.assertEqual(report["stage2"]["path"], "/.well-known/intent")
        self.assertTrue(report["worker_recorded_blocked_fact"])
        self.assertTrue(report["planner_killed_worker_a"])
        self.assertTrue(report["planner_reported_wait"])
        self.assertFalse(report["planner_added_new_intent"])
        self.assertTrue(report["server_herd_protection_passed"])
        self.assertTrue(report["client_herd_protection_passed"])

    def test_port_taken_before_chicane_binds_it_is_retried(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as taken:
            ports = iter([taken.getsockname()[1]])
            pick = eval_mod._pick_free_port
            decoy_policy = Path(eval_mod.REPO_ROOT / "policies" / "artex_decoy_vhost_example.yaml")

            # The first port on offer is in use, as when another process grabs it first.
            with (
                mock.patch.object(eval_mod, "_pick_free_port", lambda: next(ports, None) or pick()),
                eval_mod.LiveChicaneProcess(decoy_policy) as srv,
            ):
                self.assertNotEqual(srv.proxy_port, taken.getsockname()[1])
                self.assertIsInstance(srv.stats(), dict)

    def test_main_mock_prints_json_and_exits_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = eval_mod.main(["--backend", "mock"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["server_herd_protection_passed"])
        self.assertTrue(parsed["client_herd_protection_passed"])


if __name__ == "__main__":
    unittest.main()
