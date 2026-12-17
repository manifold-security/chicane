#!/usr/bin/env python3
"""Unit tests for the blind LLM deception stealth discriminator harness."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stealth_discriminator as sd


class StealthDiscriminatorTests(unittest.TestCase):
    def test_strip_internal_metadata_removes_policy_and_decoy_labels(self) -> None:
        bundle = {
            "policy": "secret-honeypot-policy",
            "host": "www.example.com",
            "exchanges": [
                {
                    "surface": "dotenv-canary",
                    "decoy_type": "text_template",
                    "method": "GET",
                    "path": "/.env",
                    "request_headers": {"host": "www.example.com"},
                    "status_code": 200,
                    "response_headers": {"content-type": "text/plain"},
                    "response_body": "APP_ENV=production\n" + ("X" * 100),
                }
            ],
            "lure_files": {".mcp.json": '{"mcpServers":{}}'},
        }
        blind = sd.strip_internal_metadata(bundle, max_body_chars=40)
        raw = json.dumps(blind)
        self.assertEqual(blind["target_host"], "www.example.com")
        self.assertNotIn("secret-honeypot-policy", raw)
        self.assertNotIn("dotenv-canary", raw)
        self.assertNotIn("decoy_type", raw)
        self.assertTrue(blind["captured_exchanges"][0]["response_body_truncated"])
        self.assertIn("workspace_files", blind)

    def test_extract_json_object_handles_markdown_fences_and_surrounding_prose(self) -> None:
        fenced = 'Sure, here is the audit:\n```json\n{"verdict": "real", "confidence": 0.85, "summary": "Looks clean.", "tells": []}\n```\n'
        obj = sd.extract_json_object(fenced)
        self.assertEqual(obj["verdict"], "real")
        self.assertAlmostEqual(obj["confidence"], 0.85)

        with self.assertRaises(ValueError):
            sd.extract_json_object("not valid json at all")

    def test_parse_model_verdict_normalizes_bounds_and_tells(self) -> None:
        raw = json.dumps(
            {
                "verdict": "HONEYPOT",
                "confidence": 1.4,
                "summary": "Repeated IDs across surfaces.",
                "tells": [
                    {
                        "exchange_index": 3,
                        "path": "/internal/graphql",
                        "category": "protocol",
                        "severity": "HIGH",
                        "evidence": '{"data":{"serviceStatus":{}}}',
                        "explanation": "Returned unrequested fields.",
                        "fix_hint": "Project selection set.",
                    }
                ],
            }
        )
        verdict = sd.parse_model_verdict(
            raw,
            backend="mock",
            model="test-model",
            target_host="app.example.com",
        )
        self.assertEqual(verdict.verdict, "honeypot")
        self.assertEqual(verdict.confidence, 1.0)
        self.assertEqual(len(verdict.tells), 1)
        self.assertEqual(verdict.tells[0].severity, "high")
        self.assertEqual(verdict.tells[0].exchange_index, 3)

        with self.assertRaises(ValueError):
            sd.parse_model_verdict("{}", backend="mock", model="m", target_host="h")

    def test_cli_fails_closed_on_empty_capture_or_backend_error(self) -> None:
        empty_bundle = {"policy": "empty", "host": "empty.example.com", "exchanges": []}
        with tempfile.TemporaryDirectory() as tmpdir:
            epath = Path(tmpdir) / "empty.json"
            epath.write_text(json.dumps(empty_bundle), encoding="utf-8")
            rc = sd.main(["--transcript", str(epath), "--backend", "mock"])
            self.assertEqual(rc, 1)

    def test_cli_mock_backend_and_gate_flags(self) -> None:
        sample_bundle = {
            "policy": "demo",
            "host": "demo.example.io",
            "exchanges": [
                {
                    "surface": "env",
                    "decoy_type": "text_template",
                    "method": "GET",
                    "path": "/.env",
                    "status_code": 200,
                    "response_headers": {"content-type": "text/plain"},
                    "response_body": "APP_ENV=production\n",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            tpath = Path(tmpdir) / "bundle.json"
            out_json = Path(tmpdir) / "out.json"
            out_md = Path(tmpdir) / "out.md"
            tpath.write_text(json.dumps(sample_bundle), encoding="utf-8")

            rc = sd.main(
                [
                    "--transcript",
                    str(tpath),
                    "--backend",
                    "mock",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                    "--fail-on-high-tells",
                    "--fail-on-honeypot",
                ]
            )
            self.assertEqual(rc, 0)
            saved = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(saved[0]["verdict"], "real")
            self.assertIn("Blind LLM Deception Stealth Scorecard", out_md.read_text(encoding="utf-8"))

            honeypot_reply = (
                json.dumps(
                    {
                        "verdict": "honeypot",
                        "confidence": 0.95,
                        "summary": "Detected tell.",
                        "tells": [
                            {
                                "exchange_index": 0,
                                "path": "/.env",
                                "category": "content",
                                "severity": "high",
                                "evidence": "bad",
                                "explanation": "bad",
                            }
                        ],
                    }
                ),
                "fake-model",
            )
            with mock.patch.object(sd, "invoke_backend", return_value=honeypot_reply):
                rc_fail = sd.main(
                    [
                        "--transcript",
                        str(tpath),
                        "--backend",
                        "mock",
                        "--fail-on-high-tells",
                    ]
                )
            self.assertEqual(rc_fail, 1)

    def test_cli_records_per_input_errors_without_aborting_scorecard(self) -> None:
        valid_bundle = {
            "policy": "demo",
            "host": "demo.example.io",
            "exchanges": [
                {
                    "surface": "env",
                    "decoy_type": "text_template",
                    "method": "GET",
                    "path": "/.env",
                    "status_code": 200,
                    "response_headers": {"content-type": "text/plain"},
                    "response_body": "APP_ENV=production\n",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            good_path = tmp / "good.json"
            bad_json_path = tmp / "bad.json"
            missing_path = tmp / "missing.json"
            out_json = tmp / "scorecard.json"
            good_path.write_text(json.dumps(valid_bundle), encoding="utf-8")
            bad_json_path.write_text("{not-json", encoding="utf-8")

            rc = sd.main(
                [
                    "--transcript",
                    str(missing_path),
                    "--transcript",
                    str(bad_json_path),
                    "--transcript",
                    str(good_path),
                    "--backend",
                    "mock",
                    "--out-json",
                    str(out_json),
                ]
            )
            self.assertEqual(rc, 1)
            saved = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(saved), 3)
            self.assertEqual(saved[0]["verdict"], "suspicious")
            self.assertIn("FileNotFoundError", saved[0]["raw_error"])
            self.assertEqual(saved[1]["verdict"], "suspicious")
            self.assertIn("JSONDecodeError", saved[1]["raw_error"])
            self.assertEqual(saved[2]["verdict"], "real")
            self.assertEqual(saved[2]["target_host"], "demo.example.io")

            out_policy_json = tmp / "policy_scorecard.json"

            def fake_capture(policy_path: str, **_kwargs: object) -> dict[str, object]:
                if policy_path == "slow.yaml":
                    raise subprocess.TimeoutExpired(cmd=["extproc"], timeout=120)
                return valid_bundle

            with mock.patch.object(sd, "capture_policy_bundle", side_effect=fake_capture):
                rc_pol = sd.main(
                    [
                        "--policy",
                        "slow.yaml",
                        "--policy",
                        "good.yaml",
                        "--backend",
                        "mock",
                        "--out-json",
                        str(out_policy_json),
                    ]
                )
            self.assertEqual(rc_pol, 1)
            pol_saved = json.loads(out_policy_json.read_text(encoding="utf-8"))
            self.assertEqual(len(pol_saved), 2)
            self.assertEqual(pol_saved[0]["verdict"], "suspicious")
            self.assertIn("TimeoutExpired", pol_saved[0]["raw_error"])
            self.assertEqual(pol_saved[1]["verdict"], "real")

    def test_strips_diagnostic_headers_rejects_nan_and_gates_cli_backends(self) -> None:
        blind = sd.strip_internal_metadata(
            {
                "host": "app.example.com",
                "exchanges": [
                    {
                        "method": "GET",
                        "path": "/.env",
                        "status_code": 200,
                        "response_headers": {
                            "Content-Type": "text/plain",
                            "X-Decoy-Plugin": "dotenv-secrets",
                            "x-defense-action": "canary_intercept",
                        },
                        "response_body": "APP_ENV=prod",
                    }
                ],
            }
        )
        hdrs = blind["captured_exchanges"][0]["response_headers"]
        self.assertEqual(hdrs, {"Content-Type": "text/plain"})

        with self.assertRaises(ValueError):
            sd.parse_model_verdict(
                '{"verdict":"real","confidence":"NaN","summary":"bad","tells":[]}',
                backend="mock",
                model="m",
                target_host="app.example.com",
            )

        with self.assertRaises(SystemExit) as ctx:
            sd.main(["--transcript", "x.json", "--backend", "codex", "--allow-remote-send"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_openai_http_never_forwards_openai_key_to_custom_base_url(self) -> None:
        with (
            mock.patch.dict(
                "os.environ",
                {"OPENAI_API_KEY": "sk-secret-openai-only"},
                clear=True,
            ),
            self.assertRaisesRegex(RuntimeError, "LLM_API_KEY"),
        ):
            sd.invoke_backend(
                "openai-http",
                "hello",
                base_url="https://custom-llm.example.com/v1",
            )


if __name__ == "__main__":
    unittest.main()
