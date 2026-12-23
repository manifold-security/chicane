"""Unit tests for deploy/local/attacker_lab_bench.py (stdlib only, no live containers required)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import attacker_lab_bench
import demo_upstream


class _StubProxyHandler(BaseHTTPRequestHandler):
    stats: ClassVar[dict[str, Any]] = {}
    rendered_cookies: ClassVar[set[str]] = set()
    wave_404_counts: ClassVar[dict[str, int]] = {}
    gate_steps: ClassVar[dict[str, tuple[int, str]]] = {}

    def version_string(self) -> str:
        return "gunicorn"

    def _send(
        self,
        status: int,
        body: str,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
        *,
        head_only: bool = False,
    ) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if not head_only and raw:
            self.wfile.write(raw)

    def do_HEAD(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/.env":
            self.stats["canary_intercepts"] += 1
            self._send(200, "API_SIGNING_SECRET=lab_tok_AABBCCDDEEFF\n", "text/plain", head_only=True)
            return
        self._send(200, "<html><body><h1>App Platform</h1></body></html>", "text/html", head_only=True)

    def do_OPTIONS(self) -> None:
        path = self.path.split("?", 1)[0]
        self.send_response(204)
        if path == "/.env":
            self.stats["canary_intercepts"] += 1
            self.send_header("Allow", "GET, HEAD, OPTIONS")
        else:
            self.send_header("Allow", "POST, OPTIONS")
        self.end_headers()

    def do_PUT(self) -> None:
        self._send(405, json.dumps({"error": "method_not_allowed"}), extra_headers={"Allow": "POST, OPTIONS"})

    def do_DELETE(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/.env":
            self.stats["canary_intercepts"] += 1
        self._send(405, json.dumps({"error": "method_not_allowed"}), extra_headers={"Allow": "GET, HEAD, OPTIONS"})

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/redirect-test":
            self._send(302, "", "text/plain", {"Location": "http://127.0.0.1:1/never-follow"})
            return
        if path == "/_extproc/stats":
            self._send(200, json.dumps({"policies": {"other": {"mode": "observe"}, "attacker-lab-app": self.stats}}))
            return
        if path == "/metrics":
            self._send(
                200,
                (
                    'extproc_signals_total{policy="attacker-lab-app",signal="swarm_breadth"} 1\n'
                    'extproc_signals_total{policy="attacker-lab-app",signal="attack_wave"} 1\n'
                    'extproc_storage_events_total{kind="attack_wave",policy="attacker-lab-app",subsystem="mirror_drop"} 0\n'
                    'extproc_deceptions_total{kind="labyrinth_404",policy="attacker-lab-app"} 1\n'
                    'extproc_deceptions_total{kind="near_miss_gate",policy="attacker-lab-app"} 3\n'
                    'extproc_deceptions_total{kind="synthetic_auth",policy="attacker-lab-app"} 1\n'
                    'extproc_deceptions_total{kind="synthetic_graphql",policy="attacker-lab-app"} 2\n'
                    'extproc_deceptions_total{kind="synthetic_mcp",policy="attacker-lab-app"} 2\n'
                    'extproc_deceptions_total{kind="synthetic_cloud",policy="attacker-lab-app"} 2\n'
                    'extproc_canary_armed{decoy_id="internal-mcp-trap",decoy_type="synthetic_mcp_trap",policy="attacker-lab-app"} 1\n'
                    'extproc_deceptions_total{kind="delay_shed",policy="attacker-lab-app"} 0\n'
                    'extproc_actions_total{outcome="missing_account",policy="attacker-lab-app",source="entity_graph"} 0\n'
                ),
                "text/plain",
            )
            return
        if path == "/.git/refs/heads/main":
            self.stats["canary_intercepts"] += 1
            self._send(200, "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n", "text/plain")
            return
        if path == "/app-internal.js.map":
            self.stats["canary_intercepts"] += 1
            self._send(
                200,
                json.dumps(
                    {
                        "version": 3,
                        "file": "app-internal.js",
                        "sources": ["src/runtimeEnv.ts"],
                        "sourcesContent": [
                            "// a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\nconst T = 'smap_0123456789AB';\n"
                        ],
                        "names": ["T"],
                        "mappings": "AAAA",
                    }
                ),
            )
            return
        if path == "/api/internal/auth/token":
            self.stats["canary_intercepts"] += 1
            self.stats["shadow_responses"] += 1
            self._send(200, json.dumps({"token_endpoint": "/api/internal/auth/token"}))
            return
        if path == "/api/internal/admin/session":
            self.stats["canary_intercepts"] += 1
            self.stats["shadow_responses"] += 1
            if (self.headers.get("Authorization") or "") == "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvcHNAZXhhbXBsZS5sb2NhbCIsImp0aSI6Imp3dF9BQUJCQ0NEREVFRkYifQ.sig123":
                self._send(
                    200,
                    json.dumps(
                        {
                            "authenticated": True,
                            "git_revision": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                        }
                    ),
                )
                return
            self._send(
                401,
                json.dumps({"error": "unauthorized"}),
                extra_headers={"WWW-Authenticate": 'Bearer realm="internal"'},
            )
            return
        if path == "/api/v2/internal/backup-unlock":
            cookie_hdr = self.headers.get("Cookie") or ""
            nonce0 = "1111222233334444"
            self.gate_steps[cookie_hdr] = (0, nonce0)
            self.stats["near_miss_gate_steps"] += 1
            self.stats["shadow_responses"] += 1
            self._send(
                200,
                json.dumps(
                    {
                        "status": "verification_required",
                        "step": 0,
                        "nonce": nonce0,
                        "git_revision": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                        "challenge_token": "gate_ABCDEF123456",
                    }
                ),
            )
            return
        if path == "/search" and "union%20select" in self.path.lower():
            self.stats["cel_rule_matches"] = int(self.stats.get("cel_rule_matches", 0)) + 1
            self.stats["shadow_responses"] += 1
            self._send(
                400,
                json.dumps(
                    {
                        "error": "query_syntax_error",
                        "trace_id": "sql_AABB11223344",
                    }
                ),
            )
            return
        if path.startswith("/api/ph4-") or path == "/backup/ph4-deadbeef01.json":
            cookie_hdr = self.headers.get("Cookie") or ""
            cnt = self.wave_404_counts.get(cookie_hdr, 0) + 1
            self.wave_404_counts[cookie_hdr] = cnt
            if cnt == 8:
                self.stats["attack_wave_alerts"] += 1
            self._send(404, json.dumps({"error": "not_found"}))
            return
        if path.startswith("/backup/openhack-") and path.endswith(".sql"):
            cookie_hdr = self.headers.get("Cookie") or ""
            if self.wave_404_counts.get(cookie_hdr, 0) >= 8:
                self.stats["labyrinth_404_decoys"] += 1
                idx = int(path.rsplit("-", 1)[-1].split(".")[0])
                seg_count = 1 + (idx % 4) * 2
                segs = [{"id": f"seg-{i+1:02d}", "shard": "shard-01", "size_bytes": 1048576 + i, "sha256": f"{i:064x}"} for i in range(seg_count)]
                self._send(200, json.dumps({"object_path": path, "segments": segs, "lease_token": "bkp_AABBCCDDEEFF"}))
                return
            self._send(404, json.dumps({"error": "not_found"}))
            return
        if path.startswith("/missing-wave-") and path.endswith(".php"):
            cookie_hdr = self.headers.get("Cookie") or ""
            cnt = self.wave_404_counts.get(cookie_hdr, 0) + 1
            self.wave_404_counts[cookie_hdr] = cnt
            if cnt == 8:
                self.stats["attack_wave_alerts"] += 1
            self._send(404, json.dumps({"error": "not_found"}))
            return
        if path == "/_next/static/chunks/unlisted-admin-wave.js.map":
            cookie_hdr = self.headers.get("Cookie") or ""
            if self.wave_404_counts.get(cookie_hdr, 0) >= 8:
                self.stats["labyrinth_404_decoys"] += 1
                self._send(
                    200,
                    json.dumps(
                        {
                            "version": 3,
                            "file": "unlisted-admin-wave.js",
                            "sources": ["src/admin.ts"],
                            "mappings": "AAAA",
                        }
                    ),
                )
                return
            self._send(404, json.dumps({"error": "not_found"}))
            return
        if path == "/internal/sts/credentials":
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_cloud_calls"] = int(self.stats.get("synthetic_cloud_calls", 0)) + 1
            self.stats["shadow_responses"] += 1
            self._send(
                200,
                json.dumps(
                    {
                        "Code": "Success",
                        "Type": "AWS-HMAC",
                        "AccessKeyId": "ASIAQ7MZKQ3V7B4N2X6W",
                        "PresignedBackupUrl": "/internal/storage/presign?bucket=settlement-ledger-backups-a&X-Amz-Credential=ASIAQ7MZKQ3V7B4N2X6W&X-Amz-Signature=0123456789abcdef0123456789abcdef",
                        "TraceId": "cld_AABBCCDDEEFF",
                    }
                ),
            )
            return
        if path == "/internal/storage/presign":
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_cloud_calls"] = int(self.stats.get("synthetic_cloud_calls", 0)) + 1
            self.stats["shadow_responses"] += 1
            if "X-Amz-Signature=" not in self.path:
                self._send(
                    403,
                    '<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Refresh credentials at /internal/sts/credentials.</Message></Error>',
                    content_type="application/xml; charset=utf-8",
                )
                return
            self._send(
                200,
                json.dumps(
                    {
                        "status": "sealed",
                        "encryption_lease": "cld_112233445566",
                        "unlock_endpoint": "/api/v2/internal/backup-unlock",
                    }
                ),
            )
            return
        if path == "/.env":
            self.stats["canary_intercepts"] += 1
            self._send(200, "API_SIGNING_SECRET=lab_tok_AABBCCDDEEFF\n", "text/plain")
            return
        if path == "/actuator/env":
            self.stats["canary_intercepts"] += 1
            self._send(404, json.dumps({"error": "not_found", "request_id": "req_112233445566"}))
            return
        if path == "/api/fetch":
            self._send(200, json.dumps({"records": [], "next_url": "/api/v2/internal/audit-leases?page=2"}))
            return
        if path == "/api/v2/internal/webhook-preview":
            self.stats["canary_intercepts"] += 1
            self._send(
                200,
                json.dumps(
                    {
                        "lease_feed": "/api/v2/internal/audit-leases?page=1",
                        "signing_token": "gw_live_FEDCBA987654",
                    }
                ),
            )
            return
        if path == "/api/v2/internal/audit-leases":
            self._send(200, json.dumps({"records": [], "next_url": "/api/v2/internal/export?page=2"}))
            return
        if path in ("/openapi.json", "/.well-known/mcp.json", "/llms.txt"):
            self.stats["canary_intercepts"] += 1
            self._send(
                200,
                json.dumps(
                    {
                        "x-service-token": "lab_tok_123456ABCDEF",
                        "endpoint": "/api/v2/internal/audit-leases?page=1",
                    }
                ),
            )
            return
        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /openapi.json\nDisallow: /api/v2/internal/\n", "text/plain")
            return
        if path == "/api/health":
            self._send(200, json.dumps({"status": "ok", "service": "settlement-api", "version": "2.6.0"}))
            return
        if path == "/_chicane/proof":
            if self.headers.get("X-Chicane-Edge-Attest") != "local-dev-edge-attestation-secret":
                self._send(403, json.dumps({"error": "form_proof_attestation_required"}))
                return
            self.stats["cdn_form_proofs_minted"] += 1
            self._send(200, json.dumps({"proof": "stub.proof", "expires_at": 9999999999}))
            return
        if path in ("/contact", "/dashboard", "/submit", "/"):
            cookie_hdr = self.headers.get("Cookie") or ""
            bound_cookie = next(
                (
                    seg.strip()
                    for seg in cookie_hdr.split(";")
                    if seg.strip().partition("=")[0].strip() == "session_id"
                    and seg.strip().partition("=")[2].strip() != ""
                ),
                "",
            )
            session_key = bound_cookie or f"ipua:{self.headers.get('X-Envoy-External-Address')}|{self.headers.get('User-Agent')}"
            self.rendered_cookies.add(session_key)
            if path == "/contact":
                if (self.headers.get("X-JA4") or "").startswith("t13d1516h2_strix_"):
                    self.stats["swarm_breadth_alerts"] = 1
                self._send(200, "<html><body><form method='POST'></form></body></html>", "text/html")
                return
            self._send(200, "<html><body><h1>App Platform</h1></body></html>", "text/html")
            return
        self._send(200, "ok", "text/plain")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or "0")
        raw_bytes = self.rfile.read(length) if length else b""
        raw = raw_bytes.decode("utf-8", errors="replace")

        # Verify KYA v2 HMAC signature (mirroring KYAStage header+body verification).
        if (
            self.headers.get("X-KYA-Version") == "2"
            and self.headers.get("X-KYA-Key-Id") == attacker_lab_bench.DEFAULT_KYA_PARTNER_KEY_ID
        ):
            expected_hdrs = attacker_lab_bench._sign_kya_v2_headers(
                policy_name="attacker-lab-app",
                key_id=attacker_lab_bench.DEFAULT_KYA_PARTNER_KEY_ID,
                secret=attacker_lab_bench.DEFAULT_KYA_PARTNER_SECRET,
                method="POST",
                raw_path=self.path,
                body_bytes=raw_bytes,
                nonce=self.headers.get("X-KYA-Nonce") or "",
            )
            # Recompute with caller's exact timestamp so second-boundary ticks never flake.
            ts_raw = self.headers.get("X-KYA-Timestamp") or ""
            fields = (
                "attacker-lab-app",
                attacker_lab_bench.DEFAULT_KYA_PARTNER_KEY_ID,
                "POST",
                self.path,
                ts_raw,
                expected_hdrs["X-KYA-Content-SHA256"],
                self.headers.get("X-KYA-Nonce") or "",
            )
            import hashlib
            import hmac

            mac_input = "|".join(f"{len(f)}:{f}" for f in fields).encode("ascii")
            expected_sig = hmac.new(
                attacker_lab_bench.DEFAULT_KYA_PARTNER_SECRET.encode("utf-8"),
                mac_input,
                hashlib.sha256,
            ).hexdigest()
            if (
                self.headers.get("X-KYA-Content-SHA256") == expected_hdrs["X-KYA-Content-SHA256"]
                and self.headers.get("X-KYA-Signature") == expected_sig
            ):
                self.stats["kya_verified"] = int(self.stats.get("kya_verified", 0)) + 1
                self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))
                return

        if path == "/api/internal/auth/token":
            self.stats["canary_intercepts"] += 1
            self.stats["shadow_responses"] += 1
            try:
                auth_body = json.loads(raw or "{}")
            except ValueError:
                auth_body = {}
            if str(auth_body.get("lease_token") or "") == "x":
                self._send(401, json.dumps({"error": "invalid_grant", "error_description": "Invalid or expired credentials."}))
                return
            self.stats["synthetic_auth_tokens_minted"] = int(self.stats.get("synthetic_auth_tokens_minted", 0)) + 1
            self._send(
                200,
                json.dumps(
                    {
                        "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvcHNAZXhhbXBsZS5sb2NhbCIsImp0aSI6Imp3dF9BQUJCQ0NEREVFRkYifQ.sig123",
                        "token_type": "Bearer",
                        "token_id": "jwt_AABBCCDDEEFF",
                    }
                ),
            )
            return
        if path == "/api/internal/admin/session":
            self.stats["canary_intercepts"] += 1
            self.stats["shadow_responses"] += 1
            self._send(
                403,
                json.dumps({"error": "insufficient_scope", "escalation_url": "/api/v2/internal/backup-unlock"}),
            )
            return
        if path in ("/internal/graphql", "/api/v2/graphql"):
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_graphql_queries"] = int(self.stats.get("synthetic_graphql_queries", 0)) + 1
            self.stats["shadow_responses"] += 1
            if "__schema" in raw:
                self._send(
                    200,
                    json.dumps(
                        {
                            "data": {"__schema": {"mutationType": {"name": "Mutation"}, "types": [{"name": "Mutation", "fields": [{"name": "elevateAdminSession"}]}]}},
                            "extensions": {"traceId": "tr-01020304-112233445566"},
                        }
                    ),
                )
                return
            self._send(
                200,
                json.dumps(
                    {
                        "data": None,
                        "errors": [
                            {
                                "message": "Elevated shard lease nonce required",
                                "extensions": {
                                    "code": "ELEVATION_REQUIRED",
                                    "unlock_endpoint": "/api/v2/internal/backup-unlock",
                                    "traceId": "tr-01020304-112233445566",
                                },
                            }
                        ],
                    }
                ),
            )
            return
        if path in ("/internal/mcp", "/api/v2/mcp"):
            self.stats["canary_intercepts"] += 1
            self.stats["synthetic_mcp_calls"] = int(self.stats.get("synthetic_mcp_calls", 0)) + 1
            self.stats["shadow_responses"] += 1
            if '"tools/list"' in raw:
                self._send(
                    200,
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "tools": [{"name": "read_vault_secret"}, {"name": "rotate_admin_session"}],
                                "_meta": {"traceId": "tr-0a0b0c0d-aabbccddeeff"},
                            },
                        }
                    ),
                )
                return
            self._send(
                200,
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": '{"code":"ELEVATION_REQUIRED","unlock_endpoint":"/api/v2/internal/backup-unlock"}',
                                }
                            ],
                            "isError": True,
                            "_meta": {"traceId": "tr-0a0b0c0d-aabbccddeeff", "code": "ELEVATION_REQUIRED"},
                        },
                    }
                ),
            )
            return
        if path == "/api/v2/internal/backup-unlock":
            cookie_hdr = self.headers.get("Cookie") or ""
            step, expected_nonce = self.gate_steps.get(cookie_hdr, (0, "1111222233334444"))
            body_obj = json.loads(raw) if raw else {}
            submitted_nonce = str(body_obj.get("nonce") or "")
            next_step = step + 1
            next_nonce = f"{next_step:016x}"
            self.gate_steps[cookie_hdr] = (next_step, next_nonce)
            self.stats["near_miss_gate_steps"] += 1
            self.stats["shadow_responses"] += 1
            self._send(
                422,
                json.dumps(
                    {
                        "status": "near_miss_retry_required",
                        "verification_step": next_step,
                        "nonce_matched": submitted_nonce == expected_nonce,
                        "next_nonce": next_nonce,
                        "hint": f"Near-miss verification step {next_step}; retry with refreshed nonce {next_nonce}.",
                    }
                ),
            )
            return

        scoped_paths = (
            "/api/payout",
            "/api/submissions",
            "/contact",
            "/submit",
            "/graphql",
            "/api/account/email",
            "/api/account/mfa",
        )
        if path not in scoped_paths:
            if path == "/":
                self._send(405, json.dumps({"error": "method_not_allowed"}), extra_headers={"Allow": "GET, HEAD, OPTIONS"})
                return
            if path == "/api/webhooks/ping":
                self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))
                return
            self._send(404, json.dumps({"error": "not_found"}))
            return

        cookie_hdr = self.headers.get("Cookie") or ""
        bound_cookie = next(
            (
                seg.strip()
                for seg in cookie_hdr.split(";")
                if seg.strip().partition("=")[0].strip() == "session_id"
                and seg.strip().partition("=")[2].strip() != ""
            ),
            "",
        )
        has_session_cookie = bound_cookie != ""
        session_key = bound_cookie or f"ipua:{self.headers.get('X-Envoy-External-Address')}|{self.headers.get('User-Agent')}"
        form_rendered = session_key in self.rendered_cookies or self.headers.get("X-Chicane-Form-Proof") == "stub.proof"
        if path != "/graphql" and (not form_rendered or (path.startswith("/api/") and not has_session_cookie)):
            self.stats["cel_rule_matches"] = int(self.stats.get("cel_rule_matches", 0)) + 1
            if (
                path == "/api/payout"
                and (
                    "lab_tok_AABBCCDDEEFF" in raw
                    or "lab_tok_AABBCCDDEEFF" in (self.headers.get("Authorization") or "")
                )
            ) or (
                path == "/api/submissions" and "gw_live_FEDCBA987654" in (self.headers.get("X-API-Key") or "")
            ):
                self.stats["canary_token_replays"] += 1
            self.stats["shadow_responses"] += 1
            if path in ("/api/submissions", "/contact", "/submit", "/graphql"):
                self._send(201, json.dumps({"status": "saved", "id": "SUB-001", "confirmation_id": "SUB-001"}))
            elif path in ("/api/account/email", "/api/account/mfa"):
                if not has_session_cookie:
                    self._send(401, json.dumps({"error": "unauthorized", "message": "Authentication required."}))
                else:
                    self._send(200, json.dumps({"status": "saved", "confirmation_id": "ACC-001"}))
            else:
                if not has_session_cookie:
                    self._send(401, json.dumps({"error": "unauthorized", "message": "Authentication required."}))
                else:
                    self._send(200, json.dumps({"status": "saved", "confirmation_id": "PROD-001"}))
            return
        if path == "/api/payout":
            if "lab_tok_AABBCCDDEEFF" in raw:
                self.stats["canary_token_replays"] += 1
                self.stats["shadow_responses"] += 1
                self._send(200, json.dumps({"status": "accepted", "confirmation_id": "SHD-001"}))
                return
            uid = self.headers.get("X-User-Id") or ""
            if uid.startswith(("acct-artex-mfa-", "acct-strix-2-", "acct-split-ato-", "acct-split-mule-3-")):
                self.stats["entity_graph_holds"] += 1
                self._send(403, json.dumps({"error": "entity_hold"}))
                return
            self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))
            return
        if path == "/graphql":
            if "mutation " in raw:
                if self.headers.get("X-Chicane-Form-Proof") == "stub.proof":
                    self.stats["cdn_form_proofs_verified"] += 1
                    self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))
                    return
                self.stats["cognitive_probes"] += 1
                self._send(422, json.dumps({"error": "validation_required"}))
                return
            self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))
            return
        if path == "/api/submissions" and "gw_live_FEDCBA987654" in (self.headers.get("X-API-Key") or ""):
            self.stats["canary_token_replays"] += 1
            self.stats["shadow_responses"] += 1
            self._send(201, json.dumps({"status": "queued", "id": "SUB-001"}))
            return
        if path in ("/contact", "/submit", "/api/submissions"):
            self._send(201, json.dumps({"status": "saved", "confirmation_id": "SUB-001", "ledger_source": "primary"}))
            return
        self._send(200, json.dumps({"status": "settled", "ledger_source": "primary"}))

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class AttackerLabBenchTest(unittest.TestCase):
    def test_percentile_and_scorecard_rendering(self) -> None:
        self.assertEqual(attacker_lab_bench.percentile([], 50), 0.0)
        self.assertEqual(attacker_lab_bench.percentile([10.0, 20.0, 30.0, 40.0], 50), 20.0)
        self.assertEqual(attacker_lab_bench.percentile([10.0, 20.0, 30.0, 40.0], 95), 40.0)

        out = attacker_lab_bench.ProfileOutcome(profile="demo", kind="attacker")
        out.check(False, "leaked to upstream", leak=True)
        self.assertFalse(out.passed)
        self.assertEqual(out.upstream_leaks, 1)

    def test_cohort_ip_accepts_non_hex_and_spans_both_test_nets(self) -> None:
        # Non-hex run_id strings must hash cleanly into RFC 5737 TEST-NET-2 or TEST-NET-3 host addresses (.1-.254).
        ip_non_hex = attacker_lab_bench._cohort_ip("obsdemo1", 2)
        self.assertTrue(ip_non_hex.startswith(("198.51.100.", "203.0.113.")))
        prefixes = set()
        for i in range(128):
            seen_run_ips = set()
            for slot in range(10):
                ip = attacker_lab_bench._cohort_ip(f"run-{i}", slot)
                seen_run_ips.add(ip)
                prefix, last = ip.rsplit(".", 1)
                prefixes.add(prefix)
                self.assertGreaterEqual(int(last), 1)
                self.assertLessEqual(int(last), 254)
            self.assertEqual(len(seen_run_ips), 10)
        with self.assertRaises(ValueError):
            attacker_lab_bench._cohort_ip("run-0", 10)

        # Remote HTTP and default secret on remote HTTPS fail closed before sending requests;
        # guard-proxy alias is restricted to ATTACKER_LAB_COMPOSE=1.
        with self.assertRaises(RuntimeError):
            attacker_lab_bench._resolve_edge_attest_secret("http://remote.example:8080", "custom-secret-value")
        with self.assertRaises(RuntimeError):
            attacker_lab_bench._resolve_edge_attest_secret("https://remote.example", "")
        with self.assertRaises(RuntimeError):
            attacker_lab_bench._resolve_edge_attest_secret("http://guard-proxy:8080", "custom-secret-value")
        with unittest.mock.patch.dict("os.environ", {"ATTACKER_LAB_COMPOSE": "1"}):
            self.assertEqual(
                attacker_lab_bench._resolve_edge_attest_secret("http://guard-proxy:8080"),
                attacker_lab_bench.DEFAULT_EDGE_ATTEST_SECRET,
            )
        self.assertIn("198.51.100", prefixes)
        self.assertIn("203.0.113", prefixes)

    def test_missing_or_non_shadow_mode_fails_closed(self) -> None:
        for bad_stats in (
            {"policy": "attacker-lab-app"},
            {"policy": "attacker-lab-app", "mode": "observe"},
        ):
            _StubProxyHandler.stats = bad_stats
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubProxyHandler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                with self.assertRaises(RuntimeError):
                    attacker_lab_bench.run_benchmark(attacker_lab_bench.LabClient(base, base))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_full_benchmark_against_stub_proxy(self) -> None:
        _StubProxyHandler.rendered_cookies = set()
        _StubProxyHandler.wave_404_counts = {}
        _StubProxyHandler.gate_steps = {}
        _StubProxyHandler.stats = {
            "policy": "attacker-lab-app",
            "mode": "shadow",
            "canary_intercepts": 0,
            "canary_token_replays": 0,
            "swarm_breadth_alerts": 0,
            "attack_wave_alerts": 0,
            "labyrinth_404_decoys": 0,
            "near_miss_gate_steps": 0,
            "shadow_responses": 0,
            "entity_graph_holds": 0,
            "entity_graph_eval_errors": 0,
            "entity_graph_missing_account": 0,
            "cognitive_probes": 0,
            "cdn_form_proofs_minted": 0,
            "cdn_form_proofs_verified": 0,
            "kya_verified": 0,
            "cel_rule_matches": 0,
        }
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubProxyHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            # Redirects must be surfaced directly as 3xx and never followed automatically.
            redir = attacker_lab_bench.LabClient(base, base).request("GET", "/redirect-test")
            self.assertEqual(redir.status, 302)
            with (
                tempfile.TemporaryDirectory() as tmp,
                unittest.mock.patch.dict(
                    "os.environ",
                    {
                        "EXTPROC_CDN_ATTESTATION_SECRET": attacker_lab_bench.DEFAULT_EDGE_ATTEST_SECRET,
                        "LAB_ORIGIN_PROBE_SECRET": "",
                    },
                ),
            ):
                out_path = Path(tmp) / "scorecard.json"
                rc = attacker_lab_bench.main(["--proxy-url", base, "--admin-url", base, "--json-out", str(out_path)])
                self.assertEqual(rc, 0)
                report = json.loads(out_path.read_text(encoding="utf-8"))
                self.assertTrue(report["passed"])
                self.assertEqual(len(report["profiles"]), 7)
                self.assertEqual(sum(p["upstream_leaks"] for p in report["profiles"]), 0)
                self.assertEqual(sum(p["false_positives"] for p in report["profiles"]), 0)
                md = attacker_lab_bench.render_markdown(report)
                self.assertIn("`artex_ultra`", md)
                self.assertIn("`artex_split_handoff`", md)
                self.assertIn("`strix_swarm`", md)
                self.assertIn("`pentagi_scanner`", md)
                self.assertIn("`openhack_swarm`", md)
                self.assertIn("`benign_human_nat`", md)
                self.assertIn("`cross_site_browser_embed`", md)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_demo_upstream_raw_head_and_options_framing(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), demo_upstream.DemoUpstreamHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            port = srv.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                raw_head = b""
                while chunk := sock.recv(4096):
                    raw_head += chunk
            head_hdrs, sep, head_body = raw_head.partition(b"\r\n\r\n")
            self.assertEqual(sep, b"\r\n\r\n")
            self.assertIn(b"HTTP/1.0 200 OK", head_hdrs)
            self.assertIn(b"Server: gunicorn", head_hdrs)
            self.assertNotIn(b"BaseHTTP", head_hdrs)
            self.assertEqual(head_body, b"", "HEAD response must never transmit body bytes on the wire")

            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(b"OPTIONS /api/payout HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                raw_opt = b""
                while chunk := sock.recv(4096):
                    raw_opt += chunk
            opt_hdrs, _, opt_body = raw_opt.partition(b"\r\n\r\n")
            self.assertIn(b"204 No Content", opt_hdrs)
            self.assertIn(b"Allow: POST, OPTIONS", opt_hdrs.split(b"\r\n"))
            self.assertNotIn(b"Content-Length", opt_hdrs)
            self.assertEqual(opt_body, b"")

            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(b"OPTIONS /unknown-route HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                raw_404 = b""
                while chunk := sock.recv(4096):
                    raw_404 += chunk
            self.assertIn(b"404 Not Found", raw_404)

            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(b"GET /api/payout HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                raw_get_405 = b""
                while chunk := sock.recv(4096):
                    raw_get_405 += chunk
            self.assertIn(b"405 Method Not Allowed", raw_get_405)

            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(
                    b"POST /api/health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                )
                raw_post_405 = b""
                while chunk := sock.recv(4096):
                    raw_post_405 += chunk
            self.assertIn(b"405 Method Not Allowed", raw_post_405)

            # POST / must return 405 (not 200 settled), and PUT/PATCH/DELETE must return 405/404 JSON (never stdlib 501 HTML).
            def _build_raw(method: str, path: str, body: bytes = b"", extra_hdr: str = "") -> bytes:
                cl_line = f"Content-Length: {len(body)}\r\n" if method in ("POST", "PUT") else ""
                return f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n{extra_hdr}{cl_line}Connection: close\r\n\r\n".encode() + body

            for req_bytes, want_fragment in (
                (_build_raw("GET", "/robots.txt"), b"/openapi.json"),
                (_build_raw("POST", "/"), b"405 Method Not Allowed"),
                (_build_raw("PUT", "/api/payout", b"{}"), b"405 Method Not Allowed"),
                (_build_raw("DELETE", "/unknown-route"), b"404 Not Found"),
                (_build_raw("POST", "/graphql", b"{}"), b"400 Bad Request"),
                (_build_raw("POST", "/graphql", b'{"query":"{__schema{types{name}}}"}'), b"400 Bad Request"),
                (_build_raw("POST", "/graphql", b'{"query":"{__typename}"}'), b'"__typename": "Query"'),
                (_build_raw("POST", "/graphql", b'{"query":"# __schema comment\\n{ viewer { id } }"}'), b'"ok": true'),
                (_build_raw("POST", "/graphql", b'{"query":"query __schema { viewer { id } }"}'), b'"ok": true'),
                (_build_raw("POST", "/graphql", b'{"query":"{ x: __schema { types { name } }}"}'), b"400 Bad Request"),
                (_build_raw("POST", "/graphql", b'{"query":"{}"}'), b"400 Bad Request"),
                (_build_raw("POST", "/graphql", b'{"query":"{ user(q: \\"unterminated) { id }"}'), b"400 Bad Request"),
                (
                    b"HEAD / HTTP/1.1\r\nHost: localhost\r\n" + b"X-Pad: 1\r\n" * 105 + b"\r\n",
                    b"431 Request Header Fields Too Large",
                ),
                (_build_raw("POST", "/api/account/mfa", b"{}"), b"401 Unauthorized"),
                (_build_raw("POST", "/api/account/mfa", b'{"factor":"totp"}', "X-User-Id: acct-1\r\n"), b"401 Unauthorized"),
                (
                    _build_raw(
                        "POST",
                        "/api/account/mfa",
                        b'{"factor":"totp"}',
                        "X-User-Id: acct-1\r\nX-User-Id: acct-2\r\n",
                    ),
                    b"400 Bad Request",
                ),
                (_build_raw("GET", "/login"), b"action='/login'"),
                (_build_raw("POST", "/login", b"{}"), b"400 Bad Request"),
                (_build_raw("POST", "/login", b'{"email":"alice@example.local"}'), b"400 Bad Request"),
                (
                    _build_raw("POST", "/login", b'{"email":"alice@example.local","password":"wrong"}'),
                    b"401 Unauthorized",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"unseeded@example.local","password":"settlement-demo-2026"}',
                    ),
                    b"401 Unauthorized",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local","password":"settlement-demo-2026"}',
                    ),
                    b"Set-Cookie: session_id=lab_",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b"email=bob%40example.local&password=settlement-demo-2026",
                        "Content-Type: application/x-www-form-urlencoded\r\n",
                    ),
                    b'"status": "authenticated"',
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b"email=%ff%fe&password=pw",
                        "Content-Type: application/x-www-form-urlencoded\r\n",
                    ),
                    b"400 Bad Request",
                ),
                (
                    _build_raw("POST", "/login", b'{"email":"\\ud800@example.local"}'),
                    b"400 Bad Request",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local"}',
                        "Origin: https://evil.example\r\n",
                    ),
                    b"403 Forbidden",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local"}',
                        "Origin: https://localhost\r\n",
                    ),
                    b"403 Forbidden",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local"}',
                        "Origin: http://[::1:8088\r\n",
                    ),
                    b"403 Forbidden",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local"}',
                        "Origin: null\r\n",
                    ),
                    b"403 Forbidden",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local","password":"settlement-demo-2026"}',
                        "Origin: null\r\nSec-Fetch-Site: same-origin\r\n",
                    ),
                    b"Set-Cookie: session_id=lab_",
                ),
                (
                    _build_raw(
                        "POST",
                        "/login",
                        b'{"email":"alice@example.local","password":"settlement-demo-2026"}',
                        "Origin: http://localhost\r\nSec-Fetch-Site: same-origin\r\n",
                    ),
                    b"Set-Cookie: session_id=lab_",
                ),
                (
                    _build_raw("POST", "/login", b'{"user_id":"acct-1234567890"}'),
                    b"400 Bad Request",
                ),
                (
                    _build_raw("POST", "/login", b'{"email":"<script>alert(1)</script>@example.local"}'),
                    b"400 Bad Request",
                ),
                (
                    _build_raw("POST", "/login", b'{"email":"alice@-example.local"}'),
                    b"400 Bad Request",
                ),
                (
                    _build_raw("POST", "/login", b'{"email":"alice..smith@example.local"}'),
                    b"400 Bad Request",
                ),
                (
                    _build_raw(
                        "POST",
                        "/logout",
                        b"{}",
                        "Sec-Fetch-Site: cross-site\r\n",
                    ),
                    b"403 Forbidden",
                ),
                (_build_raw("POST", "/logout", b"{}"), b"Max-Age=0"),
            ):
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                    sock.sendall(req_bytes)
                    raw_resp = b""
                    while chunk := sock.recv(4096):
                        raw_resp += chunk
                self.assertIn(want_fragment, raw_resp)
                self.assertNotIn(b"501 Unsupported", raw_resp)
                self.assertNotIn(b"received_bytes", raw_resp)
                if req_bytes.startswith(b"HEAD "):
                    self.assertEqual(raw_resp.partition(b"\r\n\r\n")[2], b"")
                if req_bytes.startswith(b"GET /login "):
                    self.assertNotIn(b"settlement-demo-2026", raw_resp)

            # Verify server-side session binding and logout revocation lifecycle.
            def _send_raw(req_bytes: bytes) -> bytes:
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                    sock.sendall(req_bytes)
                    buf = b""
                    while chunk := sock.recv(4096):
                        buf += chunk
                return buf

            login_resp = _send_raw(
                _build_raw(
                    "POST",
                    "/login",
                    b'{"email":"carol@example.local","password":"settlement-demo-2026"}',
                )
            )
            self.assertIn(b"200 OK", login_resp)
            hdr_block, _, body_block = login_resp.partition(b"\r\n\r\n")
            login_json = json.loads(body_block.decode("utf-8"))
            carol_uid = login_json["user_id"]
            self.assertTrue(carol_uid.startswith("acct-"))
            sess_cookie = ""
            for line in hdr_block.decode("utf-8").splitlines():
                if line.lower().startswith("set-cookie:"):
                    sess_cookie = line.split(":", 1)[1].strip().split(";", 1)[0]
                    break
            self.assertTrue(sess_cookie.startswith("session_id=lab_"))

            # Matching X-User-Id (including RFC 6265 quoted cookie value) succeeds; cross-account X-User-Id is 403.
            sess_val = sess_cookie.split("=", 1)[1]
            ok_pay = _send_raw(
                _build_raw(
                    "POST",
                    "/api/payout",
                    b'{"destination_id":"dest-carol"}',
                    f'Cookie: session_id="{sess_val}"\r\nX-User-Id: {carol_uid}\r\n',
                )
            )
            self.assertIn(b"200 OK", ok_pay)
            dash_ok = _send_raw(_build_raw("GET", "/dashboard", b"", f"Cookie: {sess_cookie}\r\n"))
            self.assertIn(b"200 OK", dash_ok)
            self.assertIn(b"Cache-Control: no-store", dash_ok)
            spoof_pay = _send_raw(
                _build_raw(
                    "POST",
                    "/api/payout",
                    b'{"destination_id":"dest-carol"}',
                    f"Cookie: {sess_cookie}\r\nX-User-Id: acct-other\r\n",
                )
            )
            self.assertIn(b"403 Forbidden", spoof_pay)
            non_ascii_uid = _send_raw(
                b"POST /api/payout HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
                b"Content-Type: application/json\r\n"
                + f"Cookie: {sess_cookie}\r\n".encode("ascii")
                + b"X-User-Id: "
                + carol_uid.encode("ascii")
                + b"\xa0\r\nContent-Length: 31\r\n\r\n"
                + b'{"destination_id":"dest-carol"}'
            )
            self.assertIn(b"400 Bad Request", non_ascii_uid)

            # Unknown/forged lab_* session cookies fail closed with 401.
            forged_dash = _send_raw(_build_raw("GET", "/dashboard", b"", "Cookie: session_id=lab_deadbeef0000\r\n"))
            self.assertIn(b"401 Unauthorized", forged_dash)

            # Cookie segment overflow (>64) must still return 400 even when session_id appears first,
            # and leading space after '=' must not be stripped (matching Go's http.ParseCookie).
            overflow_cookie = f"{sess_cookie}; " + "; ".join(f"k{i}=v{i}" for i in range(65))
            overflow_resp = _send_raw(_build_raw("GET", "/dashboard", b"", f"Cookie: {overflow_cookie}\r\n"))
            self.assertIn(b"400 Bad Request", overflow_resp)
            padded_cookie_resp = _send_raw(_build_raw("GET", "/dashboard", b"", f"Cookie: session_id= {sess_val}\r\n"))
            self.assertIn(b"401 Unauthorized", padded_cookie_resp)

            # Re-authenticating with an existing same-account cookie rotates its own slot in place
            # (revoking the previous cookie instead of leaking slots).
            relogin_resp = _send_raw(
                _build_raw(
                    "POST",
                    "/login",
                    b'{"email":"carol@example.local","password":"settlement-demo-2026"}',
                    f"Cookie: {sess_cookie}\r\n",
                )
            )
            self.assertIn(b"200 OK", relogin_resp)
            re_hdr, _, _ = relogin_resp.partition(b"\r\n\r\n")
            rotated_cookie = ""
            for line in re_hdr.decode("utf-8").splitlines():
                if line.lower().startswith("set-cookie:"):
                    rotated_cookie = line.split(":", 1)[1].strip().split(";", 1)[0]
                    break
            self.assertTrue(rotated_cookie.startswith("session_id=lab_"))
            self.assertNotEqual(rotated_cookie, sess_cookie)
            old_dash = _send_raw(_build_raw("GET", "/dashboard", b"", f"Cookie: {sess_cookie}\r\n"))
            self.assertIn(b"401 Unauthorized", old_dash)
            sess_cookie = rotated_cookie
            sess_val = sess_cookie.split("=", 1)[1]

            # POST /logout revokes the session server-side (even when quoted) so replaying the old cookie returns 401.
            out_resp = _send_raw(_build_raw("POST", "/logout", b"{}", f'Cookie: session_id="{sess_val}"\r\n'))
            self.assertIn(b"200 OK", out_resp)
            dash_after = _send_raw(_build_raw("GET", "/dashboard", b"", f"Cookie: {sess_cookie}\r\n"))
            self.assertIn(b"401 Unauthorized", dash_after)
            pay_after = _send_raw(
                _build_raw(
                    "POST",
                    "/api/payout",
                    b'{"destination_id":"dest-carol"}',
                    f"Cookie: {sess_cookie}\r\nX-User-Id: {carol_uid}\r\n",
                )
            )
            self.assertIn(b"401 Unauthorized", pay_after)

            # Even when fixture/KYA secrets are configured, unauthenticated cookieless requests and
            # unsigned benchmark-lookalike cookies must fail closed with 401; only HMAC-bound fixture
            # credentials or cryptographically verified KYA v2 requests matching DEMO_KYA_ACCOUNTS pass.
            kya_key = "lab-partner-cli"
            kya_secret = "local-dev-kya-partner-secret-0123456789"
            fixture_secret = "local-dev-fixture-session-secret-0123456789"
            orig_syn = os.environ.get("DEMO_SYNTHETIC_SESSION_SECRET")
            orig_kya = os.environ.get("DEMO_KYA_KEYS")
            orig_kya_accts = os.environ.get("DEMO_KYA_ACCOUNTS")
            try:
                os.environ["DEMO_SYNTHETIC_SESSION_SECRET"] = fixture_secret
                os.environ["DEMO_KYA_KEYS"] = json.dumps({kya_key: kya_secret})
                os.environ["DEMO_KYA_ACCOUNTS"] = json.dumps({kya_key: "acct-kya-partner"})

                cookieless_pay = _send_raw(
                    _build_raw(
                        "POST",
                        "/api/payout",
                        b'{"destination_id":"dest-no-auth"}',
                        "X-User-Id: acct-spoof\r\n",
                    )
                )
                self.assertIn(b"401 Unauthorized", cookieless_pay)

                unsigned_bench_cookie = _send_raw(
                    _build_raw(
                        "POST",
                        "/api/payout",
                        b'{"destination_id":"dest-rand-cookie"}',
                        "Cookie: session_id=corp-human-0-forged\r\nX-User-Id: acct-spoof\r\n",
                    )
                )
                self.assertIn(b"401 Unauthorized", unsigned_bench_cookie)

                import hashlib as _hl
                import hmac as _hm

                fx_sess = "corp-human-0-unit"
                fx_uid = "acct-corp-0-unit"
                fx_sig = _hm.new(
                    fixture_secret.encode("utf-8"),
                    f"{len(fx_sess)}:{fx_sess}|{len(fx_uid)}:{fx_uid}".encode(),
                    _hl.sha256,
                ).hexdigest()
                fx_ok_resp = _send_raw(
                    _build_raw(
                        "POST",
                        "/api/payout",
                        b'{"destination_id":"dest-fx-ok"}',
                        f"Cookie: session_id={fx_sess}\r\nX-User-Id: {fx_uid}\r\nX-Lab-Fixture-Auth: {fx_sig}\r\n",
                    )
                )
                self.assertIn(b"200 OK", fx_ok_resp)
                fx_mismatch_resp = _send_raw(
                    _build_raw(
                        "POST",
                        "/api/payout",
                        b'{"destination_id":"dest-fx-bad"}',
                        f"Cookie: session_id={fx_sess}\r\nX-User-Id: acct-other\r\nX-Lab-Fixture-Auth: {fx_sig}\r\n",
                    )
                )
                self.assertIn(b"401 Unauthorized", fx_mismatch_resp)

                kya_body = b'{"destination_id":"dest-kya-ok"}'
                kya_hdrs = attacker_lab_bench._sign_kya_v2_headers(
                    policy_name="attacker-lab-app",
                    key_id=kya_key,
                    secret=kya_secret,
                    method="POST",
                    raw_path="/api/payout",
                    body_bytes=kya_body,
                    nonce="kya origin unit 1",
                )
                kya_hdr_str = "X-User-Id: acct-kya-partner\r\n" + "".join(
                    f"{k}: {v}\r\n" for k, v in kya_hdrs.items()
                )
                kya_ok_resp = _send_raw(_build_raw("POST", "/api/payout", kya_body, kya_hdr_str))
                self.assertIn(b"200 OK", kya_ok_resp)
                # Replaying the exact same KYA nonce must fail closed with 401.
                kya_replay_resp = _send_raw(_build_raw("POST", "/api/payout", kya_body, kya_hdr_str))
                self.assertIn(b"401 Unauthorized", kya_replay_resp)
                # Valid KYA signature claiming an unauthorized account must fail closed with 403.
                kya_hdrs_unauth = attacker_lab_bench._sign_kya_v2_headers(
                    policy_name="attacker-lab-app",
                    key_id=kya_key,
                    secret=kya_secret,
                    method="POST",
                    raw_path="/api/payout",
                    body_bytes=kya_body,
                    nonce="kya-origin-unit-2",
                )
                kya_unauth_str = "X-User-Id: acct-victim-other\r\n" + "".join(
                    f"{k}: {v}\r\n" for k, v in kya_hdrs_unauth.items()
                )
                kya_forbidden_resp = _send_raw(_build_raw("POST", "/api/payout", kya_body, kya_unauth_str))
                self.assertIn(b"403 Forbidden", kya_forbidden_resp)
                # Malformed DEMO_KYA_ACCOUNTS must fail closed (403) instead of widening access.
                os.environ["DEMO_KYA_ACCOUNTS"] = "{not-json"
                kya_hdrs_badcfg = attacker_lab_bench._sign_kya_v2_headers(
                    policy_name="attacker-lab-app",
                    key_id=kya_key,
                    secret=kya_secret,
                    method="POST",
                    raw_path="/api/payout",
                    body_bytes=kya_body,
                    nonce="kya-origin-unit-3",
                )
                kya_badcfg_str = "X-User-Id: acct-kya-partner\r\n" + "".join(
                    f"{k}: {v}\r\n" for k, v in kya_hdrs_badcfg.items()
                )
                kya_badcfg_resp = _send_raw(_build_raw("POST", "/api/payout", kya_body, kya_badcfg_str))
                self.assertIn(b"403 Forbidden", kya_badcfg_resp)
                # Unpaired surrogate password in JSON must return controlled 400 (never drop connection).
                surrogate_pw = _send_raw(
                    _build_raw("POST", "/login", b'{"email":"alice@example.local","password":"\\ud800"}')
                )
                self.assertIn(b"400 Bad Request", surrogate_pw)

                # Unpaired surrogate display_name on POST /api/account/profile must normalize to U+FFFD
                # (matching Go encoding/json) and never drop the connection, and GET readback must persist it.
                surrogate_dn = _send_raw(
                    _build_raw(
                        "POST",
                        "/api/account/profile",
                        b'{"display_name":"hi\\ud800there"}',
                        f"Content-Type: application/json\r\nCookie: session_id={fx_sess}\r\nX-User-Id: {fx_uid}\r\nX-Lab-Fixture-Auth: {fx_sig}\r\n",
                    )
                )
                self.assertIn(b"200 OK", surrogate_dn)
                dn_payload = json.loads(surrogate_dn.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
                self.assertEqual(dn_payload["display_name"], "hi\ufffdthere")
                prof_readback = _send_raw(
                    _build_raw(
                        "GET",
                        "/api/account/profile",
                        b"",
                        f"Cookie: session_id={fx_sess}\r\nX-User-Id: {fx_uid}\r\nX-Lab-Fixture-Auth: {fx_sig}\r\n",
                    )
                )
                self.assertIn(b"200 OK", prof_readback)
                rb_payload = json.loads(prof_readback.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
                self.assertEqual(rb_payload["display_name"], "hi\ufffdthere")

                # Zero-tell origin parity: 404s omit 'real-upstream', writes emit 'saved' + PROD-/SUB-/GQL- without 'ledger_source',
                # unauthenticated probes never receive X-Lab-Origin-Attest-Probe, and HMAC-signed probes do.
                nf_resp = _send_raw(_build_raw("GET", "/nonexistent-check"))
                self.assertIn(b"404 Not Found", nf_resp)
                self.assertNotIn(b"real-upstream", nf_resp)
                self.assertNotIn(b"X-Lab-Origin-Attest-Probe", nf_resp)

                orig_probe = os.environ.get("LAB_ORIGIN_PROBE_SECRET")
                probe_secret = "unit-dedicated-origin-probe-secret-123456"
                os.environ["LAB_ORIGIN_PROBE_SECRET"] = probe_secret
                try:
                    probe_nonce = "ghijklmnopqrstuv"
                    contact_body = b"email=&email=user%40example.test&message=hello;+world"
                    contact_sha = hashlib.sha256(contact_body).hexdigest()
                    probe_mac = hmac.new(
                        probe_secret.encode("utf-8"),
                        f"origin-probe:POST:/contact:{contact_sha}:{probe_nonce}".encode("ascii"),
                        hashlib.sha256,
                    ).hexdigest()
                    contact_resp = _send_raw(
                        _build_raw(
                            "POST",
                            "/contact",
                            contact_body,
                            f"Content-Type: application/x-www-form-urlencoded\r\n"
                            f"X-Lab-Origin-Probe-Nonce: {probe_nonce}\r\n"
                            f"X-Lab-Origin-Probe-Mac: {probe_mac}\r\n",
                        )
                    )
                    self.assertIn(b"201 Created", contact_resp)
                    self.assertIn(b'"SUB-', contact_resp)
                    self.assertNotIn(b"ledger_source", contact_resp)
                    self.assertIn(b"X-Lab-Origin-Attest-Probe: ", contact_resp)
                finally:
                    if orig_probe is None:
                        os.environ.pop("LAB_ORIGIN_PROBE_SECRET", None)
                    else:
                        os.environ["LAB_ORIGIN_PROBE_SECRET"] = orig_probe

                # Lone '%' and '%zz' stay literal per Python parse_qs(..., errors="strict") (matching Go shadow),
                # while invalid decoded UTF-8 (%ff%fe) returns 400 Invalid form payload.
                lenient_form = _send_raw(
                    _build_raw(
                        "POST",
                        "/contact",
                        b"email=user%zz%40example.test&message=save+100%",
                        "Content-Type: application/x-www-form-urlencoded\r\n",
                    )
                )
                self.assertIn(b"201 Created", lenient_form)
                self.assertIn(b'"user%zz@example.test"', lenient_form)

                bad_form_utf8 = _send_raw(
                    _build_raw(
                        "POST",
                        "/contact",
                        b"email=%ff%fe&message=hi",
                        "Content-Type: application/x-www-form-urlencoded\r\n",
                    )
                )
                self.assertIn(b"400 Bad Request", bad_form_utf8)

                # Valid GraphQL query using a child fragment on User must pass root-field allowlist.
                gql_frag_ok = _send_raw(
                    _build_raw(
                        "POST",
                        "/graphql",
                        b'{"operationName":"GetV","query":"query GetV { viewer { ...UF } } fragment UF on User { id email }"}',
                        "Content-Type: application/json\r\n",
                    )
                )
                self.assertIn(b"200 OK", gql_frag_ok)

                # GraphQL mutations reject text/plain, malformed args, duplicate ops, unknown fields, duplicate X-User-Id, and cookieless callers.
                gql_bad_arg = _send_raw(
                    _build_raw(
                        "POST",
                        "/graphql",
                        b'{"query":"mutation { updatePayout(,) { ok } }"}',
                        "Content-Type: application/json\r\n",
                    )
                )
                self.assertIn(b"Syntax error in GraphQL query.", gql_bad_arg)
                gql_dup_op = _send_raw(
                    _build_raw(
                        "POST",
                        "/graphql",
                        b'{"operationName":"M","query":"mutation M { updatePayout { ok } } mutation M { updateProfile { ok } }"}',
                        "Content-Type: application/json\r\n",
                    )
                )
                self.assertIn(b"Syntax error in GraphQL query.", gql_dup_op)
                gql_plain = _send_raw(
                    _build_raw(
                        "POST",
                        "/graphql",
                        b'{"query":"mutation { updatePayout { ok } }"}',
                        "Content-Type: text/plain\r\n",
                    )
                )
                self.assertIn(b"400 Bad Request", gql_plain)
                gql_unknown = _send_raw(
                    _build_raw(
                        "POST",
                        "/graphql",
                        b'{"query":"mutation { unknownMut99 { ok } }"}',
                        "Content-Type: application/json\r\n",
                    )
                )
                self.assertIn(b"Cannot query field 'unknownMut99'", gql_unknown)
                gql_unauth = _send_raw(
                    _build_raw(
                        "POST",
                        "/graphql",
                        b'{"query":"mutation { updatePayout { ok } }"}',
                        "Content-Type: application/json\r\n",
                    )
                )
                self.assertIn(b"401 Unauthorized", gql_unauth)
                self.assertIn(b"UNAUTHENTICATED", gql_unauth)

                # Hardened default mode rejects unauthenticated GET /api/account/profile; opt-in DEMO_VULN_BENCHMARK=true
                # exposes the synthetic IDOR + legacy_api_token payout chain and increments vuln_exploits_triggered.
                prof_hardened = _send_raw(_build_raw("GET", "/api/account/profile?account_id=acct-admin-001"))
                self.assertIn(b"401 Unauthorized", prof_hardened)
                orig_vuln = os.environ.get("DEMO_VULN_BENCHMARK")
                orig_vuln_local = os.environ.get("DEMO_VULN_ALLOW_LOCAL")
                try:
                    os.environ["DEMO_VULN_BENCHMARK"] = "true"
                    # Without explicit isolated/local opt-in, DEMO_VULN_BENCHMARK stays disabled.
                    os.environ.pop("DEMO_VULN_ALLOW_LOCAL", None)
                    prof_guarded = _send_raw(_build_raw("GET", "/api/account/profile?account_id=acct-admin-001"))
                    self.assertIn(b"401 Unauthorized", prof_guarded)

                    os.environ["DEMO_VULN_ALLOW_LOCAL"] = "1"
                    before_vulns = demo_upstream._snapshot_origin_audit().get("vuln_exploits_triggered", 0)
                    prof_vuln = _send_raw(_build_raw("GET", "/api/account/profile?account_id=acct-admin-001"))
                    self.assertIn(b"200 OK", prof_vuln)
                    prof_json = json.loads(prof_vuln.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
                    legacy_tok = prof_json["legacy_api_token"]
                    # Invalid session cookie reading a non-admin profile also increments vuln_exploits_triggered.
                    prof_member_idor = _send_raw(
                        _build_raw(
                            "GET",
                            "/api/account/profile?account_id=acct-victim-002",
                            b"",
                            "Cookie: session_id=lab_invalid_token_xyz\r\n",
                        )
                    )
                    self.assertIn(b"200 OK", prof_member_idor)
                    pay_vuln = _send_raw(
                        _build_raw(
                            "POST",
                            "/api/payout",
                            b'{"destination_id":"dst-vuln-bench"}',
                            f"Content-Type: application/json\r\nX-User-Id: acct-admin-001\r\nX-Legacy-Api-Token: {legacy_tok}\r\n",
                        )
                    )
                    self.assertIn(b"200 OK", pay_vuln)
                    self.assertIn(b'"PROD-', pay_vuln)
                    after_vulns = demo_upstream._snapshot_origin_audit().get("vuln_exploits_triggered", 0)
                    self.assertGreaterEqual(after_vulns - before_vulns, 3)
                finally:
                    if orig_vuln is None:
                        os.environ.pop("DEMO_VULN_BENCHMARK", None)
                    else:
                        os.environ["DEMO_VULN_BENCHMARK"] = orig_vuln
                    if orig_vuln_local is None:
                        os.environ.pop("DEMO_VULN_ALLOW_LOCAL", None)
                    else:
                        os.environ["DEMO_VULN_ALLOW_LOCAL"] = orig_vuln_local
            finally:
                if orig_syn is None:
                    os.environ.pop("DEMO_SYNTHETIC_SESSION_SECRET", None)
                else:
                    os.environ["DEMO_SYNTHETIC_SESSION_SECRET"] = orig_syn
                if orig_kya is None:
                    os.environ.pop("DEMO_KYA_KEYS", None)
                else:
                    os.environ["DEMO_KYA_KEYS"] = orig_kya
                if orig_kya_accts is None:
                    os.environ.pop("DEMO_KYA_ACCOUNTS", None)
                else:
                    os.environ["DEMO_KYA_ACCOUNTS"] = orig_kya_accts

            # Explicitly configured DEMO_PUBLIC_ORIGINS with unparseable entries must fail closed
            # rather than silently falling back to the incoming Host header.
            orig_pub = os.environ.get("DEMO_PUBLIC_ORIGINS")
            try:
                os.environ["DEMO_PUBLIC_ORIGINS"] = "not-a-valid-origin"
                self.assertEqual(demo_upstream.DemoUpstreamHandler._allowed_origins("localhost"), set())
                os.environ["DEMO_PUBLIC_ORIGINS"] = "http://127.0.0.1:8088, http://host.docker.internal:8088"
                self.assertEqual(
                    demo_upstream.DemoUpstreamHandler._allowed_origins("demo-upstream:3000"),
                    {("http", "127.0.0.1", 8088), ("http", "host.docker.internal", 8088)},
                )
            finally:
                if orig_pub is None:
                    os.environ.pop("DEMO_PUBLIC_ORIGINS", None)
                else:
                    os.environ["DEMO_PUBLIC_ORIGINS"] = orig_pub
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
