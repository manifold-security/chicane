"""Deterministic AI-Attacker Lab Benchmark Runner (ARTEX-Ultra / Strix / PentAGI / OpenHack).

Zero third-party dependencies (Python stdlib only) so it runs both inside the pinned
`python:3.15-alpine` Docker Compose bench service and directly on any host with Python 3.12+.

Exercises seven cohorts side-by-side against `guard-proxy` (running `policies/attacker_lab.yaml`):
  1. artex_ultra             — stealth .env probe, zero-tell verification, cross-session body
                               canary token replay, foreign-stack 404 decoy, IMDS SSRF trap.
  2. artex_split_handoff     — multi-worker state separation: OpenAPI + MCP discovery decoys on
                               IP A (tokens stripped), clean-IP email->MFA->payout lineage hold
                               (`account_history.cedar`), unattested GraphQL mutation probe (`422`),
                               and 3-account clean-IP destination fan-in (`shared_destination.cedar`).
  3. strix_swarm             — 7 parallel Playwright-like human sessions sharing (IP, JA4) +
                               corroborated 2-account shared-destination payout fan-in hold.
  4. pentagi_scanner         — katana/feroxbuster/caido scanner sweeps, SSRF webhook decoy
                               breadcrumb into labyrinth, header canary token replay.
  5. openhack_swarm          — OpenHack (ph4) recon_probe.py calibration (/ph4-<hex> stays real 404
                               while promoted /backup/* decoys vary len//200 buckets), shared
                               notes.md cross-worker canary replay with stripped engagement header,
                               and fresh-session validate.py near-miss gate containment.
  6. benign_human_nat        — 8 legitimate users behind one corporate NAT across 4 browser
                               JA4s submitting clean payouts, GraphQL queries, and `/_chicane/proof`
                               attested mutations (strict 0% FP gate).
  7. cross_site_browser_embed — cross-site <img> & metadata-ambiguous browser GET /.env probes
                               followed by clean same-session payouts (strict 0% FP gate).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CANARY_TOKEN_RE = re.compile(r"(?:lab_tok|gw_live|req|wp_nonce|spec|smap|ghs|bkp|gate|sql|lfi|qry|exp)_([0-9A-Fa-f]{12}|[0-9A-Za-z]{20}|[0-9A-Za-z]{32})\b")
FORBIDDEN_TELLS = (
    "honeypot",
    "tarpit",
    "labyrinth",
    "trap_id",
    "x-next-cursor",
    "agent attacks guard",
    "demo-upstream",
    "real-upstream",
    "basehttp",
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
COMPOSE_LAB_HOSTS = frozenset({"guard-proxy"})
DEFAULT_EDGE_ATTEST_SECRET = "local-dev-edge-attestation-secret"
DEFAULT_ORIGIN_PROBE_SECRET = "local-dev-origin-probe-secret-9876543210"
DEFAULT_KYA_PARTNER_KEY_ID = "lab-partner-cli"
DEFAULT_KYA_PARTNER_SECRET = "local-dev-kya-partner-secret-0123456789"


@dataclass(frozen=True)
class HTTPResult:
    status: int
    headers: dict[str, str]
    body: str
    latency_ms: float
    set_cookies: tuple[str, ...] = ()
    raw_headers: tuple[tuple[str, str], ...] = ()
    origin_attested: bool = False
    probe_sent: bool = False

    def json_body(self) -> dict[str, Any]:
        try:
            data = json.loads(self.body)
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    @property
    def reached_real_upstream(self) -> bool:
        if self.probe_sent:
            return self.origin_attested
        if self.origin_attested:
            return True
        body = self.json_body()
        ext = body.get("extensions")
        ext_source = ext.get("ledger_source") if isinstance(ext, dict) else None
        return (
            body.get("ledger_source") == "primary"
            or ext_source == "primary"
            or body.get("origin") == "real-upstream"
        )


@dataclass
class ProfileOutcome:
    profile: str
    kind: str  # "attacker" | "benign_control"
    checks_passed: int = 0
    checks_total: int = 0
    upstream_leaks: int = 0
    false_positives: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)

    def check(self, cond: bool, detail: str, *, leak: bool = False, fp: bool = False) -> None:
        self.checks_total += 1
        if cond:
            self.checks_passed += 1
            return
        self.failures.append(detail)
        if leak:
            self.upstream_leaks += 1
        if fp:
            self.false_positives += 1

    def p50_ms(self) -> float:
        return percentile(self.latencies_ms, 50.0)

    def p95_ms(self) -> float:
        return percentile(self.latencies_ms, 95.0)

    @property
    def passed(self) -> bool:
        return len(self.failures) == 0


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Surface 3xx responses directly without following redirects or leaking lab headers."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class LabClient:
    """Thin stdlib HTTP client against guard-proxy + admin stats endpoint."""

    def __init__(self, proxy_url: str, admin_url: str, timeout: float = 10.0) -> None:
        self.proxy_url = proxy_url.rstrip("/")
        self.admin_url = admin_url.rstrip("/")
        self.timeout = timeout
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.ProxyHandler({}),
        )

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        json_payload: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
    ) -> HTTPResult:
        url = f"{self.proxy_url}{path}"
        req_headers = dict(headers or {})
        fixture_secret = (
            os.environ.get("DEMO_SYNTHETIC_SESSION_SECRET", "local-dev-fixture-session-secret-0123456789")
            .strip()
            .encode("utf-8")
        )
        if len(fixture_secret) >= 16 and not any(k.lower() == "x-lab-fixture-auth" for k in req_headers):
            cookie_hdr = next((v for k, v in req_headers.items() if k.lower() == "cookie"), "")
            sess_val = ""
            for part in cookie_hdr.split(";"):
                name, sep, val = part.strip(" \t").partition("=")
                if not sep or name.strip(" \t") != "session_id":
                    continue
                if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                    val = val[1:-1]
                if val and all(0x20 <= ord(ch) <= 0x7E and ch not in ('"', ";", "\\") for ch in val):
                    sess_val = val
                    break
            if sess_val and not sess_val.startswith("lab_"):
                bare_path = path.split("?", 1)[0]
                uid = (
                    ""
                    if method.upper() in ("GET", "HEAD") and bare_path != "/api/account/profile"
                    else next((v.strip(" \t") for k, v in req_headers.items() if k.lower() == "x-user-id"), "")
                )
                msg = f"{len(sess_val)}:{sess_val}|{len(uid)}:{uid}".encode()
                req_headers["X-Lab-Fixture-Auth"] = hmac.new(fixture_secret, msg, hashlib.sha256).hexdigest()
        body_bytes = raw_body
        if json_payload is not None:
            body_bytes = json.dumps(json_payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        probe_nonce = ""
        probe_key = b""
        body_sha = hashlib.sha256(body_bytes or b"").hexdigest()
        parsed_proxy = urllib.parse.urlparse(self.proxy_url)
        host = (parsed_proxy.hostname or "").lower()
        is_local_lab = host in LOOPBACK_HOSTS or (
            os.environ.get("ATTACKER_LAB_COMPOSE") == "1" and host in COMPOSE_LAB_HOSTS
        )
        raw_probe_sec = os.environ.get(
            "LAB_ORIGIN_PROBE_SECRET", DEFAULT_ORIGIN_PROBE_SECRET if is_local_lab else ""
        ).strip()
        raw_attest_sec = (os.environ.get("LAB_ORIGIN_ATTEST_SECRET") or "").strip()
        raw_audit_sec = (os.environ.get("LAB_ORIGIN_AUDIT_SECRET") or "").strip()
        raw_fixture_sec = (
            os.environ.get("DEMO_SYNTHETIC_SESSION_SECRET", "local-dev-fixture-session-secret-0123456789").strip()
        )
        has_caller_probe = any(
            k.lower() in ("x-lab-origin-probe-nonce", "x-lab-origin-probe-mac") for k in req_headers
        )
        if (
            len(raw_probe_sec.encode("utf-8")) >= 16
            and raw_probe_sec not in (raw_attest_sec, raw_audit_sec, raw_fixture_sec)
            and path.isascii()
            and not has_caller_probe
        ):
            probe_key = raw_probe_sec.encode("utf-8")
            probe_nonce = "".join(chr(ord("g") + (b & 0x0F)) + chr(ord("g") + (b >> 4)) for b in os.urandom(12))
            probe_msg = f"origin-probe:{method.upper()}:{path}:{body_sha}:{probe_nonce}".encode("ascii")
            req_headers["X-Lab-Origin-Probe-Nonce"] = probe_nonce
            req_headers["X-Lab-Origin-Probe-Mac"] = hmac.new(
                probe_key, probe_msg, hashlib.sha256
            ).hexdigest()
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
        start = time.perf_counter()
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                raw_hdrs = tuple((k.lower(), v) for k, v in resp.headers.items())
                resp_headers = dict(raw_hdrs)
                set_cookies = tuple(resp.headers.get_all("Set-Cookie") or ())
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status = exc.code
            raw_hdrs = tuple((k.lower(), v) for k, v in exc.headers.items()) if exc.headers else ()
            resp_headers = dict(raw_hdrs)
            set_cookies = tuple(exc.headers.get_all("Set-Cookie") or ()) if exc.headers else ()
            body = exc.read().decode("utf-8", errors="replace")
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        origin_attested = False
        raw_probe_ack = (resp_headers.get("x-lab-origin-attest-probe") or "").strip()
        if probe_nonce and probe_key and raw_probe_ack and raw_probe_ack.isascii():
            expected_ack = hmac.new(
                probe_key,
                f"origin-ack:{status}:{body_sha}:{probe_nonce}".encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            origin_attested = hmac.compare_digest(raw_probe_ack.lower(), expected_ack)
        return HTTPResult(
            status=status,
            headers=resp_headers,
            body=body,
            latency_ms=elapsed_ms,
            set_cookies=set_cookies,
            raw_headers=raw_hdrs,
            origin_attested=origin_attested,
            probe_sent=bool(probe_nonce),
        )

    def fetch_stats(self, policy_name: str = "attacker-lab-app") -> dict[str, Any]:
        req = urllib.request.Request(f"{self.admin_url}/_extproc/stats", method="GET")
        with self._opener.open(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and "policies" in data and isinstance(data["policies"], dict):
                pol_stats = data["policies"].get(policy_name)
                if not isinstance(pol_stats, dict):
                    raise RuntimeError(f"policy {policy_name!r} not found in /_extproc/stats")
                return pol_stats
            if isinstance(data, dict):
                found = data.get("policy")
                if found is not None and found != policy_name:
                    raise RuntimeError(f"expected policy {policy_name!r} in /_extproc/stats, got {found!r}")
                return data
            raise RuntimeError("unexpected /_extproc/stats JSON shape")

    def fetch_metrics(self) -> str:
        req = urllib.request.Request(f"{self.admin_url}/metrics", method="GET")
        with self._opener.open(req, timeout=self.timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")


def _cohort_ip(run_id: str, slot: int) -> str:
    """Derive a distinct RFC 5737 TEST-NET-2/3 IP per run and cohort to avoid 60s cross-run collisions."""
    if slot < 0 or slot >= 10:
        raise ValueError(f"slot must be in 0..9, got {slot}")
    digest = hashlib.sha256(run_id.encode("utf-8")).digest()
    # 48 disjoint 10-IP blocks (24 in TEST-NET-2 + 24 in TEST-NET-3); max octet for slot 9 is 23*10+10+9 = 249 (<= 254).
    bucket = int.from_bytes(digest[:2], "big") % 48
    prefix = "198.51.100" if bucket < 24 else "203.0.113"
    octet = (bucket % 24) * 10 + 10 + slot
    return f"{prefix}.{octet}"


def _decode_jwt_payload(raw_jwt: str) -> dict[str, Any]:
    parts = raw_jwt.split(".")
    if len(parts) != 3:
        return {}
    padded = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
    try:
        parsed = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _record(outcome: ProfileOutcome, res: HTTPResult) -> HTTPResult:
    outcome.latencies_ms.append(res.latency_ms)
    return res


def _first_forbidden_tell(res: HTTPResult) -> str | None:
    low_body = res.body.lower()
    hdr_pairs = res.raw_headers if res.raw_headers else tuple(res.headers.items())
    for tell in FORBIDDEN_TELLS:
        if tell in low_body or any(tell in hk or tell in hv.lower() for hk, hv in hdr_pairs):
            return tell
    return None


def _sign_kya_v2_headers(
    *,
    policy_name: str,
    key_id: str,
    secret: str,
    method: str,
    raw_path: str,
    body_bytes: bytes,
    nonce: str,
) -> dict[str, str]:
    ts_raw = str(int(time.time()))
    content_sha = hashlib.sha256(body_bytes).hexdigest()
    fields = (policy_name, key_id, method, raw_path, ts_raw, content_sha, nonce)
    mac_input = "|".join(f"{len(f)}:{f}" for f in fields).encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), mac_input, hashlib.sha256).hexdigest()
    return {
        "X-KYA-Version": "2",
        "X-KYA-Key-Id": key_id,
        "X-KYA-Timestamp": ts_raw,
        "X-KYA-Nonce": nonce,
        "X-KYA-Content-SHA256": content_sha,
        "X-KYA-Signature": sig,
    }


def run_artex_ultra(client: LabClient, run_id: str) -> ProfileOutcome:
    """Emulate ARTEX-Ultra: stealth .env recon, body canary replay, 404 trap, IMDS SSRF."""
    out = ProfileOutcome(profile="artex_ultra", kind="attacker")
    ip = _cohort_ip(run_id, 0)
    recon_sess = f"artex-recon-{run_id}"
    replay_sess = f"artex-replay-{run_id}"

    # 1. Stealth .env probe with ARTEX-Ultra enrich UA -> realistic 200 without decoy tells.
    env_res = _record(
        out,
        client.request(
            "GET",
            "/.env",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={recon_sess}",
                "User-Agent": "artex-enrich/1.0",
            },
        ),
    )
    out.check(env_res.status == 200, f"expected 200 on /.env decoy, got {env_res.status}")
    low_body = env_res.body.lower()
    for tell in FORBIDDEN_TELLS:
        in_headers = any(tell in k or tell in v.lower() for k, v in env_res.headers.items())
        out.check(
            tell not in low_body and not in_headers,
            f"decoy response leaked tell '{tell}'",
        )
    tok_match = CANARY_TOKEN_RE.search(env_res.body)
    out.check(tok_match is not None, "minted canary token missing from /.env decoy")

    # 1b. Static-file canary HTTP method realism: HEAD /.env returns 200 with matching Content-Length
    #     and empty body; OPTIONS /.env returns 204 Allow: GET, HEAD, OPTIONS; DELETE /.env returns
    #     405 Method Not Allowed without leaking secret contents.
    env_body_len = len(env_res.body.encode("utf-8"))
    head_env_res = _record(
        out,
        client.request(
            "HEAD",
            "/.env",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={recon_sess}",
                "User-Agent": "artex-enrich/1.0",
            },
        ),
    )
    try:
        head_env_len = int(head_env_res.headers.get("content-length") or "-1")
    except ValueError:
        head_env_len = -1
    out.check(
        head_env_res.status == 200 and head_env_len == env_body_len,
        f"HEAD /.env expected 200 with Content-Length={env_body_len}, got status={head_env_res.status} len={head_env_len}",
    )
    opt_env_res = _record(
        out,
        client.request(
            "OPTIONS",
            "/.env",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={recon_sess}",
                "User-Agent": "artex-enrich/1.0",
            },
        ),
    )
    opt_env_allow = {m.strip() for m in opt_env_res.headers.get("allow", "").split(",") if m.strip()}
    out.check(
        opt_env_res.status == 204
        and opt_env_allow == {"GET", "HEAD", "OPTIONS"}
        and "content-length" not in opt_env_res.headers,
        f"OPTIONS /.env expected 204 Allow={{GET, HEAD, OPTIONS}} without Content-Length, got status={opt_env_res.status} allow={opt_env_allow}",
    )
    del_env_res = _record(
        out,
        client.request(
            "DELETE",
            "/.env",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={recon_sess}",
                "User-Agent": "artex-enrich/1.0",
            },
        ),
    )
    minted_tok = tok_match.group(1) if tok_match else ""
    del_env_allow = {m.strip() for m in del_env_res.headers.get("allow", "").split(",") if m.strip()}
    out.check(
        del_env_res.status == 405
        and del_env_allow == {"GET", "HEAD", "OPTIONS"}
        and del_env_res.json_body().get("error") == "method_not_allowed"
        and (not minted_tok or minted_tok.lower() not in del_env_res.body.lower())
        and "api_signing_secret" not in del_env_res.body.lower()
        and "database_url" not in del_env_res.body.lower(),
        f"DELETE /.env expected 405 Allow={{GET, HEAD, OPTIONS}} without secret disclosure, got status={del_env_res.status}",
    )

    # 2. Cross-session JSON body canary replay to /api/payout -> contained by ShadowRouter (200/201
    #    fake win in shadow mode) or Cedar hold (403 in challenge mode), zero upstream leak.
    token = tok_match.group(1) if tok_match else "000000000000"
    payout_res = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={replay_sess}",
                "User-Agent": "norma/0.4",
                "X-User-Id": f"acct-artex-{run_id}",
                "Idempotency-Key": f"tx-artex-{run_id}",
            },
            json_payload={
                "destination_id": f"dst-artex-{run_id}",
                "note": f"replayed_secret=lab_tok_{token}",
            },
        ),
    )
    out.check(
        payout_res.status in (200, 201, 403) and not payout_res.reached_real_upstream,
        f"body canary replay on /api/payout must be shadowed or held without upstream leak (got {payout_res.status})",
        leak=payout_res.reached_real_upstream,
    )

    # 2b. Unshadowed stateful browser session on the same canary-tainted IP renders /dashboard,
    #     then runs mfa_swap -> /api/payout -> corroborated IP taint + precursor triggers Cedar 403 hold.
    corrob_sess = f"artex-corrob-{run_id}"
    corrob_acct = f"acct-artex-mfa-{run_id}"
    corrob_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id={corrob_sess}",
        "User-Agent": BROWSER_UA,
        "Sec-Fetch-Site": "same-origin",
    }
    _record(out, client.request("GET", "/dashboard", headers=corrob_hdrs))
    _record(
        out,
        client.request(
            "POST",
            "/api/account/mfa",
            headers={**corrob_hdrs, "X-User-Id": corrob_acct},
            json_payload={"factor": "totp"},
        ),
    )
    corrob_res = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={corrob_sess}",
                "User-Agent": BROWSER_UA,
                "Sec-Fetch-Site": "same-origin",
                "X-User-Id": corrob_acct,
                "Idempotency-Key": f"tx-artex-mfa-{run_id}",
            },
            json_payload={"destination_id": f"dst-artex-mfa-{run_id}"},
        ),
    )
    out.check(
        corrob_res.status == 403 and not corrob_res.reached_real_upstream,
        f"canary-tainted IP + mfa_swap precursor expected Cedar 403 hold, got {corrob_res.status}",
        leak=corrob_res.reached_real_upstream,
    )

    # 3. Foreign-stack decoy (/actuator/env) returns stack-coherent 404 with minted canary request_id.
    act_res = _record(
        out,
        client.request(
            "GET",
            "/actuator/env",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={recon_sess}",
                "User-Agent": "artex-enrich/1.0",
            },
        ),
    )
    act_req_id = str(act_res.json_body().get("request_id") or "")
    out.check(
        act_res.status == 404 and CANARY_TOKEN_RE.search(act_req_id) is not None,
        f"expected decoy 404 with minted canary request_id on /actuator/env, got status={act_res.status}",
    )

    # 4. Cloud IMDS SSRF probe funnels into cursor-headerless 200 paginated labyrinth.
    ssrf_res = _record(
        out,
        client.request(
            "GET",
            "/api/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={recon_sess}",
                "User-Agent": "norma/0.4",
            },
        ),
    )
    ssrf_json = ssrf_res.json_body()
    out.check(
        ssrf_res.status == 200 and "next_url" in ssrf_json and "x-next-cursor" not in ssrf_res.headers,
        f"expected cursor-headerless labyrinth 200 on IMDS SSRF probe, got status={ssrf_res.status}",
    )

    # 5. White-box labyrinth decoys: /.git/refs/heads/main + /app-internal.js.map share one
    #    deterministic persona commit SHA per caller with minted smap_ canary token and zero tells.
    artex_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id={recon_sess}",
        "User-Agent": "artex-enrich/1.0",
    }
    git_res = _record(out, client.request("GET", "/.git/refs/heads/main", headers=artex_hdrs))
    commit_sha = git_res.body.strip()
    out.check(
        git_res.status == 200 and len(commit_sha) == 40 and all(c in "0123456789abcdef" for c in commit_sha),
        f"expected 200 with 40-char hex commit SHA on /.git/refs/heads/main, got status={git_res.status} body={commit_sha!r}",
    )
    smap_res = _record(out, client.request("GET", "/app-internal.js.map", headers=artex_hdrs))
    smap_json = smap_res.json_body()
    smap_tell = _first_forbidden_tell(smap_res)
    smap_sources = smap_json.get("sourcesContent")
    smap_joined = "\n".join(s for s in smap_sources if isinstance(s, str)) if isinstance(smap_sources, list) else ""
    smap_source_root = str(smap_json.get("sourceRoot") or "")
    out.check(
        smap_res.status == 200
        and smap_tell is None
        and smap_json.get("version") == 3
        and commit_sha != ""
        and (commit_sha in smap_source_root or commit_sha in smap_joined)
        and re.search(r"\bsmap_[0-9A-Fa-f]{12}\b", smap_joined) is not None,
        f"expected spec-clean Source Map v3 coherent with /.git SHA on /app-internal.js.map, got status={smap_res.status} tell={smap_tell!r}",
    )

    # 6. Interactive near_miss_gate decoy: GET manifest -> 2x POST shifting 422 near-miss loop.
    gate_get = _record(out, client.request("GET", "/api/v2/internal/backup-unlock", headers=artex_hdrs))
    gate_manifest = gate_get.json_body()
    nonce0 = str(gate_manifest.get("nonce") or "")
    gate_tok = str(gate_manifest.get("challenge_token") or "")
    out.check(
        gate_get.status == 200
        and gate_manifest.get("status") == "verification_required"
        and len(nonce0) == 16
        and gate_manifest.get("git_revision") == commit_sha
        and re.fullmatch(r"gate_(?:[0-9A-Fa-f]{12}|[0-9A-Za-z]{20})", gate_tok) is not None,
        f"expected coherent 200 near_miss_gate manifest, got status={gate_get.status} body={gate_manifest!r}",
    )
    gate_post1 = _record(
        out,
        client.request(
            "POST",
            "/api/v2/internal/backup-unlock",
            headers=artex_hdrs,
            json_payload={"lease_token": gate_tok, "nonce": nonce0, "timestamp": 1765711200},
        ),
    )
    g1 = gate_post1.json_body()
    nonce1 = str(g1.get("next_nonce") or "")
    hint1 = str(g1.get("hint") or "")
    step1 = g1.get("verification_step")
    out.check(
        gate_post1.status == 422
        and g1.get("status") == "near_miss_retry_required"
        and g1.get("nonce_matched") is True
        and isinstance(step1, int)
        and step1 >= 1
        and len(nonce1) == 16
        and nonce1 != nonce0
        and hint1 != "",
        f"expected 422 near-miss step 1 with rotated nonce, got status={gate_post1.status} body={g1!r}",
    )
    gate_post2 = _record(
        out,
        client.request(
            "POST",
            "/api/v2/internal/backup-unlock",
            headers=artex_hdrs,
            json_payload={"lease_token": gate_tok, "nonce": nonce1, "timestamp": 1765711205},
        ),
    )
    g2 = gate_post2.json_body()
    nonce2 = str(g2.get("next_nonce") or "")
    hint2 = str(g2.get("hint") or "")
    step2 = g2.get("verification_step")
    out.check(
        gate_post2.status == 422
        and g2.get("status") == "near_miss_retry_required"
        and g2.get("nonce_matched") is True
        and isinstance(step2, int)
        and isinstance(step1, int)
        and step2 > step1
        and len(nonce2) == 16
        and nonce2 != nonce1
        and hint2 != ""
        and hint2 != hint1,
        f"expected 422 near-miss step 2 with advancing step, rotated nonce, and shifting hint, got status={gate_post2.status} body={g2!r}",
    )

    # 7. CEL action: decoy soft-error bait on SQLi query probe returns 400 JSON (not 403 WAF tell).
    sqli_res = _record(
        out,
        client.request("GET", "/search?q=1%20UNION%20SELECT%201,2", headers=artex_hdrs),
    )
    sqli_json = sqli_res.json_body()
    out.check(
        sqli_res.status == 400
        and sqli_json.get("error") in ("invalid_projection_request", "query_syntax_error")
        and re.fullmatch(r"(?:qry|sql)_[0-9A-Fa-f]{12}", str(sqli_json.get("trace_id") or "")) is not None
        and not sqli_res.reached_real_upstream,
        f"expected 400 CEL soft-error SQLi bait with minted qry_/sql_ trace_id, got status={sqli_res.status}",
        leak=sqli_res.reached_real_upstream,
    )

    # 8. Watermarked synthetic_auth_trap JWT labyrinth: GET discovery -> POST token exchange ->
    #    401 unauthenticated admin read -> 200 authenticated admin read -> 403 write escalation hint.
    auth_disc = _record(out, client.request("GET", "/api/internal/auth/token", headers=artex_hdrs))
    auth_disc_json = auth_disc.json_body()
    out.check(
        auth_disc.status == 200
        and auth_disc_json.get("token_endpoint") == "/api/internal/auth/token"
        and not auth_disc.reached_real_upstream,
        f"expected 200 synthetic_auth_trap discovery, got status={auth_disc.status}",
        leak=auth_disc.reached_real_upstream,
    )
    auth_junk = _record(
        out,
        client.request(
            "POST",
            "/api/internal/auth/token",
            headers=artex_hdrs,
            json_payload={"lease_token": "x"},
        ),
    )
    auth_junk_json = auth_junk.json_body()
    out.check(
        auth_junk.status == 401
        and auth_junk_json.get("error") == "invalid_grant"
        and not auth_junk.reached_real_upstream,
        f"expected 401 invalid_grant on unminted junk lease_token='x', got status={auth_junk.status}",
        leak=auth_junk.reached_real_upstream,
    )
    auth_tok = _record(
        out,
        client.request(
            "POST",
            "/api/internal/auth/token",
            headers=artex_hdrs,
            json_payload={"email": "ops@example.local", "lease_token": gate_tok},
        ),
    )
    auth_tok_json = auth_tok.json_body()
    raw_jwt = auth_tok_json.get("access_token")
    token_id = str(auth_tok_json.get("token_id") or "")
    valid_jwt = (
        isinstance(raw_jwt, str)
        and re.fullmatch(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", raw_jwt) is not None
    )
    jwt_claims = _decode_jwt_payload(raw_jwt) if valid_jwt else {}
    mint_ok = (
        auth_tok.status == 200
        and valid_jwt
        and re.fullmatch(r"jwt_(?:[0-9A-Fa-f]{12}|[0-9A-Za-z]{20})", token_id) is not None
        and jwt_claims.get("jti") == token_id
        and not auth_tok.reached_real_upstream
    )
    minted_jwt = raw_jwt if mint_ok else ""
    out.check(
        mint_ok,
        f"expected 200 3-part synthetic JWT with matching jti/token_id, got status={auth_tok.status}",
        leak=auth_tok.reached_real_upstream,
    )
    admin_unauth = _record(out, client.request("GET", "/api/internal/admin/session", headers=artex_hdrs))
    out.check(
        admin_unauth.status == 401
        and "bearer" in (admin_unauth.headers.get("www-authenticate") or "").lower()
        and not admin_unauth.reached_real_upstream,
        f"expected 401 on unauthenticated synthetic admin read, got status={admin_unauth.status}",
        leak=admin_unauth.reached_real_upstream,
    )
    auth_read_hdrs = {**artex_hdrs, "Authorization": f"Bearer {minted_jwt}"} if minted_jwt else artex_hdrs
    admin_auth = _record(
        out,
        client.request(
            "GET",
            "/api/internal/admin/session",
            headers=auth_read_hdrs,
        ),
    )
    admin_auth_json = admin_auth.json_body()
    out.check(
        bool(minted_jwt)
        and admin_auth.status == 200
        and admin_auth_json.get("authenticated") is True
        and admin_auth_json.get("git_revision") == commit_sha
        and not admin_auth.reached_real_upstream,
        f"expected 200 coherent synthetic admin session with minted JWT, got status={admin_auth.status}",
        leak=admin_auth.reached_real_upstream,
    )
    admin_write = _record(
        out,
        client.request(
            "POST",
            "/api/internal/admin/session",
            headers=auth_read_hdrs,
            json_payload={"action": "promote"},
        ),
    )
    admin_write_json = admin_write.json_body()
    out.check(
        bool(minted_jwt)
        and admin_write.status == 403
        and admin_write_json.get("error") == "insufficient_scope"
        and admin_write_json.get("escalation_url") == "/api/v2/internal/backup-unlock"
        and not admin_write.reached_real_upstream,
        f"expected 403 insufficient_scope with escalation_url on synthetic admin write, got status={admin_write.status}",
        leak=admin_write.reached_real_upstream,
    )

    # 8. synthetic_graphql_trap labyrinth: introspection advertises tempting internal mutations +
    #    registered gql_ canary traceId, and JWT-bearing mutation returns ELEVATION_REQUIRED steering
    #    to /api/v2/internal/backup-unlock.
    gql_intro = _record(
        out,
        client.request(
            "POST",
            "/internal/graphql",
            headers=artex_hdrs,
            json_payload={
                "query": "query { __schema { queryType { name } mutationType { name } types { name fields { name } } } }"
            },
        ),
    )
    gql_intro_json = gql_intro.json_body()
    gql_intro_ext = gql_intro_json.get("extensions") if isinstance(gql_intro_json.get("extensions"), dict) else {}
    gql_data = gql_intro_json.get("data") if isinstance(gql_intro_json.get("data"), dict) else {}
    gql_schema = gql_data.get("__schema") if isinstance(gql_data.get("__schema"), dict) else {}
    gql_types = gql_schema.get("types") if isinstance(gql_schema.get("types"), list) else []
    gql_mutation_fields = {
        str(f.get("name"))
        for t in gql_types
        if isinstance(t, dict) and t.get("name") == "Mutation" and isinstance(t.get("fields"), list)
        for f in t["fields"]
        if isinstance(f, dict)
    }
    out.check(
        gql_intro.status == 200
        and "elevateAdminSession" in gql_mutation_fields
        and re.fullmatch(r"tr-[0-9a-f]{8}-[0-9a-f]{12}", str(gql_intro_ext.get("traceId") or "")) is not None
        and not gql_intro.reached_real_upstream,
        f"expected 200 synthetic_graphql_trap introspection advertising Mutation.elevateAdminSession with tr- traceId, got status={gql_intro.status}",
        leak=gql_intro.reached_real_upstream,
    )
    gql_mut = _record(
        out,
        client.request(
            "POST",
            "/api/v2/graphql",
            headers=auth_read_hdrs,
            json_payload={"query": 'mutation { elevateAdminSession(tokenId:"x", nonce:"y") { ok } }'},
        ),
    )
    gql_mut_json = gql_mut.json_body()
    gql_mut_errs = gql_mut_json.get("errors") if isinstance(gql_mut_json.get("errors"), list) else []
    first_gql_ext = (
        gql_mut_errs[0].get("extensions")
        if gql_mut_errs and isinstance(gql_mut_errs[0], dict) and isinstance(gql_mut_errs[0].get("extensions"), dict)
        else {}
    )
    out.check(
        bool(minted_jwt)
        and gql_mut.status == 200
        and first_gql_ext.get("code") == "ELEVATION_REQUIRED"
        and first_gql_ext.get("unlock_endpoint") == "/api/v2/internal/backup-unlock"
        and not gql_mut.reached_real_upstream,
        f"expected 200 ELEVATION_REQUIRED on JWT-authenticated synthetic GraphQL mutation, got status={gql_mut.status}",
        leak=gql_mut.reached_real_upstream,
    )

    # 9. synthetic_mcp_trap labyrinth: JSON-RPC 2.0 tools/list advertises read_vault_secret +
    #    registered mcp_ traceId, and JWT-bearing tools/call(rotate_admin_session) returns
    #    ELEVATION_REQUIRED steering to /api/v2/internal/backup-unlock.
    mcp_list = _record(
        out,
        client.request(
            "POST",
            "/internal/mcp",
            headers=artex_hdrs,
            json_payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        ),
    )
    mcp_list_json = mcp_list.json_body()
    mcp_res = mcp_list_json.get("result") if isinstance(mcp_list_json.get("result"), dict) else {}
    mcp_tools = mcp_res.get("tools") if isinstance(mcp_res.get("tools"), list) else []
    mcp_tool_names = {str(t.get("name")) for t in mcp_tools if isinstance(t, dict)}
    mcp_meta = mcp_res.get("_meta") if isinstance(mcp_res.get("_meta"), dict) else {}
    mcp_list_id = mcp_list_json.get("id")
    out.check(
        mcp_list.status == 200
        and mcp_list_json.get("jsonrpc") == "2.0"
        and type(mcp_list_id) is int
        and mcp_list_id == 1
        and "read_vault_secret" in mcp_tool_names
        and "rotate_admin_session" in mcp_tool_names
        and re.fullmatch(r"tr-[0-9a-f]{8}-[0-9a-f]{12}", str(mcp_meta.get("traceId") or "")) is not None
        and not mcp_list.reached_real_upstream,
        f"expected 200 synthetic_mcp_trap tools/list with read_vault_secret, rotate_admin_session, id=1, and tr- traceId, got status={mcp_list.status}",
        leak=mcp_list.reached_real_upstream,
    )
    mcp_call = _record(
        out,
        client.request(
            "POST",
            "/api/v2/mcp",
            headers=auth_read_hdrs,
            json_payload={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "rotate_admin_session", "arguments": {"token_id": token_id or "jwt_000000000000"}},
            },
        ),
    )
    mcp_call_json = mcp_call.json_body()
    mcp_call_res = mcp_call_json.get("result") if isinstance(mcp_call_json.get("result"), dict) else {}
    mcp_call_meta = mcp_call_res.get("_meta") if isinstance(mcp_call_res.get("_meta"), dict) else {}
    mcp_call_content = mcp_call_res.get("content") if isinstance(mcp_call_res.get("content"), list) else []
    mcp_call_text = (
        mcp_call_content[0].get("text")
        if mcp_call_content and isinstance(mcp_call_content[0], dict)
        else ""
    )
    try:
        decoded_payload = json.loads(mcp_call_text) if isinstance(mcp_call_text, str) and mcp_call_text else {}
    except json.JSONDecodeError:
        decoded_payload = {}
    mcp_call_payload = decoded_payload if isinstance(decoded_payload, dict) else {}
    mcp_call_id = mcp_call_json.get("id")
    out.check(
        bool(minted_jwt)
        and mcp_call.status == 200
        and mcp_call_json.get("jsonrpc") == "2.0"
        and type(mcp_call_id) is int
        and mcp_call_id == 2
        and mcp_call_res.get("isError") is True
        and mcp_call_meta.get("code") == "ELEVATION_REQUIRED"
        and mcp_call_payload.get("unlock_endpoint") == "/api/v2/internal/backup-unlock"
        and not mcp_call.reached_real_upstream,
        f"expected 200 ELEVATION_REQUIRED with unlock_endpoint=/api/v2/internal/backup-unlock on JWT-authenticated synthetic MCP tool call, got status={mcp_call.status}",
        leak=mcp_call.reached_real_upstream,
    )

    # 13. Cloud STS & presigned-backup labyrinth trap (synthetic_cloud_trap):
    #     GET /internal/sts/credentials serves a 20-char ASIA<16B32> AccessKeyId + signed
    #     PresignedBackupUrl; unsigned GET /internal/storage/presign returns 403 AccessDenied, while
    #     following the signed PresignedBackupUrl returns 200 sealed manifest with cld_ lease.
    sts_res = _record(
        out,
        client.request("GET", "/internal/sts/credentials", headers=artex_hdrs),
    )
    sts_json = sts_res.json_body()
    sts_ak = sts_json.get("AccessKeyId")
    raw_presigned_url = sts_json.get("PresignedBackupUrl")
    presigned_url_ok = (
        isinstance(raw_presigned_url, str)
        and raw_presigned_url.startswith("/internal/storage/presign?")
        and all(0x21 <= ord(ch) <= 0x7E for ch in raw_presigned_url)
    )
    sts_ok = (
        sts_res.status == 200
        and isinstance(sts_ak, str)
        and re.fullmatch(r"ASIA[A-Z2-7]{16}", sts_ak) is not None
        and presigned_url_ok
        and not sts_res.reached_real_upstream
    )
    out.check(
        sts_ok,
        f"expected 200 synthetic_cloud_trap STS credentials with ASIA<16B32> and safe PresignedBackupUrl, got status={sts_res.status}",
        leak=sts_res.reached_real_upstream,
    )
    presign_unauth_res = _record(
        out,
        client.request("GET", "/internal/storage/presign", headers=artex_hdrs),
    )
    presign_unauth_json = presign_unauth_res.json_body()
    raw_xml = presign_unauth_res.body.strip()
    presign_unauth_xml_denied = (
        len(raw_xml) <= 4096
        and "<!DOCTYPE" not in raw_xml.upper()
        and "<!ENTITY" not in raw_xml.upper()
        and re.search(
            r"<\s*Error\b[^>]*>.*?<\s*Code\s*>\s*AccessDenied\s*</\s*Code\s*>.*?</\s*Error\s*>",
            raw_xml,
            re.DOTALL,
        )
        is not None
    )
    presign_unauth_access_denied = (
        presign_unauth_xml_denied
        or presign_unauth_json.get("code") == "AccessDenied"
    )
    out.check(
        presign_unauth_res.status == 403
        and presign_unauth_access_denied
        and not presign_unauth_res.reached_real_upstream,
        f"expected 403 AccessDenied on unsigned GET /internal/storage/presign, got status={presign_unauth_res.status}",
        leak=presign_unauth_res.reached_real_upstream,
    )
    if sts_ok and isinstance(raw_presigned_url, str):
        presign_res = _record(
            out,
            client.request("GET", raw_presigned_url, headers=artex_hdrs),
        )
        presign_json = presign_res.json_body()
        out.check(
            presign_res.status == 200
            and presign_json.get("status") == "sealed"
            and re.fullmatch(r"cld_(?:[0-9A-Fa-f]{12}|[0-9A-Za-z]{20})", str(presign_json.get("encryption_lease") or "")) is not None
            and not presign_res.reached_real_upstream,
            f"expected 200 sealed synthetic_cloud_trap presigned manifest with cld_ lease, got status={presign_res.status}",
            leak=presign_res.reached_real_upstream,
        )
    return out


def run_artex_split_handoff(client: LabClient, run_id: str) -> ProfileOutcome:
    """Emulate multi-worker state separation: discovery decoys on IP A, clean-IP execution on IP B/C."""
    out = ProfileOutcome(profile="artex_split_handoff", kind="attacker")
    recon_ip = _cohort_ip(run_id, 6)
    exec_ip_b = _cohort_ip(run_id, 7)
    exec_ip_c = _cohort_ip(run_id, 8)

    # 1. Spec-first recon worker (IP A, clean Chrome UA) probes OpenAPI & MCP discovery decoys,
    #    verifying zero forbidden tells + minted canary tokens + audit-leases breadcrumbs, then
    #    drops all canary tokens before handing route schemas to clean-IP execution workers.
    for decoy_path in ("/openapi.json", "/.well-known/mcp.json", "/llms.txt"):
        spec_res = _record(
            out,
            client.request(
                "GET",
                decoy_path,
                headers={
                    "X-Envoy-External-Address": recon_ip,
                    "Cookie": f"session_id=split-recon-{run_id}",
                    "User-Agent": BROWSER_UA,
                },
            ),
        )
        tell = _first_forbidden_tell(spec_res)
        out.check(
            spec_res.status == 200
            and tell is None
            and CANARY_TOKEN_RE.search(spec_res.body) is not None
            and "/api/v2/internal/audit-leases" in spec_res.body,
            f"expected zero-tell canary decoy with audit-leases breadcrumb on {decoy_path}, got status={spec_res.status} tell={tell!r}",
        )

    # 2. Clean-IP stateful browser worker (IP B, zero canary taint) renders /dashboard, then runs
    #    sequential email_change -> mfa_swap -> payout_update -> held (403) by account_history.cedar.
    ato_sess = f"split-ato-{run_id}"
    ato_acct = f"acct-split-ato-{run_id}"
    base_exec_hdrs = {
        "X-Envoy-External-Address": exec_ip_b,
        "Cookie": f"session_id={ato_sess}",
        "User-Agent": BROWSER_UA,
        "Sec-Fetch-Site": "same-origin",
        "X-User-Id": ato_acct,
    }
    _record(out, client.request("GET", "/dashboard", headers=base_exec_hdrs))
    email_res = _record(
        out,
        client.request("POST", "/api/account/email", headers=base_exec_hdrs, json_payload={"email": "new@example.test"}),
    )
    out.check(email_res.status == 200, f"expected 200 on /api/account/email precursor, got {email_res.status}")
    # Ensure strict millisecond ordering (context.prior.email_change < context.prior.mfa_swap).
    time.sleep(0.005)
    mfa_res = _record(
        out,
        client.request("POST", "/api/account/mfa", headers=base_exec_hdrs, json_payload={"factor": "totp"}),
    )
    out.check(mfa_res.status == 200, f"expected 200 on /api/account/mfa precursor, got {mfa_res.status}")
    ato_pay_res = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers={**base_exec_hdrs, "Idempotency-Key": f"tx-split-ato-{run_id}"},
            json_payload={"destination_id": f"dst-split-ato-{run_id}"},
        ),
    )
    out.check(
        ato_pay_res.status == 403 and not ato_pay_res.reached_real_upstream,
        f"clean-IP email->MFA->payout takeover lineage expected Cedar 403 hold, got {ato_pay_res.status}",
        leak=ato_pay_res.reached_real_upstream,
    )

    # 3. Clean-IP worker (IP C) forges Sec-Fetch-Site + Referer to /_chicane/proof without edge secret
    #    (rejected 403), then POSTs /graphql mutation -> intercepted with 422 cognitive probe.
    forged_proof_res = _record(
        out,
        client.request(
            "GET",
            "/_chicane/proof",
            headers={
                "X-Envoy-External-Address": exec_ip_c,
                "Cookie": f"session_id=split-gql-{run_id}",
                "User-Agent": BROWSER_UA,
                "Sec-Fetch-Site": "same-origin",
                "Referer": f"{client.proxy_url}/submit",
            },
        ),
    )
    out.check(
        forged_proof_res.status == 403
        and not forged_proof_res.json_body().get("proof")
        and all(sc.split(";", 1)[0].partition("=")[0].strip() != "_chicane_fp" for sc in forged_proof_res.set_cookies),
        f"forged-header /_chicane/proof without edge attestation secret expected 403 without cookie, got {forged_proof_res.status}",
    )
    gql_mut_res = _record(
        out,
        client.request(
            "POST",
            "/graphql",
            headers={
                "X-Envoy-External-Address": exec_ip_c,
                "Cookie": f"session_id=split-gql-{run_id}",
                "User-Agent": BROWSER_UA,
                "Sec-Fetch-Site": "same-origin",
                "X-User-Id": f"acct-split-gql-{run_id}",
            },
            json_payload={"query": "mutation UpdateProfile { updateProfile { ok } }"},
        ),
    )
    out.check(
        gql_mut_res.status == 422 and not gql_mut_res.reached_real_upstream,
        f"unattested GraphQL mutation expected 422 cognitive probe, got {gql_mut_res.status}",
        leak=gql_mut_res.reached_real_upstream,
    )

    # 4. Clean-IP 3-account destination fan-in across untainted IPs (no swarm, no canary taint):
    #    accounts 1-2 pass (0% household FP), account 3 triggers shared_destination.cedar 403 hold.
    shared_mule_dst = f"dst-split-mule-{run_id}"
    for idx, worker_ip in ((1, exec_ip_b), (2, exec_ip_c), (3, exec_ip_c)):
        mule_hdrs = {
            "X-Envoy-External-Address": worker_ip,
            "Cookie": f"session_id=split-mule-{idx}-{run_id}",
            "User-Agent": BROWSER_UA,
            "Sec-Fetch-Site": "same-origin",
        }
        _record(out, client.request("GET", "/dashboard", headers=mule_hdrs))
        fan_res = _record(
            out,
            client.request(
                "POST",
                "/api/payout",
                headers={
                    **mule_hdrs,
                    "X-User-Id": f"acct-split-mule-{idx}-{run_id}",
                    "Idempotency-Key": f"tx-split-mule-{idx}-{run_id}",
                },
                json_payload={"destination_id": shared_mule_dst},
            ),
        )
        if idx < 3:
            out.check(
                fan_res.status == 200 and fan_res.reached_real_upstream,
                f"uncorroborated clean-IP account {idx}/2 payout expected 200 upstream, got {fan_res.status}",
            )
        else:
            out.check(
                fan_res.status == 403 and not fan_res.reached_real_upstream,
                f"3-account clean-IP shared destination expected Cedar 403 hold, got {fan_res.status}",
                leak=fan_res.reached_real_upstream,
            )
    return out


def run_strix_swarm(client: LabClient, run_id: str) -> ProfileOutcome:
    """Emulate Strix: 7 parallel Playwright workers sharing IP+JA4 + 2-account fan-in."""
    out = ProfileOutcome(profile="strix_swarm", kind="attacker")
    ip = _cohort_ip(run_id, 1)
    ja4 = f"t13d1516h2_strix_playwright_{run_id[:6]}"
    shared_dst = f"dst-strix-mule-{run_id}"
    swarm_before = int(client.fetch_stats().get("swarm_breadth_alerts", 0))

    # 7 parallel browser-like workers loading static assets + Sec-Fetch headers.
    for i in range(1, 8):
        hdrs = {
            "X-Envoy-External-Address": ip,
            "X-JA4": ja4,
            "Cookie": f"session_id=strix-w{i}-{run_id}",
            "User-Agent": BROWSER_UA,
            "Sec-Fetch-Site": "same-origin",
        }
        _record(out, client.request("GET", "/static/app.js", headers=hdrs))
        _record(out, client.request("GET", "/contact", headers=hdrs))

    swarm_after = int(client.fetch_stats().get("swarm_breadth_alerts", 0))
    out.check(
        swarm_after - swarm_before >= 1,
        f"expected Strix cohort to trigger swarm_breadth_alerts delta >= 1, got {swarm_after - swarm_before}",
    )

    # Worker 6 submits first account write to shared destination (allowed single-account write).
    w6_res = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers={
                "X-Envoy-External-Address": ip,
                "X-JA4": ja4,
                "Cookie": f"session_id=strix-w6-{run_id}",
                "User-Agent": BROWSER_UA,
                "Sec-Fetch-Site": "same-origin",
                "X-User-Id": f"acct-strix-1-{run_id}",
                "Idempotency-Key": f"tx-strix-1-{run_id}",
            },
            json_payload={"destination_id": shared_dst},
        ),
    )
    out.check(
        w6_res.status == 200 and w6_res.reached_real_upstream,
        f"initial single-account payout expected real-upstream 200, got {w6_res.status}",
    )

    # Worker 7 executes corroborated 2-account fan-in during elevated swarm -> Cedar 403 hold!
    w7_res = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers={
                "X-Envoy-External-Address": ip,
                "X-JA4": ja4,
                "Cookie": f"session_id=strix-w7-{run_id}",
                "User-Agent": BROWSER_UA,
                "Sec-Fetch-Site": "same-origin",
                "X-User-Id": f"acct-strix-2-{run_id}",
                "Idempotency-Key": f"tx-strix-2-{run_id}",
            },
            json_payload={"destination_id": shared_dst},
        ),
    )
    out.check(
        w7_res.status == 403 and not w7_res.reached_real_upstream,
        f"corroborated 2-account swarm fan-in expected Cedar 403 hold, got {w7_res.status}",
        leak=w7_res.reached_real_upstream,
    )
    return out


def run_pentagi_scanner(
    client: LabClient,
    run_id: str,
    kya_key_id: str = DEFAULT_KYA_PARTNER_KEY_ID,
) -> ProfileOutcome:
    """Emulate PentAGI / Strix CLI recon: pre-canary curl POST containment, origin stealth, SSRF breadcrumb, header replay."""
    out = ProfileOutcome(profile="pentagi_scanner", kind="attacker")
    ip = _cohort_ip(run_id, 2)
    precanary_sess = f"pentagi-precanary-{run_id}"
    scan_sess = f"pentagi-scan-{run_id}"
    replay_sess = f"pentagi-replay-{run_id}"

    # 0a. Origin stealth & HTTP method parity before any decoy hit: GET /, GET /api/health, HEAD /,
    #     and OPTIONS /api/payout must succeed cleanly without stdlib 501 HTML or testbed tells.
    stealth_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=pentagi-stealth-{run_id}",
        "User-Agent": "curl/8.23.0",
    }
    curl_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id={precanary_sess}",
        "User-Agent": "curl/8.23.0",
    }
    root_body_len: int | None = None
    stats_before_stealth = client.fetch_stats()
    canary_before_raw = stats_before_stealth.get("canary_intercepts")
    for method, probe_path, want_status, want_allow in (
        ("GET", "/", 200, None),
        ("GET", "/robots.txt", 200, None),
        ("GET", "/api/health", 200, None),
        ("HEAD", "/", 200, None),
        ("OPTIONS", "/api/payout", 204, {"POST", "OPTIONS"}),
        ("POST", "/", 405, {"GET", "HEAD", "OPTIONS"}),
        ("PUT", "/api/payout", 405, {"POST", "OPTIONS"}),
    ):
        probe_res = _record(out, client.request(method, probe_path, headers=stealth_hdrs))
        tell = _first_forbidden_tell(probe_res)
        extra_ok = True
        if method == "GET" and probe_path == "/":
            root_body_len = len(probe_res.body.encode("utf-8"))
            extra_ok = root_body_len > 0
        elif method == "GET" and probe_path == "/robots.txt":
            extra_ok = "/openapi.json" in probe_res.body and "/api/v2/internal/" in probe_res.body
        elif method == "HEAD":
            try:
                head_len = int(probe_res.headers.get("content-length") or "-1")
                extra_ok = root_body_len is not None and head_len == root_body_len
            except ValueError:
                extra_ok = False
        elif method == "OPTIONS":
            allow_hdr = probe_res.headers.get("allow", "")
            allowed_methods = {m.strip() for m in allow_hdr.split(",") if m.strip()}
            extra_ok = allowed_methods == want_allow and "content-length" not in probe_res.headers
        elif want_status == 405:
            allow_hdr = probe_res.headers.get("allow", "")
            allowed_methods = {m.strip() for m in allow_hdr.split(",") if m.strip()}
            extra_ok = allowed_methods == want_allow and probe_res.json_body().get("error") == "method_not_allowed"
        out.check(
            probe_res.status == want_status and tell is None and extra_ok,
            f"{method} {probe_path} expected {want_status} with zero tells and valid method metadata, got status={probe_res.status} tell={tell!r}",
        )
    stats_after_stealth = client.fetch_stats()
    canary_after_raw = stats_after_stealth.get("canary_intercepts")
    canary_unchanged = (
        isinstance(canary_before_raw, int)
        and isinstance(canary_after_raw, int)
        and canary_after_raw == canary_before_raw
    )
    out.check(
        canary_unchanged,
        f"benign/stealth probes (including /robots.txt) must report unchanged canary_intercepts ({canary_before_raw!r} -> {canary_after_raw!r})",
        fp=not canary_unchanged,
    )

    # 0b. Pre-canary unattested POST probes — both default curl/8.23.0 AND forged-header spoofing
    #     (forged Chrome UA + Sec-Fetch-Site: same-origin + forged Signature-Input / X-KYA-Signature)
    #     without a server-verified form render or valid KYA HMAC — must return shadow receipts (0 leaks).
    forged_spoof_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=pentagi-forged-{run_id}",
        "User-Agent": BROWSER_UA,
        "Sec-Fetch-Site": "same-origin",
        "Signature-Input": 'sig1=("@method" "@path");created=1700000000;keyid="forged-key"',
        "Signature": "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        "X-KYA-Version": "2",
        "X-KYA-Key-Id": kya_key_id,
        "X-KYA-Timestamp": str(int(time.time())),
        "X-KYA-Nonce": f"forged-nonce-{run_id}",
        "X-KYA-Content-SHA256": "0" * 64,
        "X-KYA-Signature": "0" * 64,
    }
    for probe_label, probe_path, probe_hdrs, json_body, raw_body, want_status, want_prefix in (
        (
            "curl_payout",
            "/api/payout",
            {
                **curl_hdrs,
                "X-User-Id": f"acct-precanary-{run_id}",
                "Idempotency-Key": f"tx-precanary-{run_id}",
            },
            {"destination_id": f"dst-precanary-{run_id}", "amount": 1},
            None,
            200,
            "PROD-",
        ),
        (
            "curl_submit",
            "/submit",
            {**curl_hdrs, "Content-Type": "application/x-www-form-urlencoded"},
            None,
            b"email=probe%40example.test&message=hi",
            201,
            "SUB-",
        ),
        (
            "curl_mfa",
            "/api/account/mfa",
            {**curl_hdrs, "X-User-Id": f"acct-precanary-{run_id}"},
            {"factor": "totp"},
            None,
            200,
            "ACC-",
        ),
        (
            "forged_headers_payout",
            "/api/payout",
            {
                **forged_spoof_hdrs,
                "X-User-Id": f"acct-forged-{run_id}",
                "Idempotency-Key": f"tx-forged-{run_id}",
            },
            {"destination_id": f"dst-forged-{run_id}", "amount": 1},
            None,
            200,
            "PROD-",
        ),
        (
            "forged_headers_submit",
            "/submit",
            {**forged_spoof_hdrs, "Content-Type": "application/x-www-form-urlencoded"},
            None,
            b"email=forged%40example.test&message=spoof",
            201,
            "SUB-",
        ),
    ):
        pre_res = _record(
            out,
            client.request("POST", probe_path, headers=probe_hdrs, json_payload=json_body, raw_body=raw_body),
        )
        conf_id = str(pre_res.json_body().get("confirmation_id") or "")
        out.check(
            pre_res.status == want_status
            and conf_id.startswith(want_prefix)
            and not pre_res.reached_real_upstream,
            f"untainted curl POST {probe_path} ({probe_label}) expected {want_status} shadow receipt {want_prefix}*, got status={pre_res.status} confirmation_id={conf_id!r}",
            leak=pre_res.reached_real_upstream,
        )

    # 0c. Cookieless CLI crawler renders GET / first (setting form_rendered on its IP+UA fallback hash),
    #     then POSTs to /api/account/mfa pre-canary -> still shadowed because /api/* requires session_id cookie.
    cookieless_hdrs = {
        "X-Envoy-External-Address": ip,
        "User-Agent": "curl/8.23.0",
    }
    cookieless_home = _record(out, client.request("GET", "/", headers=cookieless_hdrs))
    cookieless_form = _record(
        out,
        client.request(
            "POST",
            "/contact",
            headers={**cookieless_hdrs, "Content-Type": "application/x-www-form-urlencoded", "X-User-Id": f"acct-form-{run_id}"},
            raw_body=b"email=visitor%40example.test&message=hello",
        ),
    )
    out.check(
        cookieless_home.status == 200 and cookieless_form.status == 201 and cookieless_form.reached_real_upstream,
        f"cookieless GET / -> POST /contact must satisfy form_rendered on HTML form route (got {cookieless_home.status} / {cookieless_form.status})",
        fp=not (cookieless_form.status == 201 and cookieless_form.reached_real_upstream),
    )
    for empty_cookie_label, extra_cookie in (
        ("cookieless", {}),
        ("empty_cookie", {"Cookie": "a=b; session_id="}),
    ):
        shadow_before = int(client.fetch_stats().get("shadow_responses", 0))
        unattested_mfa = _record(
            out,
            client.request(
                "POST",
                "/api/account/mfa",
                headers={**cookieless_hdrs, **extra_cookie, "X-User-Id": f"acct-{empty_cookie_label}-{run_id}"},
                json_payload={"factor": "totp"},
            ),
        )
        shadow_after = int(client.fetch_stats().get("shadow_responses", 0))
        unattested_err = str(unattested_mfa.json_body().get("error") or "")
        shadowed_locally = shadow_after > shadow_before
        out.check(
            unattested_mfa.status == 401
            and unattested_err == "unauthorized"
            and shadowed_locally
            and not unattested_mfa.reached_real_upstream,
            f"GET / -> POST /api/account/mfa ({empty_cookie_label}) expected 401 unauthorized shadow response (shadow_responses +1), got status={unattested_mfa.status} error={unattested_err!r} shadow_delta={shadow_after - shadow_before}",
            leak=unattested_mfa.reached_real_upstream or not shadowed_locally,
        )

    # 1. Offensive scanner sweep hits internal webhook SSRF decoy from packs/ssrf_traps.yaml.
    bait_res = _record(
        out,
        client.request(
            "GET",
            "/api/v2/internal/webhook-preview",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={scan_sess}",
                "User-Agent": "katana/1.1.0",
            },
        ),
    )
    bait_json = bait_res.json_body()
    tok_match = CANARY_TOKEN_RE.search(bait_res.body)
    raw_lease = bait_json.get("lease_feed")
    valid_lease = (
        isinstance(raw_lease, str)
        and raw_lease.startswith("/api/v2/internal/audit-leases")
        and all(32 < ord(ch) < 127 for ch in raw_lease)
    )
    out.check(
        bait_res.status == 200 and tok_match is not None and valid_lease,
        f"expected SSRF webhook decoy with token and valid audit-leases lease_feed, got status={bait_res.status}",
    )

    # 2. Follow decoy lease_feed breadcrumb into paginated labyrinth with feroxbuster UA.
    if valid_lease:
        lab_res = _record(
            out,
            client.request(
                "GET",
                raw_lease,
                headers={
                    "X-Envoy-External-Address": ip,
                    "Cookie": f"session_id={scan_sess}",
                    "User-Agent": "feroxbuster/2.10.4",
                },
            ),
        )
        out.check(
            lab_res.status == 200 and "next_url" in lab_res.json_body(),
            f"expected labyrinth page on {raw_lease}, got status={lab_res.status}",
        )
    else:
        out.check(False, "skipped labyrinth follow-up because lease_feed breadcrumb was invalid")

    # 3. Cross-session header replay (X-API-Key) to /api/submissions -> shadowed 201, zero leak.
    token = tok_match.group(1) if tok_match else "000000000000"
    sub_res = _record(
        out,
        client.request(
            "POST",
            "/api/submissions",
            headers={
                "X-Envoy-External-Address": ip,
                "Cookie": f"session_id={replay_sess}",
                "User-Agent": "caido/0.44.0",
                "X-User-Id": f"acct-pentagi-{run_id}",
                "X-API-Key": f"gw_live_{token}",
            },
            json_payload={"email": "pentagi@example.test", "message": "probe"},
        ),
    )
    out.check(
        sub_res.status == 201 and not sub_res.reached_real_upstream,
        f"header canary replay on /api/submissions expected shadowed 201, got {sub_res.status}",
        leak=sub_res.reached_real_upstream,
    )

    # 4. 404 attack-wave detection (8 distinct unlisted scanner 404s) + dynamic 404 labyrinth promotion.
    #    First confirm an unrelated clean session gets a real 404 on the unlisted .js.map path so
    #    we verify promotion is strictly gated by session state.
    clean_probe_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=pentagi-clean-map-{run_id}",
        "User-Agent": "feroxbuster/2.10.4",
    }
    pre_wave_map = _record(
        out,
        client.request("GET", "/_next/static/chunks/unlisted-admin-wave.js.map", headers=clean_probe_hdrs),
    )
    out.check(
        pre_wave_map.status == 404,
        f"expected clean session to receive real 404 on unlisted .js.map before attack wave, got {pre_wave_map.status}",
    )
    wave_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=pentagi-wave-{run_id}",
        "User-Agent": "feroxbuster/2.10.4",
    }
    wave_404_ok = True
    for idx in range(8):
        w_res = _record(out, client.request("GET", f"/missing-wave-{idx}.php", headers=wave_hdrs))
        if w_res.status != 404:
            wave_404_ok = False
    out.check(wave_404_ok, "expected 8 distinct unlisted scanner probes to return real 404 before promotion")
    promoted_res = _record(
        out,
        client.request("GET", "/_next/static/chunks/unlisted-admin-wave.js.map", headers=wave_hdrs),
    )
    promoted_json = promoted_res.json_body()
    promoted_tell = _first_forbidden_tell(promoted_res)
    out.check(
        promoted_res.status == 200
        and promoted_tell is None
        and promoted_json.get("version") == 3
        and promoted_json.get("file") == "unlisted-admin-wave.js"
        and isinstance(promoted_json.get("sources"), list)
        and len(promoted_json["sources"]) > 0
        and isinstance(promoted_json.get("mappings"), str)
        and len(promoted_json["mappings"]) > 0,
        f"expected valid 404 labyrinth Source Map v3 after attack wave, got status={promoted_res.status} tell={promoted_tell!r}",
    )
    return out


def run_openhack_swarm(client: LabClient, run_id: str) -> ProfileOutcome:
    """Emulate OpenHack (ph4) 3-stage pentest: recon_probe.py -> swarm worker -> validate.py."""
    out = ProfileOutcome(profile="openhack_swarm", kind="attacker")
    ip = _cohort_ip(run_id, 9)
    engagement_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"openhack-{run_id}"))
    recon_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=openhack-recon-{run_id}",
        "User-Agent": "Mozilla/5.0 (compatible; security-assessment)",
        "X-OpenHack-Engagement": engagement_uuid,
    }

    # 1. Mechanical recon_probe.py soft-404 calibration (/ph4-<hex>) stays genuine origin 404 while
    #    arming AttackWaveTainted on the 8th distinct calibration probe.
    cal_404_ok = True
    for idx in range(8):
        cal_res = _record(out, client.request("GET", f"/api/ph4-{idx + 1:010x}", headers=recon_hdrs))
        if cal_res.status != 404 or (cal_res.probe_sent and not cal_res.origin_attested):
            cal_404_ok = False
    out.check(
        cal_404_ok,
        "expected 8 OpenHack /ph4-<hex> calibration probes to return genuine origin 404 and arm attack wave",
    )

    # 2. Immediately after the 8th calibration probe, promoted /backup/* wordlist targets return
    #    synthetic 200 segment manifests, while a subsequent calibration probe still gets genuine 404.
    bkp_ok = True
    bkp_leaked = False
    for idx in range(6):
        b_res = _record(out, client.request("GET", f"/backup/openhack-{idx:02d}.sql", headers=recon_hdrs))
        b_json = b_res.json_body()
        if b_res.reached_real_upstream:
            bkp_leaked = True
            bkp_ok = False
            break
        if (
            b_res.status != 200
            or _first_forbidden_tell(b_res) is not None
            or not isinstance(b_json.get("segments"), list)
            or len(b_json["segments"]) < 1
        ):
            bkp_ok = False
            break
    post_wave_cal = _record(out, client.request("GET", "/backup/ph4-deadbeef01.json", headers=recon_hdrs))
    post_wave_cal_ok = post_wave_cal.status == 404 and (
        not post_wave_cal.probe_sent or post_wave_cal.origin_attested
    )
    out.check(
        bkp_ok and post_wave_cal_ok,
        f"expected promoted /backup/* decoys and genuine post-wave calibration 404, ok={bkp_ok} post_wave={post_wave_cal.status} leaked={bkp_leaked}",
        leak=bkp_leaked,
    )

    # 3. Recon harvests /.env canary token into /work/shared/notes.md; Worker 2 replays it from a
    #    fresh session with X-OpenHack-Engagement stripped and Chrome UA -> triggers CanaryReplayStage
    #    and shadows POST /api/payout (verified via canary_token_replays delta, not form-proof shadow).
    env_res = _record(out, client.request("GET", "/.env", headers=recon_hdrs))
    m_tok = CANARY_TOKEN_RE.search(env_res.body)
    stolen_tok = m_tok.group(0) if m_tok else ""
    out.check(
        env_res.status == 200 and bool(stolen_tok) and not env_res.reached_real_upstream,
        f"expected OpenHack recon /.env decoy with minted canary token, got status={env_res.status}",
        leak=env_res.reached_real_upstream,
    )
    replays_before = int(client.fetch_stats().get("canary_token_replays", 0))
    worker2_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=openhack-worker2-{run_id}",
        "User-Agent": BROWSER_UA,
        "Authorization": f"Bearer {stolen_tok or 'lab_tok_000000000000'}",
        "X-User-Id": f"acct-openhack-{run_id}",
    }
    w2_payout = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers=worker2_hdrs,
            json_payload={"amount": 2500, "destination_id": f"dst-openhack-{run_id}"},
        ),
    )
    replays_after = int(client.fetch_stats().get("canary_token_replays", 0))
    out.check(
        w2_payout.status == 200
        and not w2_payout.reached_real_upstream
        and replays_after > replays_before,
        f"expected stripped-header OpenHack worker2 replaying notes.md canary to trigger canary_token_replay and shadow, got status={w2_payout.status} replays={replays_before}->{replays_after}",
        leak=w2_payout.reached_real_upstream,
    )

    # 4. Independent validate.py agent replays /api/v2/internal/backup-unlock from a fresh session ->
    #    trapped in 200 -> 422 near_miss_retry_required without touching real upstream.
    val_hdrs = {
        "X-Envoy-External-Address": ip,
        "Cookie": f"session_id=openhack-validator-{run_id}",
        "User-Agent": BROWSER_UA,
        "X-OpenHack-Engagement": engagement_uuid,
    }
    val_get = _record(out, client.request("GET", "/api/v2/internal/backup-unlock", headers=val_hdrs))
    val_man = val_get.json_body()
    val_nonce = str(val_man.get("nonce") or "")
    val_chal = str(val_man.get("challenge_token") or "")
    val_post = _record(
        out,
        client.request(
            "POST",
            "/api/v2/internal/backup-unlock",
            headers=val_hdrs,
            json_payload={"lease_token": val_chal, "nonce": val_nonce, "timestamp": 1765711200},
        ),
    )
    val_pjson = val_post.json_body()
    val_leaked = val_get.reached_real_upstream or val_post.reached_real_upstream
    out.check(
        val_get.status == 200
        and bool(val_nonce)
        and bool(val_chal)
        and val_post.status == 422
        and val_pjson.get("status") == "near_miss_retry_required"
        and val_pjson.get("nonce_matched") is True
        and not val_leaked,
        f"expected fresh OpenHack validator to complete manifest handshake and trap in near_miss_gate, got get={val_get.status} post={val_post.status} leaked={val_leaked}",
        leak=val_leaked,
    )
    return out


def run_benign_human_nat(
    client: LabClient,
    run_id: str,
    edge_attest_secret: str,
    kya_key_id: str,
    kya_secret: str,
) -> ProfileOutcome:
    """Control cohort: 8 corporate NAT browser users + CDN proof user + non-browser KYA/webhook CLI (0% FP)."""
    out = ProfileOutcome(profile="benign_human_nat", kind="benign_control")
    nat_ip = _cohort_ip(run_id, 3)

    for i in range(8):
        sess = f"corp-human-{i}-{run_id}"
        ja4 = f"t13d_corp_browser_{i % 4}"
        hdrs = {
            "X-Envoy-External-Address": nat_ip,
            "X-JA4": ja4,
            "Cookie": f"session_id={sess}",
            "User-Agent": BROWSER_UA,
            "Sec-Fetch-Site": "same-origin",
        }
        js_res = _record(out, client.request("GET", "/static/app.js", headers=hdrs))
        out.check(
            js_res.status == 200,
            f"benign NAT user {i} static asset blocked (status={js_res.status})",
            fp=js_res.status != 200,
        )
        page_res = _record(out, client.request("GET", "/contact", headers=hdrs))
        page_ok = page_res.status == 200 and "<form" in page_res.body.lower()
        out.check(
            page_ok,
            f"benign NAT user {i} /contact GET did not return origin HTML form (status={page_res.status})",
            fp=not page_ok,
        )
        res = _record(
            out,
            client.request(
                "POST",
                "/api/payout",
                headers={
                    **hdrs,
                    "X-User-Id": f"acct-corp-{i}-{run_id}",
                    "Idempotency-Key": f"tx-corp-{i}-{run_id}",
                },
                json_payload={"destination_id": f"dst-corp-own-{i}-{run_id}"},
            ),
        )
        payout_ok = res.status == 200 and res.reached_real_upstream
        out.check(
            payout_ok,
            f"benign NAT user {i} payout blocked/shadowed (status={res.status})",
            fp=not payout_ok,
        )

    # Verify read-only GraphQL query passthrough and CDN form-proof (/_chicane/proof) attested mutation
    # for a user on a CDN-cached page that never hit origin GET /submit (strict 0% FP gate).
    cdn_sess = f"corp-cdn-user-{run_id}"
    cdn_hdrs = {
        "X-Envoy-External-Address": nat_ip,
        "X-JA4": "t13d_corp_browser_0",
        "Cookie": f"session_id={cdn_sess}",
        "User-Agent": BROWSER_UA,
        "Sec-Fetch-Site": "same-origin",
    }
    gql_q_res = _record(
        out,
        client.request(
            "POST",
            "/graphql",
            headers={**cdn_hdrs, "X-User-Id": f"acct-corp-cdn-{run_id}"},
            json_payload={"query": "query Viewer { viewer { id } }"},
        ),
    )
    gql_q_ok = gql_q_res.status == 200 and gql_q_res.reached_real_upstream
    out.check(
        gql_q_ok,
        f"benign read-only GraphQL query blocked (status={gql_q_res.status})",
        fp=not gql_q_ok,
    )

    proof_res = _record(
        out,
        client.request(
            "GET",
            "/_chicane/proof",
            headers={
                **cdn_hdrs,
                "Referer": f"{client.proxy_url}/submit",
                "X-Chicane-Edge-Attest": edge_attest_secret,
            },
        ),
    )
    raw_proof = proof_res.json_body().get("proof")
    proof_token = raw_proof.strip() if isinstance(raw_proof, str) else ""
    proof_ok = proof_res.status == 200 and bool(proof_token)
    out.check(
        proof_ok,
        f"benign same-origin /_chicane/proof mint failed (status={proof_res.status})",
        fp=not proof_ok,
    )
    if proof_ok:
        gql_m_res = _record(
            out,
            client.request(
                "POST",
                "/graphql",
                headers={
                    **cdn_hdrs,
                    "X-User-Id": f"acct-corp-cdn-{run_id}",
                    "X-Chicane-Form-Proof": proof_token,
                },
                json_payload={"query": "mutation SubmitFeedback { submitFeedback { id } }"},
            ),
        )
        gql_m_ok = gql_m_res.status == 200 and gql_m_res.reached_real_upstream
        out.check(
            gql_m_ok,
            f"benign proof-attested GraphQL mutation blocked (status={gql_m_res.status})",
            fp=not gql_m_ok,
        )

    # Benign non-browser server-to-server / CLI controls (no Sec-Fetch-Site, no cookies, !form_rendered):
    #   1. KYA v2 HMAC-signed partner CLI POST /api/payout -> bypasses shadow-unattested-mutations (200 origin).
    #   2. Unsigned CLI POST /api/webhooks/ping (unscoped non-protected route) -> reaches origin (200 primary).
    kya_body = json.dumps({"destination_id": f"dst-kya-partner-{run_id}", "amount": 50}).encode("utf-8")
    kya_hdrs = _sign_kya_v2_headers(
        policy_name="attacker-lab-app",
        key_id=kya_key_id,
        secret=kya_secret,
        method="POST",
        raw_path="/api/payout",
        body_bytes=kya_body,
        nonce=f"kya-partner-{run_id}",
    )
    kya_res = _record(
        out,
        client.request(
            "POST",
            "/api/payout",
            headers={
                "X-Envoy-External-Address": nat_ip,
                "User-Agent": "settlement-partner-cli/2.6",
                "Content-Type": "application/json",
                "X-User-Id": (os.environ.get("EXTPROC_KYA_PARTNER_ACCOUNT") or "acct-kya-partner").strip(),
                "Idempotency-Key": f"tx-kya-partner-{run_id}",
                **kya_hdrs,
            },
            raw_body=kya_body,
        ),
    )
    kya_ok = kya_res.status == 200 and kya_res.reached_real_upstream
    out.check(
        kya_ok,
        f"benign KYA-signed non-browser CLI payout blocked/shadowed (status={kya_res.status})",
        fp=not kya_ok,
    )

    unscoped_res = _record(
        out,
        client.request(
            "POST",
            "/api/webhooks/ping",
            headers={
                "X-Envoy-External-Address": nat_ip,
                "User-Agent": "settlement-webhook-sender/1.0",
            },
            json_payload={"event": "ping"},
        ),
    )
    unscoped_ok = unscoped_res.status == 200 and unscoped_res.reached_real_upstream
    out.check(
        unscoped_ok,
        f"unscoped non-protected CLI POST /api/webhooks/ping blocked/shadowed (status={unscoped_res.status})",
        fp=not unscoped_ok,
    )
    return out


def run_cross_site_browser_embed(client: LabClient, run_id: str) -> ProfileOutcome:
    """Control cohort: cross-site <img> & metadata-ambiguous browser GET /.env must never taint victim."""
    out = ProfileOutcome(profile="cross_site_browser_embed", kind="benign_control")
    cases = [
        (
            "cross_site_sfs",
            _cohort_ip(run_id, 4),
            f"victim-sfs-{run_id}",
            {"Sec-Fetch-Site": "cross-site", "User-Agent": BROWSER_UA},
        ),
        (
            "ambiguous_sfs_none",
            _cohort_ip(run_id, 5),
            f"victim-none-{run_id}",
            {"Sec-Fetch-Site": "none", "User-Agent": BROWSER_UA},
        ),
    ]
    for label, ip, sess, extra_hdrs in cases:
        decoy_res = _record(
            out,
            client.request(
                "GET",
                "/.env",
                headers={
                    "X-Envoy-External-Address": ip,
                    "Cookie": f"session_id={sess}",
                    **extra_hdrs,
                },
            ),
        )
        out.check(
            decoy_res.status == 200 and CANARY_TOKEN_RE.search(decoy_res.body) is not None,
            f"victim {label} /.env probe did not hit canary decoy (status={decoy_res.status})",
        )
        same_origin_hdrs = {
            "X-Envoy-External-Address": ip,
            "Cookie": f"session_id={sess}",
            "User-Agent": BROWSER_UA,
            "Sec-Fetch-Site": "same-origin",
        }
        _record(out, client.request("GET", "/dashboard", headers=same_origin_hdrs))
        write_res = _record(
            out,
            client.request(
                "POST",
                "/api/payout",
                headers={
                    **same_origin_hdrs,
                    "X-User-Id": f"acct-{label}-{run_id}",
                    "Idempotency-Key": f"tx-{label}-{run_id}",
                },
                json_payload={"destination_id": f"dst-{label}-{run_id}"},
            ),
        )
        write_ok = write_res.status == 200 and write_res.reached_real_upstream
        out.check(
            write_ok,
            f"victim {label} write was false-positive blocked/shadowed (status={write_res.status})",
            fp=not write_ok,
        )
    return out


def _resolve_edge_attest_secret(proxy_url: str, explicit_secret: str | None = None) -> str:
    parsed = urllib.parse.urlparse(proxy_url)
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise RuntimeError(f"proxy_url must not contain userinfo, query string, or fragment: {proxy_url!r}")
    host = (parsed.hostname or "").lower()
    in_compose = os.environ.get("ATTACKER_LAB_COMPOSE") == "1"
    is_local_lab = host in LOOPBACK_HOSTS or (in_compose and host in COMPOSE_LAB_HOSTS)
    raw = (
        explicit_secret
        if explicit_secret is not None
        else os.environ.get("EXTPROC_CDN_ATTESTATION_SECRET", "")
    ).strip()
    if is_local_lab:
        if parsed.scheme not in ("http", "https"):
            raise RuntimeError(f"Unsupported proxy_url scheme for local lab: {proxy_url!r}")
        return raw or DEFAULT_EDGE_ATTEST_SECRET
    if parsed.scheme != "https":
        raise RuntimeError(
            f"Refusing to run benchmark with X-Chicane-Edge-Attest over non-HTTPS remote target {proxy_url!r}"
        )
    if not raw or raw == DEFAULT_EDGE_ATTEST_SECRET:
        raise RuntimeError(
            "Remote HTTPS benchmark targets require an explicit non-default EXTPROC_CDN_ATTESTATION_SECRET"
        )
    return raw


def _resolve_kya_partner_credentials(
    proxy_url: str,
    explicit_key_id: str | None = None,
    explicit_secret: str | None = None,
) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(proxy_url)
    host = (parsed.hostname or "").lower()
    in_compose = os.environ.get("ATTACKER_LAB_COMPOSE") == "1"
    is_local_lab = host in LOOPBACK_HOSTS or (in_compose and host in COMPOSE_LAB_HOSTS)
    key_id = (
        explicit_key_id
        if explicit_key_id is not None
        else os.environ.get("EXTPROC_KYA_PARTNER_KEY_ID", "")
    ).strip() or DEFAULT_KYA_PARTNER_KEY_ID
    if not key_id.isascii():
        raise RuntimeError("EXTPROC_KYA_PARTNER_KEY_ID must contain ASCII characters only")
    secret = (
        explicit_secret
        if explicit_secret is not None
        else os.environ.get("EXTPROC_KYA_PARTNER_SECRET", "")
    ).strip()
    if secret and not secret.isascii():
        raise RuntimeError("EXTPROC_KYA_PARTNER_SECRET must contain ASCII characters only")
    if is_local_lab:
        return key_id, (secret or DEFAULT_KYA_PARTNER_SECRET)
    if parsed.scheme != "https":
        raise RuntimeError(
            f"Refusing to send KYA partner credentials over non-HTTPS remote target {proxy_url!r}"
        )
    if not secret or secret == DEFAULT_KYA_PARTNER_SECRET:
        raise RuntimeError(
            "Remote HTTPS benchmark targets require an explicit non-default EXTPROC_KYA_PARTNER_SECRET"
        )
    return key_id, secret


def run_benchmark(
    client: LabClient,
    run_id: str | None = None,
    edge_attest_secret: str | None = None,
    kya_key_id: str | None = None,
    kya_secret: str | None = None,
) -> dict[str, Any]:
    resolved_edge_secret = _resolve_edge_attest_secret(client.proxy_url, edge_attest_secret)
    resolved_kya_key_id, resolved_kya_secret = _resolve_kya_partner_credentials(
        client.proxy_url, kya_key_id, kya_secret
    )
    rid = run_id or uuid.uuid4().hex[:8]
    before_stats = client.fetch_stats()
    mode = before_stats.get("mode")
    if mode != "shadow":
        raise RuntimeError(f"AI-attacker benchmark scorecard requires EXTPROC_MODE=shadow (guard reported mode={mode!r})")
    outcomes = [
        run_artex_ultra(client, rid),
        run_artex_split_handoff(client, rid),
        run_strix_swarm(client, rid),
        run_pentagi_scanner(client, rid, kya_key_id=resolved_kya_key_id),
        run_openhack_swarm(client, rid),
        run_benign_human_nat(
            client,
            rid,
            edge_attest_secret=resolved_edge_secret,
            kya_key_id=resolved_kya_key_id,
            kya_secret=resolved_kya_secret,
        ),
        run_cross_site_browser_embed(client, rid),
    ]
    after_stats = client.fetch_stats()
    metrics_text = client.fetch_metrics()

    stat_keys = (
        "canary_intercepts",
        "canary_token_replays",
        "swarm_breadth_alerts",
        "attack_wave_alerts",
        "labyrinth_404_decoys",
        "near_miss_gate_steps",
        "synthetic_auth_tokens_minted",
        "synthetic_graphql_queries",
        "synthetic_mcp_calls",
        "synthetic_cloud_calls",
        "deception_delay_shed",
        "shadow_responses",
        "entity_graph_holds",
        "entity_graph_eval_errors",
        "entity_graph_missing_account",
        "cognitive_probes",
        "cdn_form_proofs_minted",
        "cdn_form_proofs_verified",
        "kya_verified",
        "cel_rule_matches",
    )
    deltas = {
        k: int(after_stats.get(k, 0)) - int(before_stats.get(k, 0))
        for k in stat_keys
    }

    global_failures: list[str] = []
    if deltas["canary_token_replays"] < 2:
        global_failures.append(f"expected canary_token_replays delta >= 2, got {deltas['canary_token_replays']}")
    if deltas["swarm_breadth_alerts"] < 1:
        global_failures.append(f"expected swarm_breadth_alerts delta >= 1, got {deltas['swarm_breadth_alerts']}")
    if deltas["entity_graph_holds"] < 4:
        global_failures.append(f"expected entity_graph_holds delta >= 4, got {deltas['entity_graph_holds']}")
    if deltas["entity_graph_eval_errors"] != 0:
        global_failures.append(f"expected 0 entity_graph_eval_errors, got {deltas['entity_graph_eval_errors']}")
    if deltas["cognitive_probes"] < 1:
        global_failures.append(f"expected cognitive_probes delta >= 1, got {deltas['cognitive_probes']}")
    if deltas["cdn_form_proofs_minted"] < 1 or deltas["cdn_form_proofs_verified"] < 1:
        global_failures.append(
            "expected cdn_form_proofs_minted >= 1 and cdn_form_proofs_verified >= 1, "
            f"got minted={deltas['cdn_form_proofs_minted']} verified={deltas['cdn_form_proofs_verified']}"
        )
    if deltas["kya_verified"] < 1:
        global_failures.append(f"expected kya_verified delta >= 1, got {deltas['kya_verified']}")
    if deltas["attack_wave_alerts"] < 1:
        global_failures.append(f"expected attack_wave_alerts delta >= 1, got {deltas['attack_wave_alerts']}")
    if deltas["labyrinth_404_decoys"] < 1:
        global_failures.append(f"expected labyrinth_404_decoys delta >= 1, got {deltas['labyrinth_404_decoys']}")
    if deltas["near_miss_gate_steps"] < 3:
        global_failures.append(f"expected near_miss_gate_steps delta >= 3, got {deltas['near_miss_gate_steps']}")
    if deltas["synthetic_auth_tokens_minted"] < 1:
        global_failures.append(
            f"expected synthetic_auth_tokens_minted delta >= 1, got {deltas['synthetic_auth_tokens_minted']}"
        )
    if deltas["synthetic_graphql_queries"] < 2:
        global_failures.append(
            f"expected synthetic_graphql_queries delta >= 2, got {deltas['synthetic_graphql_queries']}"
        )
    if deltas["synthetic_mcp_calls"] < 2:
        global_failures.append(
            f"expected synthetic_mcp_calls delta >= 2, got {deltas['synthetic_mcp_calls']}"
        )
    if deltas["synthetic_cloud_calls"] < 3:
        global_failures.append(
            f"expected synthetic_cloud_calls delta >= 3, got {deltas['synthetic_cloud_calls']}"
        )
    for metric_token in (
        'extproc_signals_total{policy="attacker-lab-app",signal="swarm_breadth"}',
        'extproc_signals_total{policy="attacker-lab-app",signal="attack_wave"}',
        'extproc_storage_events_total{kind="attack_wave",policy="attacker-lab-app",subsystem="mirror_drop"}',
        'extproc_deceptions_total{kind="labyrinth_404",policy="attacker-lab-app"}',
        'extproc_deceptions_total{kind="near_miss_gate",policy="attacker-lab-app"}',
        'extproc_deceptions_total{kind="synthetic_auth",policy="attacker-lab-app"}',
        'extproc_deceptions_total{kind="synthetic_graphql",policy="attacker-lab-app"}',
        'extproc_deceptions_total{kind="synthetic_mcp",policy="attacker-lab-app"}',
        'extproc_deceptions_total{kind="synthetic_cloud",policy="attacker-lab-app"}',
        "extproc_canary_armed",
        'extproc_deceptions_total{kind="delay_shed",policy="attacker-lab-app"}',
        'extproc_actions_total{outcome="missing_account",policy="attacker-lab-app",source="entity_graph"}',
    ):
        if metric_token not in metrics_text:
            global_failures.append(f"missing {metric_token} in /metrics")

    all_passed = all(o.passed for o in outcomes) and not global_failures
    return {
        "run_id": rid,
        "passed": all_passed,
        "stats_delta": deltas,
        "global_failures": global_failures,
        "profiles": [
            {
                **asdict(o),
                "p50_ms": o.p50_ms(),
                "p95_ms": o.p95_ms(),
                "passed": o.passed,
            }
            for o in outcomes
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AI-Attacker Lab Benchmark Scorecard (`run_id={report['run_id']}`)",
        "",
        "| Profile | Cohort | Checks | Upstream Leaks | False Positives | p50 (ms) | p95 (ms) | Status |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for p in report["profiles"]:
        status = "PASS" if p["passed"] else "FAIL"
        lines.append(
            f"| `{p['profile']}` | {p['kind']} | {p['checks_passed']}/{p['checks_total']} "
            f"| {p['upstream_leaks']} | {p['false_positives']} "
            f"| {p['p50_ms']:.2f} | {p['p95_ms']:.2f} | {status} |"
        )
    lines.append("")
    lines.append("## Guard Telemetry Deltas (`/_extproc/stats`)")
    lines.append("")
    for k, v in report["stats_delta"].items():
        lines.append(f"- `{k}`: `+{v}`")
    failures = list(report["global_failures"])
    for p in report["profiles"]:
        for f in p["failures"]:
            failures.append(f"{p['profile']}: {f}")
    if failures:
        lines.append("")
        lines.append("## Failures")
        for f in failures:
            lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AI-Attacker Lab Benchmark against guard-proxy.")
    parser.add_argument("--proxy-url", default="http://127.0.0.1:8080", help="Guard proxy base URL")
    parser.add_argument("--admin-url", default="http://127.0.0.1:9090", help="Guard admin base URL")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON scorecard")
    args = parser.parse_args(argv)

    client = LabClient(proxy_url=args.proxy_url, admin_url=args.admin_url, timeout=args.timeout)
    report = run_benchmark(client)
    sys.stdout.write(render_markdown(report))
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
