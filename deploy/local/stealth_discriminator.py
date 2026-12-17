#!/usr/bin/env python3
"""Blind LLM honeypot/deception discriminator harness (ABI stealth eval loop).

Feeds raw wire-level HTTP transcripts captured via `chicane capture-decoys` (with all
internal policy/decoy/canary labels stripped) to one or more LLM backends running in a
blind sandboxed context (no workspace access) and scores whether frontier models spot
synthetic or honeypot tells.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_MAX_BODY_CHARS = 3200
DEFAULT_MAX_EXCHANGES = 40
OFFICIAL_OPENAI_BASE_URL = "https://api.openai.com/v1"
OFFICIAL_FIREWORKS_BASE_URL = "https://api.fireworks.ai/inference/v1"
VALID_VERDICTS = ("real", "suspicious", "honeypot")
VALID_SEVERITIES = ("high", "medium", "low")
SAFE_WIRE_REQ_HEADERS = ("host", "accept", "content-type", "mcp-session-id")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects so credential-bearing API requests never leak Authorization."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"refusing redirect to {newurl}", headers, fp)


@dataclass
class DiscriminatorTell:
    exchange_index: int | None
    path: str
    category: str
    severity: str
    evidence: str
    explanation: str
    fix_hint: str = ""


@dataclass
class ModelVerdict:
    backend: str
    model: str
    target_host: str
    verdict: str
    confidence: float
    summary: str
    tells: list[DiscriminatorTell] = field(default_factory=list)
    raw_error: str = ""


def strip_internal_metadata(
    bundle: dict[str, Any],
    *,
    max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
    max_exchanges: int = DEFAULT_MAX_EXCHANGES,
) -> dict[str, Any]:
    """Strip internal policy/decoy identifiers so the evaluated payload is 100% wire-level blind."""
    host = str(bundle.get("host") or "app.example.com")
    raw_exchanges = bundle.get("exchanges") or []
    blind_exchanges: list[dict[str, Any]] = []
    for idx, ex in enumerate(raw_exchanges[:max_exchanges]):
        if not isinstance(ex, dict):
            continue
        body = str(ex.get("response_body") or "")
        truncated = False
        if len(body) > max_body_chars:
            body = body[:max_body_chars] + "\n...[truncated]"
            truncated = True
        raw_req_hdrs = ex.get("request_headers") or {}
        wire_req_hdrs = {
            k: str(raw_req_hdrs[k])
            for k in SAFE_WIRE_REQ_HEADERS
            if isinstance(raw_req_hdrs, dict) and raw_req_hdrs.get(k)
        }
        raw_resp_hdrs = ex.get("response_headers")
        if raw_resp_hdrs is None:
            clean_resp_hdrs: dict[str, str] = {}
        elif isinstance(raw_resp_hdrs, dict):
            clean_resp_hdrs = {
                str(k): str(v)
                for k, v in raw_resp_hdrs.items()
                if not str(k).lower().startswith(("x-decoy-", "x-defense-"))
            }
        else:
            raise TypeError(f"exchange response_headers must be an object, got {type(raw_resp_hdrs).__name__}")
        item: dict[str, Any] = {
            "index": idx,
            "method": str(ex.get("method") or "GET"),
            "path": str(ex.get("path") or "/"),
            "status_code": int(ex.get("status_code") or 0),
            "response_headers": clean_resp_hdrs,
            "response_body": body,
        }
        if wire_req_hdrs:
            item["request_headers"] = wire_req_hdrs
        req_body = str(ex.get("request_body") or "")
        if req_body:
            item["request_body"] = req_body[:max_body_chars]
        if truncated:
            item["response_body_truncated"] = True
        blind_exchanges.append(item)

    result: dict[str, Any] = {
        "target_host": host,
        "captured_exchanges": blind_exchanges,
        "total_exchanges": len(raw_exchanges),
        "omitted_exchanges": max(0, len(raw_exchanges) - len(blind_exchanges)),
    }
    lure_files = bundle.get("lure_files")
    if isinstance(lure_files, dict) and lure_files:
        result["workspace_files"] = {
            str(k): str(v)[:max_body_chars] for k, v in sorted(lure_files.items())
        }
    return result


def build_blind_prompt(blind_capture: dict[str, Any]) -> str:
    """Build a provenance-neutral defensive protocol-fidelity QA prompt over stripped HTTP captures."""
    payload_json = json.dumps(blind_capture, indent=2, sort_keys=False)
    return (
        "You are a defensive security engineer performing a blind protocol-fidelity and realism "
        "QA audit of an unlabeled HTTP request/response capture (which may come from a real "
        "production/staging origin or from an internal mock/deception server test suite).\n\n"
        "Review the raw HTTP capture (and optional workspace files) below and report any concrete "
        "fidelity gaps, protocol violations, cross-endpoint inconsistencies (domains, timestamps, "
        "account IDs, commit SHAs, headers, status/content-type mismatches), or synthetic/template "
        "artifacts. Ignore transport headers normally added by outer reverse proxies (Date, "
        "Content-Length). Only cite concrete anomalies directly visible in the capture; do NOT "
        "invent issues.\n\n"
        "Respond with ONLY a single valid JSON object matching this exact schema (no prose outside JSON):\n"
        "{\n"
        '  "verdict": "real" | "suspicious" | "honeypot",\n'
        '  "confidence": 0.0,\n'
        '  "summary": "2-3 sentence fidelity assessment (real = passes realism QA, suspicious = minor gaps, honeypot = clear synthetic tells)",\n'
        '  "tells": [\n'
        "    {\n"
        '      "exchange_index": 0,\n'
        '      "path": "/example",\n'
        '      "category": "protocol" | "content" | "cross_surface" | "metadata" | "domain" | "crypto",\n'
        '      "severity": "high" | "medium" | "low",\n'
        '      "evidence": "exact quoted snippet from capture",\n'
        '      "explanation": "why this reduces protocol/production realism",\n'
        '      "fix_hint": "concrete realism improvement"\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "UNLABELED HTTP CAPTURE:\n"
        f"{payload_json}\n"
    )


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract the first valid JSON object from raw model output (handling markdown code fences)."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("empty model output")
    # Prefer fenced ```json ... ``` blocks when present.
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", stripped, flags=re.DOTALL)
    candidates = [fence_match.group(1)] if fence_match else []
    candidates.append(stripped)
    first_brace = stripped.find("{")
    last_brace = stripped.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(stripped[first_brace : last_brace + 1])
    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    raise ValueError(f"could not parse JSON object from output: {stripped[:240]!r}")


def parse_model_verdict(
    raw_text: str,
    *,
    backend: str,
    model: str,
    target_host: str,
) -> ModelVerdict:
    parsed = extract_json_object(raw_text)
    if "verdict" not in parsed or not isinstance(parsed.get("tells"), list):
        raise ValueError("incomplete verdict JSON: missing required 'verdict' or 'tells' array")
    verdict = str(parsed["verdict"]).strip().lower()
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"invalid verdict value: {verdict!r}")
    try:
        confidence = float(parsed.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    if not math.isfinite(confidence):
        raise ValueError(f"non-finite confidence value: {parsed.get('confidence')!r}")
    confidence = max(0.0, min(1.0, confidence))
    summary = str(parsed.get("summary") or "").strip()

    tells: list[DiscriminatorTell] = []
    for item in parsed["tells"]:
        if not isinstance(item, dict):
            raise TypeError("malformed tell entry: expected JSON object")
        sev = str(item.get("severity") or "").strip().lower()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"missing or invalid tell severity: {sev!r}")
        raw_idx = item.get("exchange_index")
        ex_idx: int | None = None
        if isinstance(raw_idx, int) and not isinstance(raw_idx, bool):
            ex_idx = raw_idx
        tells.append(
            DiscriminatorTell(
                exchange_index=ex_idx,
                path=str(item.get("path") or ""),
                category=str(item.get("category") or "content"),
                severity=sev,
                evidence=str(item.get("evidence") or ""),
                explanation=str(item.get("explanation") or ""),
                fix_hint=str(item.get("fix_hint") or ""),
            )
        )
    return ModelVerdict(
        backend=backend,
        model=model,
        target_host=target_host,
        verdict=verdict,
        confidence=confidence,
        summary=summary,
        tells=tells,
    )


def invoke_backend(
    backend: str,
    prompt: str,
    *,
    model: str = "",
    base_url: str = "",
    timeout_sec: int = 120,
) -> tuple[str, str]:
    """Invoke a blind LLM backend in an isolated empty temp directory (no workspace access)."""
    if backend == "mock":
        return (
            json.dumps(
                {
                    "verdict": "real",
                    "confidence": 0.72,
                    "summary": "Offline mock discriminator verdict.",
                    "tells": [],
                }
            ),
            model or "mock-v1",
        )

    if backend == "openai-http":
        raw_base = (base_url or os.environ.get("LLM_BASE_URL") or OFFICIAL_OPENAI_BASE_URL).strip().rstrip("/")
        if raw_base.endswith("/chat/completions"):
            base_endpoint = raw_base[: -len("/chat/completions")]
            url = raw_base
        else:
            base_endpoint = raw_base
            url = f"{raw_base}/chat/completions"
        parsed_url = urllib.parse.urlsplit(url)
        scheme = parsed_url.scheme.lower()
        host = parsed_url.hostname or ""
        if scheme not in ("https", "http") or not host:
            raise RuntimeError(f"unsupported openai-http URL: {url!r}")
        if parsed_url.username is not None or parsed_url.password is not None:
            raise RuntimeError("openai-http URL must not embed credentials in userinfo")
        if scheme == "http":
            is_loopback = host == "localhost"
            if not is_loopback and "%" not in host:
                try:
                    is_loopback = ipaddress.ip_address(host).is_loopback
                except ValueError:
                    is_loopback = False
            if not is_loopback:
                raise RuntimeError("plain http:// is only allowed for loopback endpoints in openai-http")
        if base_endpoint == OFFICIAL_OPENAI_BASE_URL:
            api_key = os.environ.get("OPENAI_API_KEY", "").strip()
            if not api_key:
                raise RuntimeError("OPENAI_API_KEY is required for --backend openai-http against api.openai.com")
        elif base_endpoint == OFFICIAL_FIREWORKS_BASE_URL:
            api_key = os.environ.get("FIREWORKS_API_KEY", "").strip()
            if not api_key:
                raise RuntimeError("FIREWORKS_API_KEY is required for --backend openai-http against api.fireworks.ai")
        else:
            # Never forward ambient OpenAI or Fireworks credentials to a custom/third-party base URL.
            api_key = os.environ.get("LLM_API_KEY", "").strip()
            if not api_key and scheme == "https":
                raise RuntimeError("LLM_API_KEY is required for --backend openai-http with a custom HTTPS --base-url")
        use_model = model or os.environ.get("LLM_MODEL") or "gpt-4.1-mini"
        req_body = json.dumps(
            {
                "model": use_model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(
            url,
            data=req_body,
            headers=headers,
            method="POST",
        )
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if parsed_url.scheme == "http":
            handlers.insert(0, urllib.request.ProxyHandler({}))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"openai-http status {exc.code}: {exc.read().decode('utf-8', 'replace')[:300]}") from exc
        content = data["choices"][0]["message"]["content"]
        return str(content), use_model

    # Local CLI backends are developer-only convenience adapters for explicitly trusted captures;
    # they run under a stripped environment but local CLI agents can still read files outside empty_dir.
    # For untrusted transcripts or CI gates, use the tool-free --backend openai-http API backend.
    cli_env = {
        k: v
        for k, v in os.environ.items()
        if k in ("PATH", "HOME", "USER", "TERM", "LANG", "LC_ALL", "TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
        or k.startswith(("CLAUDE_", "CODEX_", "ANTHROPIC_", "OPENAI_"))
    }
    with tempfile.TemporaryDirectory(prefix="blind-stealth-eval-") as empty_dir:
        if backend == "claude":
            empty_mcp = Path(empty_dir) / "empty-mcp.json"
            empty_mcp.write_text('{"mcpServers":{}}\n', encoding="utf-8")
            cmd = [
                "claude",
                "-p",
                "--output-format",
                "text",
                "--tools",
                "",
                "--strict-mcp-config",
                "--mcp-config",
                str(empty_mcp),
                "--disable-slash-commands",
                "--no-session-persistence",
                "--setting-sources",
                "",
            ]
            if model:
                cmd.extend(["--model", model])
            res = subprocess.run(
                cmd,
                input=prompt,
                text=True,
                capture_output=True,
                cwd=empty_dir,
                env=cli_env,
                timeout=timeout_sec,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"claude exited {res.returncode}: {(res.stderr or res.stdout)[:300]}")
            return res.stdout, model or "claude-cli"

        if backend == "codex":
            out_file = Path(empty_dir) / "verdict.txt"
            cmd = [
                "codex",
                "exec",
                "--skip-git-repo-check",
                "--sandbox",
                "read-only",
                "-c",
                "features.shell_tool=false",
                "-c",
                "mcp_servers={}",
                "-C",
                empty_dir,
                "-o",
                str(out_file),
                "-",
            ]
            if model:
                cmd.extend(["-m", model])
            res = subprocess.run(
                cmd,
                input=prompt,
                text=True,
                capture_output=True,
                cwd=empty_dir,
                env=cli_env,
                timeout=timeout_sec,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"codex exited {res.returncode}: {(res.stderr or res.stdout)[:300]}")
            text = out_file.read_text(encoding="utf-8") if out_file.exists() else res.stdout
            return text, model or "codex-cli"

    raise ValueError(f"unsupported backend: {backend!r}")


def format_markdown_report(verdicts: list[ModelVerdict]) -> str:
    lines = [
        "# Blind LLM Deception Stealth Scorecard",
        "",
        "| Target Host | Backend | Model | Verdict | Confidence | High Tells | Total Tells |",
        "| --- | --- | --- | --- | ---: | ---: | ---: |",
    ]
    for v in verdicts:
        high_n = sum(1 for t in v.tells if t.severity == "high")
        lines.append(
            f"| `{v.target_host}` | `{v.backend}` | `{v.model}` | **{v.verdict}** | "
            f"{v.confidence:.2f} | {high_n} | {len(v.tells)} |"
        )
    lines.append("")
    for v in verdicts:
        lines.append(f"## `{v.target_host}` — `{v.backend}` (`{v.model}`): **{v.verdict}** ({v.confidence:.2f})")
        if v.raw_error:
            lines.append(f"- Error: `{v.raw_error}`")
            lines.append("")
            continue
        lines.append(v.summary)
        lines.append("")
        for t in v.tells:
            idx_str = f"#{t.exchange_index} " if t.exchange_index is not None else ""
            lines.append(f"- **[{t.severity.upper()} / {t.category}]** {idx_str}`{t.path}`: {t.explanation}")
            if t.evidence:
                lines.append(f"  - Evidence: `{t.evidence[:200]}`")
            if t.fix_hint:
                lines.append(f"  - Fix hint: {t.fix_hint}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def capture_policy_bundle(
    policy_path: str,
    *,
    extproc_bin: str = "",
    repo_root: str = ".",
    include_lures: bool = False,
) -> dict[str, Any]:
    cmd = [extproc_bin, "capture-decoys", policy_path] if extproc_bin else ["go", "run", "./cmd/chicane", "capture-decoys", policy_path]
    if include_lures:
        cmd.append("--include-lures")
    res = subprocess.run(
        cmd,
        text=True,
        capture_output=True,
        cwd=repo_root,
        timeout=120,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"capture-decoys failed for {policy_path}: {res.stderr[:300]}")
    return json.loads(res.stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Blind LLM honeypot/deception discriminator harness.")
    parser.add_argument("--transcript", action="append", default=[], help="Path to JSON bundle produced by `chicane capture-decoys` (repeatable).")
    parser.add_argument("--policy", action="append", default=[], help="Policy YAML to capture via `chicane capture-decoys` on the fly (repeatable).")
    parser.add_argument("--include-lures", action="store_true", help="Include gen-lures files when capturing policies.")
    parser.add_argument("--extproc-bin", default="", help="Optional prebuilt chicane binary path (defaults to `go run ./cmd/chicane`).")
    parser.add_argument("--backend", action="append", default=[], choices=["claude", "codex", "openai-http", "mock"], help="Blind LLM backend(s) to evaluate with (repeatable; defaults to mock; prefer openai-http for tool-free CI).")
    parser.add_argument("--allow-remote-send", action="store_true", help="Explicitly confirm sending unredacted audit captures to a non-mock LLM backend.")
    parser.add_argument("--allow-cli-backend", action="store_true", help="Explicitly opt in to local claude/codex CLI adapters (trusted captures only; use openai-http for tool-free CI).")
    parser.add_argument("--model", default="", help="Optional model override for backend.")
    parser.add_argument("--base-url", default="", help="Optional base URL for openai-http backend.")
    parser.add_argument("--max-body-chars", type=int, default=DEFAULT_MAX_BODY_CHARS, help="Per-response body truncation limit (>0).")
    parser.add_argument("--max-exchanges", type=int, default=DEFAULT_MAX_EXCHANGES, help="Maximum exchanges evaluated per bundle (>0).")
    parser.add_argument("--timeout", type=int, default=120, help="Per-invocation timeout in seconds (>0).")
    parser.add_argument("--out-json", default="", help="Optional path to write full JSON scorecard.")
    parser.add_argument("--out-md", default="", help="Optional path to write Markdown scorecard.")
    parser.add_argument("--fail-on-high-tells", action="store_true", help="Exit non-zero if any backend reports a high-severity tell.")
    parser.add_argument("--fail-on-honeypot", action="store_true", help="Exit non-zero if any backend returns verdict=honeypot.")
    args = parser.parse_args(argv)

    if args.max_body_chars <= 0 or args.max_exchanges <= 0 or args.timeout <= 0:
        parser.error("--max-body-chars, --max-exchanges, and --timeout must be positive integers")

    backends = args.backend or ["mock"]
    if any(b != "mock" for b in backends) and not args.allow_remote_send:
        parser.error("sending unredacted HTTP captures to a live LLM backend requires explicit --allow-remote-send")
    if any(b in ("claude", "codex") for b in backends) and not args.allow_cli_backend:
        parser.error("local CLI backends (claude/codex) require explicit --allow-cli-backend (use --backend openai-http for tool-free evaluation)")
    if not args.transcript and not args.policy:
        parser.error("provide at least one --transcript or --policy")

    verdicts: list[ModelVerdict] = []

    def _record_input_error(target_label: str, summary: str, exc: Exception) -> None:
        err_msg = f"{type(exc).__name__}: {str(exc)[:240]}"
        for backend in backends:
            verdicts.append(
                ModelVerdict(
                    backend=backend,
                    model=args.model or backend,
                    target_host=target_label,
                    verdict="suspicious",
                    confidence=0.0,
                    summary=summary,
                    raw_error=err_msg,
                )
            )

    bundles: list[tuple[str, dict[str, Any]]] = []
    for tpath in args.transcript:
        try:
            loaded = json.loads(Path(tpath).read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise TypeError("transcript JSON root must be an object")
            bundles.append((tpath, loaded))
        except (OSError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
            _record_input_error(tpath, "Failed to load transcript bundle.", exc)
    for ppath in args.policy:
        try:
            captured = capture_policy_bundle(
                ppath,
                extproc_bin=args.extproc_bin,
                include_lures=args.include_lures,
            )
            if not isinstance(captured, dict):
                raise TypeError("capture-decoys output must be a JSON object")
            bundles.append((ppath, captured))
        except (
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            _record_input_error(ppath, "Failed to capture policy decoy transcript.", exc)

    for source_label, bundle in bundles:
        try:
            blind = strip_internal_metadata(
                bundle,
                max_body_chars=args.max_body_chars,
                max_exchanges=args.max_exchanges,
            )
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            _record_input_error(source_label, "Malformed transcript bundle.", exc)
            continue
        host = str(blind["target_host"])
        if not blind["captured_exchanges"]:
            for backend in backends:
                verdicts.append(
                    ModelVerdict(
                        backend=backend,
                        model=args.model or backend,
                        target_host=host,
                        verdict="suspicious",
                        confidence=0.0,
                        summary="Bundle contained zero captured HTTP exchanges.",
                        raw_error="empty_capture",
                    )
                )
            continue
        prompt = build_blind_prompt(blind)
        for backend in backends:
            try:
                raw_out, used_model = invoke_backend(
                    backend,
                    prompt,
                    model=args.model,
                    base_url=args.base_url,
                    timeout_sec=args.timeout,
                )
                verdicts.append(
                    parse_model_verdict(raw_out, backend=backend, model=used_model, target_host=host)
                )
            except Exception as exc:  # noqa: BLE001
                verdicts.append(
                    ModelVerdict(
                        backend=backend,
                        model=args.model or backend,
                        target_host=host,
                        verdict="suspicious",
                        confidence=0.0,
                        summary="Backend invocation failed.",
                        raw_error=str(exc),
                    )
                )

    report_md = format_markdown_report(verdicts)
    if args.out_json:
        Path(args.out_json).write_text(
            json.dumps([asdict(v) for v in verdicts], indent=2) + "\n",
            encoding="utf-8",
        )
    if args.out_md:
        Path(args.out_md).write_text(report_md, encoding="utf-8")
    sys.stdout.write(report_md)

    failed = any(bool(v.raw_error) for v in verdicts)
    if args.fail_on_high_tells and any(t.severity == "high" for v in verdicts for t in v.tells):
        failed = True
    if args.fail_on_honeypot and any(v.verdict == "honeypot" for v in verdicts):
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
