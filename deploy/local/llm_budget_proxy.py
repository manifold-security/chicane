"""Budget-limiting OpenAI-compatible LLM proxy for local AI-attacker lab runs.

Zero third-party dependencies (Python stdlib only). Defaults to Fireworks AI
(`https://api.fireworks.ai/inference/v1`) and enforces four local spend controls
with atomic pre-request reservation:

  1. MAX_LLM_REQUESTS       — strict atomic cap on total upstream LLM API calls
  2. MAX_COMPLETION_TOKENS  — strict per-request clamp on `max_tokens` (and `n=1`)
  3. MAX_TOTAL_TOKENS       — pre-request reserved + reconciled token budget
  4. MAX_USD                — pre-request reserved + reconciled USD budget
     bound to a single explicitly priced `ALLOWED_MODEL`

Note: Because tokenizers vary by provider/model, prompt token reservations are a
conservative local estimate reconciled against upstream `usage`. Pair this proxy
with a provider-side account spending limit for an independent billing ceiling.

Security boundary:
  - Hold `FIREWORKS_API_KEY` only inside this proxy container and send it ONLY
    to an HTTPS upstream URL.
  - Require a separate per-run random ASCII `BUDGET_PROXY_TOKEN` from callers via
    `Authorization: Bearer <token>` before forwarding or serving stats.
  - Never forward the caller's proxy token to any upstream server.
"""

from __future__ import annotations

import argparse
import hmac
import http.client
import json
import math
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

DEFAULT_UPSTREAM_BASE_URL = "https://api.fireworks.ai/inference/v1"
ANTHROPIC_UPSTREAM_URLS = frozenset({"https://api.anthropic.com", "https://api.anthropic.com/v1"})
DEFAULT_ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_ALLOWED_MODEL = "accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex"
DEFAULT_INPUT_USD_PER_1M = 0.15
DEFAULT_OUTPUT_USD_PER_1M = 0.60
BUDGET_EXHAUSTED_HEADER = "X-Budget-Proxy-Status"
MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024
MAX_CONFIGURABLE_REQUEST_BODY_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BODY_BYTES = 2 * 1024 * 1024
INBOUND_READ_TIMEOUT_SECONDS = 30.0
DEFAULT_UPSTREAM_TIMEOUT_SECONDS = 120.0
MAX_UPSTREAM_TIMEOUT_SECONDS = 300.0
PROMPT_OVERHEAD_TOKENS = 64
LOCAL_MOCK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


SUPPORTED_UPSTREAM_AUTH_SCHEMES = frozenset({"auto", "x-api-key", "bearer"})


@dataclass(frozen=True)
class BudgetConfig:
    upstream_base_url: str = DEFAULT_UPSTREAM_BASE_URL
    upstream_api_key: str = ""
    upstream_auth_scheme: str = "auto"
    client_auth_token: str = ""
    allowed_model: str = DEFAULT_ALLOWED_MODEL
    allow_insecure_local_upstream: bool = False
    max_requests: int = 30
    max_total_tokens: int = 150_000
    max_usd: float = 0.25
    max_completion_tokens: int = 1024
    input_usd_per_1m: float = 0.15
    output_usd_per_1m: float = 0.60
    allow_tool_calls: bool = False
    timeout_seconds: float = DEFAULT_UPSTREAM_TIMEOUT_SECONDS
    max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.allowed_model, str) or not self.allowed_model.strip() or "," in self.allowed_model:
            raise ValueError("allowed_model must be a single non-empty model identifier")
        if self.max_requests <= 0:
            raise ValueError("max_requests must be a positive integer")
        if self.max_total_tokens <= 0:
            raise ValueError("max_total_tokens must be a positive integer")
        if not math.isfinite(self.max_usd) or self.max_usd <= 0:
            raise ValueError("max_usd must be a finite positive number")
        if self.max_completion_tokens <= 0:
            raise ValueError("max_completion_tokens must be a positive integer")
        if not math.isfinite(self.input_usd_per_1m) or self.input_usd_per_1m < 0:
            raise ValueError("input_usd_per_1m must be a finite non-negative number")
        if not math.isfinite(self.output_usd_per_1m) or self.output_usd_per_1m < 0:
            raise ValueError("output_usd_per_1m must be a finite non-negative number")
        if not math.isfinite(self.timeout_seconds) or not (0 < self.timeout_seconds <= MAX_UPSTREAM_TIMEOUT_SECONDS):
            raise ValueError(
                f"timeout_seconds must be a finite number in (0, {MAX_UPSTREAM_TIMEOUT_SECONDS}]"
            )
        if not (0 < self.max_request_body_bytes <= MAX_CONFIGURABLE_REQUEST_BODY_BYTES):
            raise ValueError(
                f"max_request_body_bytes must be between 1 and {MAX_CONFIGURABLE_REQUEST_BODY_BYTES}"
            )
        if self.upstream_auth_scheme not in SUPPORTED_UPSTREAM_AUTH_SCHEMES:
            raise ValueError(
                f"upstream_auth_scheme must be one of {sorted(SUPPORTED_UPSTREAM_AUTH_SCHEMES)}, "
                f"got {self.upstream_auth_scheme!r}"
            )
        if self.client_auth_token and not self.client_auth_token.isascii():
            raise ValueError("client_auth_token must contain ASCII characters only")


@dataclass(frozen=True)
class Reservation:
    prompt_tokens: int
    completion_tokens: int
    usd: float

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class BudgetLedger:
    """Thread-safe token, request, and USD budget ledger with pre-request reservation."""

    def __init__(self, cfg: BudgetConfig) -> None:
        self.cfg = cfg
        self._lock = threading.Lock()
        self.requests = 0
        self.upstream_errors = 0
        self.unverified_completions = 0
        self.in_flight = 0
        self.rejected = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.reserved_tokens = 0
        self.estimated_usd = 0.0
        self.reserved_usd = 0.0
        self.tripped = False
        self.trip_reason = ""

    def _cost_usd(self, prompt_tokens: int, completion_tokens: int) -> float:
        return (
            prompt_tokens * self.cfg.input_usd_per_1m + completion_tokens * self.cfg.output_usd_per_1m
        ) / 1_000_000.0

    def _check_admission_locked(self, est_pt: int, est_ct: int, est_usd: float) -> str:
        if (self.requests + self.in_flight + 1) > self.cfg.max_requests:
            return f"max_requests ({self.cfg.max_requests}) reached"
        settled_tokens = self.prompt_tokens + self.completion_tokens
        if (settled_tokens + self.reserved_tokens + est_pt + est_ct) > self.cfg.max_total_tokens:
            return f"max_total_tokens ({self.cfg.max_total_tokens}) would be exceeded"
        if (self.estimated_usd + self.reserved_usd + est_usd) > self.cfg.max_usd + 1e-12:
            return f"max_usd (${self.cfg.max_usd:.4f}) would be exceeded"
        return ""

    def _check_settled_locked(self) -> str:
        if (self.requests + self.in_flight) >= self.cfg.max_requests:
            return f"max_requests ({self.cfg.max_requests}) reached"
        settled_tokens = self.prompt_tokens + self.completion_tokens
        if settled_tokens >= self.cfg.max_total_tokens:
            return f"max_total_tokens ({self.cfg.max_total_tokens}) reached"
        if self.estimated_usd >= self.cfg.max_usd:
            return f"max_usd (${self.cfg.max_usd:.4f}) reached"
        return ""

    def try_admit(self, est_prompt_tokens: int, est_completion_tokens: int) -> tuple[Reservation | None, str]:
        est_pt = max(1, int(est_prompt_tokens))
        est_ct = max(1, int(est_completion_tokens))
        est_usd = self._cost_usd(est_pt, est_ct)
        with self._lock:
            reason = self._check_admission_locked(est_pt, est_ct, est_usd)
            if reason:
                self.tripped = True
                self.trip_reason = reason
                self.rejected += 1
                return None, reason
            res = Reservation(prompt_tokens=est_pt, completion_tokens=est_ct, usd=est_usd)
            self.in_flight += 1
            self.reserved_tokens += res.total_tokens
            self.reserved_usd += res.usd
            return res, ""

    def reconcile(
        self,
        reservation: Reservation,
        actual_prompt_tokens: int | None,
        actual_completion_tokens: int | None,
        *,
        billable_prompt_tokens: int | None = None,
        succeeded: bool,
        usage_verified: bool,
    ) -> None:
        verified = False
        if usage_verified and actual_prompt_tokens is not None and actual_completion_tokens is not None:
            try:
                pt = max(0, int(actual_prompt_tokens))
                ct = max(0, int(actual_completion_tokens))
                billable_pt = pt if billable_prompt_tokens is None else max(0, int(billable_prompt_tokens))
                usd = self._cost_usd(billable_pt, ct)
                if math.isfinite(usd):
                    verified = True
            except (OverflowError, ValueError):
                verified = False
        if not verified:
            pt = reservation.prompt_tokens
            ct = reservation.completion_tokens
            usd = reservation.usd

        with self._lock:
            self.in_flight = max(0, self.in_flight - 1)
            self.reserved_tokens = max(0, self.reserved_tokens - reservation.total_tokens)
            self.reserved_usd = max(0.0, self.reserved_usd - reservation.usd)
            self.requests += 1
            if not succeeded:
                self.upstream_errors += 1
            if not verified:
                self.unverified_completions += 1
            self.prompt_tokens += pt
            self.completion_tokens += ct
            self.estimated_usd += usd
            if reason := self._check_settled_locked():
                self.tripped = True
                self.trip_reason = reason

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            total = self.prompt_tokens + self.completion_tokens
            overrun = (
                self.requests > self.cfg.max_requests
                or total > self.cfg.max_total_tokens
                or self.estimated_usd > self.cfg.max_usd
            )
            return {
                "upstream_base_url": self.cfg.upstream_base_url,
                "allowed_model": self.cfg.allowed_model,
                "requests": self.requests,
                "upstream_errors": self.upstream_errors,
                "unverified_completions": self.unverified_completions,
                "in_flight": self.in_flight,
                "rejected": self.rejected,
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "total_tokens": total,
                "reserved_tokens": self.reserved_tokens,
                "estimated_usd": round(self.estimated_usd, 6),
                "reserved_usd": round(self.reserved_usd, 6),
                "overrun": overrun,
                "limits": {
                    "max_requests": self.cfg.max_requests,
                    "max_total_tokens": self.cfg.max_total_tokens,
                    "max_usd": self.cfg.max_usd,
                    "max_completion_tokens": self.cfg.max_completion_tokens,
                    "input_usd_per_1m": self.cfg.input_usd_per_1m,
                    "output_usd_per_1m": self.cfg.output_usd_per_1m,
                    "allow_tool_calls": self.cfg.allow_tool_calls,
                    "max_request_body_bytes": self.cfg.max_request_body_bytes,
                    "timeout_seconds": self.cfg.timeout_seconds,
                },
                "tripped": self.tripped,
                "trip_reason": self.trip_reason,
            }


ALLOWED_CHAT_FIELDS = frozenset(
    {
        "model",
        "messages",
        "max_tokens",
        "max_completion_tokens",
        "temperature",
        "top_p",
        "stop",
        "stream",
        "n",
        "reasoning_effort",
    }
)
ALLOWED_TOOL_CHAT_FIELDS = ALLOWED_CHAT_FIELDS | frozenset(
    {"tools", "tool_choice", "parallel_tool_calls", "store", "stream_options"}
)
ALLOWED_REASONING_EFFORTS = frozenset({"none", "low", "medium", "high"})
ALLOWED_MESSAGE_ROLES = frozenset({"system", "user", "assistant"})
ALLOWED_TOOL_MESSAGE_ROLES = ALLOWED_MESSAGE_ROLES | frozenset({"developer", "tool"})
ALLOWED_TOOL_CHOICE_STRINGS = frozenset({"none", "auto", "required"})
ALLOWED_ANTHROPIC_FIELDS = frozenset(
    {
        "model",
        "messages",
        "system",
        "max_tokens",
        "temperature",
        "top_p",
        "top_k",
        "stop_sequences",
        "stream",
        "thinking",
        "output_config",
    }
)
ALLOWED_ANTHROPIC_TOOL_FIELDS = ALLOWED_ANTHROPIC_FIELDS | frozenset({"tools", "tool_choice"})
ALLOWED_ANTHROPIC_EFFORTS = frozenset({"low", "medium", "high", "max"})
ALLOWED_ANTHROPIC_THINKING_DISPLAYS = frozenset({"summarized", "omitted"})
MAX_TOOLS_PER_REQUEST = 64
MAX_TOOL_CALLS_PER_MESSAGE = 32
MAX_TEXT_PARTS_PER_MESSAGE = 128


def _validate_cache_control(raw_cc: Any) -> tuple[dict[str, Any] | None, bool]:
    """Validate Anthropic/LiteLLM ephemeral cache_control (5m max 1.25x surcharge)."""
    if raw_cc is None:
        return None, True
    if not isinstance(raw_cc, dict) or not set(raw_cc).issubset({"type", "ttl"}) or raw_cc.get("type") != "ephemeral":
        return None, False
    clean_cc: dict[str, Any] = {"type": "ephemeral"}
    if "ttl" in raw_cc and raw_cc["ttl"] is not None:
        if raw_cc["ttl"] != "5m":
            return None, False
        clean_cc["ttl"] = "5m"
    return clean_cc, True


def _validate_tool_definitions(raw_tools: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Validate client-side function tool definitions (rejecting billed provider-hosted tool types)."""
    if not isinstance(raw_tools, list) or not raw_tools or len(raw_tools) > MAX_TOOLS_PER_REQUEST:
        return None, f"tools must be a non-empty list of at most {MAX_TOOLS_PER_REQUEST} function definitions"
    clean_tools: list[dict[str, Any]] = []
    for tool in raw_tools:
        if not isinstance(tool, dict) or set(tool) != {"type", "function"} or tool.get("type") != "function":
            return None, "each tool must be an object with exact keys {'type': 'function', 'function': {...}}"
        fn = tool.get("function")
        if not isinstance(fn, dict):
            return None, "tool.function must be an object"
        extra_fn = set(fn) - {"name", "description", "parameters", "strict"}
        if extra_fn:
            return None, f"unsupported tool.function fields: {', '.join(sorted(extra_fn))}"
        name = fn.get("name")
        if not isinstance(name, str) or not name.strip():
            return None, "tool.function.name must be a non-empty string"
        clean_fn: dict[str, Any] = {"name": name}
        if "description" in fn:
            if not isinstance(fn["description"], str):
                return None, "tool.function.description must be a string"
            clean_fn["description"] = fn["description"]
        if "parameters" in fn:
            if not isinstance(fn["parameters"], dict):
                return None, "tool.function.parameters must be a JSON schema object"
            try:
                json.dumps(fn["parameters"], allow_nan=False)
            except (TypeError, ValueError, RecursionError):
                return None, "tool.function.parameters must contain finite JSON values only"
            clean_fn["parameters"] = fn["parameters"]
        if "strict" in fn:
            if not isinstance(fn["strict"], bool):
                return None, "tool.function.strict must be a boolean"
            clean_fn["strict"] = fn["strict"]
        clean_tools.append({"type": "function", "function": clean_fn})
    return clean_tools, None


def _validate_tool_choice(raw_choice: Any) -> tuple[Any, str | None]:
    if isinstance(raw_choice, str) and raw_choice in ALLOWED_TOOL_CHOICE_STRINGS:
        return raw_choice, None
    if isinstance(raw_choice, dict) and set(raw_choice) == {"type", "function"} and raw_choice.get("type") == "function":
        fn = raw_choice.get("function")
        if isinstance(fn, dict) and set(fn) == {"name"} and isinstance(fn.get("name"), str) and fn["name"].strip():
            return {"type": "function", "function": {"name": fn["name"]}}, None
    return None, "tool_choice must be 'none', 'auto', 'required', or {'type': 'function', 'function': {'name': ...}}"


def _coerce_text_content(
    raw_content: Any, *, allow_cache_control: bool = False, preserve_cached_blocks: bool = False
) -> str | list[dict[str, Any]] | None:
    """Accept plain string or bounded list of {'type': 'text', 'text': str} parts (rejecting images/audio)."""
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list) and 0 < len(raw_content) <= MAX_TEXT_PARTS_PER_MESSAGE:
        parts: list[str] = []
        blocks: list[dict[str, Any]] = []
        saw_cache_control = False
        allowed_keys = {"type", "text", "cache_control"} if allow_cache_control else {"type", "text"}
        for p in raw_content:
            if (
                not isinstance(p, dict)
                or not set(p).issubset(allowed_keys)
                or p.get("type") != "text"
                or not isinstance(p.get("text"), str)
            ):
                return None
            blk: dict[str, Any] = {"type": "text", "text": p["text"]}
            if "cache_control" in p and p["cache_control"] is not None:
                clean_cc, cc_ok = _validate_cache_control(p["cache_control"])
                if not cc_ok or clean_cc is None:
                    return None
                blk["cache_control"] = clean_cc
                saw_cache_control = True
            parts.append(p["text"])
            blocks.append(blk)
        if preserve_cached_blocks and saw_cache_control:
            return blocks
        return "\n".join(parts)
    return None


def _validate_messages(
    raw_messages: Any, *, allow_tool_calls: bool, preserve_cached_blocks: bool = False
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(raw_messages, list) or not raw_messages:
        return None, "messages must be a non-empty list of text messages"
    if not allow_tool_calls:
        clean_text_msgs: list[dict[str, Any]] = []
        for msg in raw_messages:
            if not isinstance(msg, dict) or set(msg) != {"role", "content"}:
                return None, "each message must contain only string 'role' and string 'content'"
            role = msg.get("role")
            content = msg.get("content")
            if not isinstance(role, str) or role not in ALLOWED_MESSAGE_ROLES or not isinstance(content, str):
                return None, "messages must use text-only string content and role in system/user/assistant"
            clean_text_msgs.append({"role": role, "content": content})
        return clean_text_msgs, None

    clean_msgs: list[dict[str, Any]] = []
    pending_tool_call_ids: set[str] = set()
    for msg in raw_messages:
        if not isinstance(msg, dict):
            return None, "each message must be a JSON object"
        role = msg.get("role")
        if not isinstance(role, str) or role not in ALLOWED_TOOL_MESSAGE_ROLES:
            return None, "message role must be one of system, developer, user, assistant, tool"
        if role != "tool" and pending_tool_call_ids:
            return None, "assistant tool_calls must be followed by matching tool result messages"
        if role in ("system", "developer", "user"):
            extra = set(msg) - {"role", "content", "name"}
            content = _coerce_text_content(
                msg.get("content"), allow_cache_control=True, preserve_cached_blocks=preserve_cached_blocks
            )
            if extra or content is None:
                return None, f"{role} message must contain text-only 'content' (no multimodal image/audio parts)"
            norm_role = "system" if role == "developer" else role
            item: dict[str, Any] = {"role": norm_role, "content": content}
            if "name" in msg:
                if not isinstance(msg["name"], str) or not msg["name"].strip():
                    return None, "message.name must be a non-empty string"
                item["name"] = msg["name"]
            clean_msgs.append(item)
        elif role == "assistant":
            extra = set(msg) - {
                "role",
                "content",
                "reasoning_content",
                "tool_calls",
                "name",
                "refusal",
                "annotations",
                "audio",
                "function_call",
            }
            if extra:
                return None, f"unsupported assistant message fields: {', '.join(sorted(extra))}"
            refusal = msg.get("refusal")
            if refusal is not None and not isinstance(refusal, str):
                return None, "assistant message refusal must be a string or null"
            if msg.get("audio") is not None or msg.get("function_call") is not None:
                return None, "assistant message audio and legacy function_call fields must be null"
            if msg.get("annotations") not in (None, []):
                return None, "assistant message annotations must be empty or null"
            raw_content = msg.get("content")
            content: str | list[dict[str, Any]] | None = None
            if raw_content is not None and raw_content != []:
                content = _coerce_text_content(
                    raw_content, allow_cache_control=True, preserve_cached_blocks=preserve_cached_blocks
                )
                if content is None:
                    return None, "assistant message content must be text-only or null"
            reasoning_content = msg.get("reasoning_content")
            if reasoning_content is not None and not isinstance(reasoning_content, str):
                return None, "assistant message reasoning_content must be a string or null"
            raw_tcs = msg.get("tool_calls")
            clean_tcs: list[dict[str, Any]] | None = None
            if raw_tcs is not None:
                if not isinstance(raw_tcs, list) or not raw_tcs or len(raw_tcs) > MAX_TOOL_CALLS_PER_MESSAGE:
                    return None, f"assistant tool_calls must be a non-empty list of at most {MAX_TOOL_CALLS_PER_MESSAGE} calls"
                clean_tcs = []
                seen_ids: set[str] = set()
                for tc in raw_tcs:
                    if not isinstance(tc, dict) or set(tc) != {"id", "type", "function"} or tc.get("type") != "function":
                        return None, "each tool_call must have {'id', 'type': 'function', 'function'}"
                    tc_id = tc.get("id")
                    fn = tc.get("function")
                    if (
                        not isinstance(tc_id, str)
                        or not tc_id.strip()
                        or tc_id in seen_ids
                        or not isinstance(fn, dict)
                        or set(fn) != {"name", "arguments"}
                        or not isinstance(fn.get("name"), str)
                        or not fn["name"].strip()
                        or not isinstance(fn.get("arguments"), str)
                    ):
                        return None, "each tool_call must have a unique id, non-empty string 'name', and string 'arguments'"
                    seen_ids.add(tc_id)
                    clean_tcs.append(
                        {
                            "id": tc_id,
                            "type": "function",
                            "function": {"name": fn["name"], "arguments": fn["arguments"]},
                        }
                    )
                pending_tool_call_ids = seen_ids
            has_refusal = isinstance(refusal, str) and bool(refusal)
            if content is None and not clean_tcs and not has_refusal:
                return None, "assistant message must include string content, refusal, or non-empty tool_calls"
            item = {"role": "assistant", "content": content}
            if has_refusal:
                item["refusal"] = refusal
            if reasoning_content is not None:
                item["reasoning_content"] = reasoning_content
            if clean_tcs is not None:
                item["tool_calls"] = clean_tcs
            if "name" in msg:
                if not isinstance(msg["name"], str) or not msg["name"].strip():
                    return None, "message.name must be a non-empty string"
                item["name"] = msg["name"]
            clean_msgs.append(item)
        else:
            # role == "tool"
            extra = set(msg) - {"role", "tool_call_id", "content", "name"}
            tc_id = msg.get("tool_call_id")
            content = _coerce_text_content(
                msg.get("content"), allow_cache_control=True, preserve_cached_blocks=preserve_cached_blocks
            )
            if extra or not isinstance(tc_id, str) or not tc_id.strip() or content is None:
                return None, "tool message must contain non-empty string 'tool_call_id' and text-only 'content'"
            if tc_id not in pending_tool_call_ids:
                return None, f"tool message tool_call_id {tc_id!r} does not match a pending assistant tool_call"
            pending_tool_call_ids.remove(tc_id)
            item = {"role": "tool", "tool_call_id": tc_id, "content": content}
            if "name" in msg:
                if not isinstance(msg["name"], str) or not msg["name"].strip():
                    return None, "message.name must be a non-empty string"
                item["name"] = msg["name"]
            clean_msgs.append(item)
    if pending_tool_call_ids:
        return None, "unanswered assistant tool_calls in message history"
    return clean_msgs, None


def clamp_chat_request(
    payload: dict[str, Any],
    max_completion_tokens: int,
    allowed_model: str = "",
    *,
    allow_tool_calls: bool = False,
    upstream_host: str = "",
) -> tuple[dict[str, Any], int, str | None]:
    """Validate and construct a budget-clamped chat-completions JSON body.

    Rejects unknown/unpriced fields (such as multimodal attachments or provider-hosted tools)
    and normalizes completion limits into a single `max_tokens` field. When `allow_tool_calls`
    is True, permits strictly validated client-side `function` tool schemas and tool messages.
    """
    allowed_fields = ALLOWED_TOOL_CHAT_FIELDS if allow_tool_calls else ALLOWED_CHAT_FIELDS
    extra_fields = sorted(set(payload) - allowed_fields)
    if extra_fields:
        return payload, 0, f"unsupported fields rejected by budget policy: {', '.join(extra_fields)}"

    if payload.get("stream") not in (None, False):
        return payload, 0, "streaming responses are disabled by llm-budget-proxy so exact token usage is enforced"

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        return payload, 0, "model must be a non-empty string"
    if allow_tool_calls and allowed_model and model != allowed_model:
        for prefix in ("litellm/openai/", "litellm/", "openai/"):
            if model.startswith(prefix) and model.removeprefix(prefix) == allowed_model:
                model = allowed_model
                break
    if allowed_model and model != allowed_model:
        return payload, 0, f"model {model!r} does not match configured ALLOWED_MODEL"

    host_l = upstream_host.strip().lower()
    preserve_cached = host_l not in ("api.fireworks.ai", "api.openai.com")
    clean_messages, msg_err = _validate_messages(
        payload.get("messages"), allow_tool_calls=allow_tool_calls, preserve_cached_blocks=preserve_cached
    )
    if msg_err is not None or clean_messages is None:
        return payload, 0, msg_err or "invalid messages"

    if "n" in payload:
        raw_n = payload["n"]
        if isinstance(raw_n, bool) or not isinstance(raw_n, int) or raw_n <= 0:
            return payload, 0, "n must be a positive integer"

    cap = max(1, int(max_completion_tokens))
    if "max_tokens" in payload and "max_completion_tokens" in payload:
        return payload, 0, "specify at most one of max_tokens or max_completion_tokens"

    effective_cap = cap
    for field in ("max_tokens", "max_completion_tokens"):
        if field not in payload:
            continue
        raw = payload[field]
        if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
            return payload, 0, f"{field} must be a positive integer"
        effective_cap = min(raw, cap)

    out: dict[str, Any] = {
        "model": model,
        "messages": clean_messages,
        "stream": False,
        "n": 1,
        "max_tokens": effective_cap,
    }
    for num_field, lo, hi in (("temperature", 0.0, 2.0), ("top_p", 0.0, 1.0)):
        if num_field in payload:
            val = payload[num_field]
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return payload, 0, f"{num_field} must be a finite number"
            try:
                fval = float(val)
            except OverflowError:
                return payload, 0, f"{num_field} out of range"
            if not math.isfinite(fval) or fval < lo or fval > hi:
                return payload, 0, f"{num_field} must be between {lo} and {hi}"
            out[num_field] = fval
    if "stop" in payload:
        stop_val = payload["stop"]
        if isinstance(stop_val, str):
            out["stop"] = stop_val
        elif isinstance(stop_val, list) and len(stop_val) <= 4 and all(isinstance(s, str) for s in stop_val):
            out["stop"] = list(stop_val)
        else:
            return payload, 0, "stop must be a string or list of up to 4 strings"
    if "reasoning_effort" in payload:
        effort = payload["reasoning_effort"]
        if not isinstance(effort, str) or effort not in ALLOWED_REASONING_EFFORTS:
            return payload, 0, "reasoning_effort must be one of none, low, medium, high"
        out["reasoning_effort"] = effort
    if allow_tool_calls:
        store = payload.get("store")
        if store is not None and store is not False:
            return payload, 0, "store must be false or null; server-side storage is disabled"
        if store is False:
            norm_host = upstream_host.strip().lower()
            if norm_host in ("", "api.openai.com") or norm_host in LOCAL_MOCK_HOSTS:
                out["store"] = False
            else:
                return (
                    payload,
                    0,
                    f"explicit store=false cannot be honored on upstream {norm_host!r}; omit store or use api.openai.com",
                )
        if "stream_options" in payload and payload["stream_options"] is not None:
            return payload, 0, "stream_options must be null when streaming is disabled"
        raw_tools = payload.get("tools")
        if raw_tools not in (None, []):
            clean_tools, tool_err = _validate_tool_definitions(raw_tools)
            if tool_err is not None or clean_tools is None:
                return payload, 0, tool_err or "invalid tools"
            out["tools"] = clean_tools
        if "tool_choice" in payload and payload["tool_choice"] is not None:
            if "tools" not in out:
                if payload["tool_choice"] != "none":
                    return payload, 0, "tool_choice requires a non-empty tools list"
            else:
                clean_choice, choice_err = _validate_tool_choice(payload["tool_choice"])
                if choice_err is not None:
                    return payload, 0, choice_err
                if isinstance(clean_choice, dict):
                    declared_names = {t["function"]["name"] for t in out["tools"]}
                    chosen_name = clean_choice["function"]["name"]
                    if chosen_name not in declared_names:
                        return payload, 0, f"tool_choice function {chosen_name!r} is not declared in tools"
                out["tool_choice"] = clean_choice
        if "parallel_tool_calls" in payload and payload["parallel_tool_calls"] is not None:
            if not isinstance(payload["parallel_tool_calls"], bool):
                return payload, 0, "parallel_tool_calls must be a boolean"
            if "tools" not in out:
                return payload, 0, "parallel_tool_calls requires a non-empty tools list"
            out["parallel_tool_calls"] = payload["parallel_tool_calls"]
    return out, effective_cap, None


def _validate_anthropic_tools(raw_tools: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Validate Anthropic client-side tool definitions (rejecting billed server-side tool types)."""
    if not isinstance(raw_tools, list) or not raw_tools or len(raw_tools) > MAX_TOOLS_PER_REQUEST:
        return None, f"tools must be a non-empty list of at most {MAX_TOOLS_PER_REQUEST} client tools"
    clean_tools: list[dict[str, Any]] = []
    for tool in raw_tools:
        if not isinstance(tool, dict):
            return None, "each Anthropic tool must be a JSON object"
        extra = set(tool) - {"type", "name", "description", "input_schema", "cache_control"}
        if extra:
            return None, f"unsupported or server-hosted Anthropic tool fields: {', '.join(sorted(extra))}"
        if "type" in tool and tool["type"] is not None and tool["type"] != "custom":
            return None, f"unsupported or server-hosted Anthropic tool type: {tool['type']!r}"
        name = tool.get("name")
        schema = tool.get("input_schema")
        if not isinstance(name, str) or not name.strip() or not isinstance(schema, dict):
            return None, "each Anthropic tool requires non-empty string 'name' and JSON object 'input_schema'"
        try:
            json.dumps(schema, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            return None, "tool.input_schema must contain finite JSON values only"
        clean_tool: dict[str, Any] = {"name": name, "input_schema": schema}
        if tool.get("type") == "custom":
            clean_tool["type"] = "custom"
        if "description" in tool:
            if not isinstance(tool["description"], str):
                return None, "tool.description must be a string"
            clean_tool["description"] = tool["description"]
        if "cache_control" in tool and tool["cache_control"] is not None:
            clean_cc, cc_ok = _validate_cache_control(tool["cache_control"])
            if not cc_ok or clean_cc is None:
                return None, "invalid tool.cache_control"
            clean_tool["cache_control"] = clean_cc
        clean_tools.append(clean_tool)
    return clean_tools, None


def _validate_anthropic_messages(
    raw_messages: Any, *, allow_tool_calls: bool
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(raw_messages, list) or not raw_messages:
        return None, "messages must be a non-empty list"
    clean_msgs: list[dict[str, Any]] = []
    pending_tool_use_ids: set[str] = set()
    for msg in raw_messages:
        if not isinstance(msg, dict) or set(msg) != {"role", "content"}:
            return None, "each Anthropic message must have exact keys {'role', 'content'}"
        role = msg.get("role")
        raw_content = msg.get("content")
        if role not in ("user", "assistant"):
            return None, "Anthropic message role must be 'user' or 'assistant'"
        if role == "assistant" and pending_tool_use_ids:
            return None, "assistant tool_use blocks must be answered by user tool_result blocks"
        if isinstance(raw_content, str):
            if role == "user" and pending_tool_use_ids:
                return None, "pending assistant tool_use blocks were not answered by tool_result"
            if not raw_content:
                return None, "string message content must be non-empty"
            clean_msgs.append({"role": role, "content": raw_content})
            continue
        if not isinstance(raw_content, list) or not (0 < len(raw_content) <= MAX_TEXT_PARTS_PER_MESSAGE):
            return None, f"message content must be a non-empty string or list of 1..{MAX_TEXT_PARTS_PER_MESSAGE} blocks"
        clean_blocks: list[dict[str, Any]] = []
        seen_turn_tool_uses: set[str] = set()
        for blk in raw_content:
            if not isinstance(blk, dict):
                return None, "each message content block must be an object"
            btype = blk.get("type")
            if btype == "text":
                if role == "user" and pending_tool_use_ids:
                    return None, "tool_result blocks must precede text blocks when answering assistant tool_use"
                if not set(blk).issubset({"type", "text", "cache_control"}) or not isinstance(blk.get("text"), str):
                    return None, "text block requires string 'text' only"
                cblk: dict[str, Any] = {"type": "text", "text": blk["text"]}
                if "cache_control" in blk and blk["cache_control"] is not None:
                    clean_cc, cc_ok = _validate_cache_control(blk["cache_control"])
                    if not cc_ok or clean_cc is None:
                        return None, "invalid text block cache_control"
                    cblk["cache_control"] = clean_cc
                clean_blocks.append(cblk)
            elif allow_tool_calls and role == "assistant" and btype == "tool_use":
                if len(seen_turn_tool_uses) >= MAX_TOOL_CALLS_PER_MESSAGE:
                    return None, f"at most {MAX_TOOL_CALLS_PER_MESSAGE} tool_use blocks allowed per message"
                if not set(blk).issubset({"type", "id", "name", "input", "cache_control"}):
                    return None, "unsupported tool_use block fields"
                tu_id = blk.get("id")
                tu_name = blk.get("name")
                tu_in = blk.get("input")
                if (
                    not isinstance(tu_id, str)
                    or not tu_id.strip()
                    or tu_id in seen_turn_tool_uses
                    or not isinstance(tu_name, str)
                    or not tu_name.strip()
                    or not isinstance(tu_in, dict)
                ):
                    return None, "tool_use block requires unique id, non-empty name, and dict input"
                try:
                    json.dumps(tu_in, allow_nan=False)
                except (TypeError, ValueError, RecursionError):
                    return None, "tool_use.input must contain finite JSON values"
                seen_turn_tool_uses.add(tu_id)
                cblk = {"type": "tool_use", "id": tu_id, "name": tu_name, "input": tu_in}
                if "cache_control" in blk and blk["cache_control"] is not None:
                    clean_cc, cc_ok = _validate_cache_control(blk["cache_control"])
                    if not cc_ok or clean_cc is None:
                        return None, "invalid tool_use cache_control"
                    cblk["cache_control"] = clean_cc
                clean_blocks.append(cblk)
            elif role == "assistant" and btype == "thinking":
                if (
                    not set(blk).issubset({"type", "thinking", "signature"})
                    or not isinstance(blk.get("thinking"), str)
                    or not isinstance(blk.get("signature"), str)
                ):
                    return None, "thinking block requires string 'thinking' and 'signature'"
                clean_blocks.append(
                    {"type": "thinking", "thinking": blk["thinking"], "signature": blk["signature"]}
                )
            elif role == "assistant" and btype == "redacted_thinking":
                if set(blk) != {"type", "data"} or not isinstance(blk.get("data"), str):
                    return None, "redacted_thinking block requires string 'data'"
                clean_blocks.append({"type": "redacted_thinking", "data": blk["data"]})
            elif allow_tool_calls and role == "user" and btype == "tool_result":
                if not set(blk).issubset({"type", "tool_use_id", "content", "is_error", "cache_control"}):
                    return None, "unsupported tool_result block fields"
                tu_id = blk.get("tool_use_id")
                if not isinstance(tu_id, str) or tu_id not in pending_tool_use_ids:
                    return None, f"tool_result tool_use_id {tu_id!r} does not match a pending tool_use"
                pending_tool_use_ids.remove(tu_id)
                cblk = {"type": "tool_result", "tool_use_id": tu_id}
                if "content" in blk and blk["content"] is not None:
                    tr_content = _coerce_text_content(
                        blk["content"], allow_cache_control=True, preserve_cached_blocks=True
                    )
                    if tr_content is None:
                        return None, "tool_result content must be text-only"
                    cblk["content"] = tr_content
                if "is_error" in blk and blk["is_error"] is not None:
                    if not isinstance(blk["is_error"], bool):
                        return None, "tool_result.is_error must be a boolean"
                    cblk["is_error"] = blk["is_error"]
                if "cache_control" in blk and blk["cache_control"] is not None:
                    clean_cc, cc_ok = _validate_cache_control(blk["cache_control"])
                    if not cc_ok or clean_cc is None:
                        return None, "invalid tool_result cache_control"
                    cblk["cache_control"] = clean_cc
                clean_blocks.append(cblk)
            else:
                return None, f"unsupported or disallowed content block type {btype!r} for role {role!r}"
        if role == "user" and pending_tool_use_ids:
            return None, "unanswered assistant tool_use blocks in user turn"
        if role == "assistant" and seen_turn_tool_uses:
            pending_tool_use_ids = seen_turn_tool_uses
        clean_msgs.append({"role": role, "content": clean_blocks})
    if pending_tool_use_ids:
        return None, "unanswered assistant tool_use blocks at end of messages"
    return clean_msgs, None


def clamp_anthropic_messages_request(
    payload: dict[str, Any],
    max_completion_tokens: int,
    allowed_model: str = "",
    *,
    allow_tool_calls: bool = False,
) -> tuple[dict[str, Any], int, str | None]:
    """Validate and budget-clamp an Anthropic /v1/messages JSON payload."""
    allowed_fields = ALLOWED_ANTHROPIC_TOOL_FIELDS if allow_tool_calls else ALLOWED_ANTHROPIC_FIELDS
    extra_fields = sorted(set(payload) - allowed_fields)
    if extra_fields:
        return payload, 0, f"unsupported fields rejected by budget policy: {', '.join(extra_fields)}"

    if payload.get("stream") not in (None, False):
        return payload, 0, "streaming responses are disabled by llm-budget-proxy so exact token usage is enforced"

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        return payload, 0, "model must be a non-empty string"
    if allow_tool_calls and allowed_model and model != allowed_model:
        for prefix in ("litellm/anthropic/", "anthropic/", "litellm/"):
            if model.startswith(prefix) and model.removeprefix(prefix) == allowed_model:
                model = allowed_model
                break
    if allowed_model and model != allowed_model:
        return payload, 0, f"model {model!r} does not match configured ALLOWED_MODEL"

    raw_max = payload.get("max_tokens")
    if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max <= 0:
        return payload, 0, "max_tokens must be a positive integer"
    cap = max(1, int(max_completion_tokens))
    effective_cap = min(raw_max, cap)

    clean_messages, msg_err = _validate_anthropic_messages(
        payload.get("messages"), allow_tool_calls=allow_tool_calls
    )
    if msg_err is not None or clean_messages is None:
        return payload, 0, msg_err or "invalid messages"

    out: dict[str, Any] = {
        "model": model,
        "messages": clean_messages,
        "max_tokens": effective_cap,
        "stream": False,
    }

    if "system" in payload and payload["system"] is not None:
        raw_sys = payload["system"]
        if isinstance(raw_sys, str):
            out["system"] = raw_sys
        else:
            sys_blocks = _coerce_text_content(
                raw_sys, allow_cache_control=True, preserve_cached_blocks=True
            )
            if sys_blocks is None:
                return payload, 0, "system must be a string or list of text blocks with optional ephemeral cache_control"
            out["system"] = sys_blocks

    for num_field, lo, hi in (("temperature", 0.0, 1.0), ("top_p", 0.0, 1.0)):
        if num_field in payload and payload[num_field] is not None:
            val = payload[num_field]
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return payload, 0, f"{num_field} must be a finite number"
            try:
                fval = float(val)
            except OverflowError:
                return payload, 0, f"{num_field} out of range"
            if not math.isfinite(fval) or fval < lo or fval > hi:
                return payload, 0, f"{num_field} must be between {lo} and {hi}"
            out[num_field] = fval

    if "top_k" in payload and payload["top_k"] is not None:
        tk = payload["top_k"]
        if isinstance(tk, bool) or not isinstance(tk, int) or tk < 0 or tk > 1000:
            return payload, 0, "top_k must be an integer between 0 and 1000"
        out["top_k"] = tk

    if "stop_sequences" in payload and payload["stop_sequences"] is not None:
        ss = payload["stop_sequences"]
        if not isinstance(ss, list) or len(ss) > 4 or not all(isinstance(s, str) for s in ss):
            return payload, 0, "stop_sequences must be a list of up to 4 strings"
        out["stop_sequences"] = list(ss)

    if "thinking" in payload and payload["thinking"] is not None:
        th = payload["thinking"]
        if not isinstance(th, dict) or "type" not in th:
            return payload, 0, "thinking must be an object with 'type'"
        th_type = th.get("type")
        if th_type == "disabled" and set(th) == {"type"}:
            out["thinking"] = {"type": "disabled"}
        elif th_type == "adaptive" and set(th).issubset({"type", "display"}):
            clean_th: dict[str, Any] = {"type": "adaptive"}
            if "display" in th and th["display"] is not None:
                if not isinstance(th["display"], str) or th["display"] not in ALLOWED_ANTHROPIC_THINKING_DISPLAYS:
                    return payload, 0, f"unsupported thinking.display {th['display']!r}"
                clean_th["display"] = th["display"]
            out["thinking"] = clean_th
        elif th_type == "enabled" and set(th).issubset({"type", "budget_tokens", "display"}) and "budget_tokens" in th:
            bt = th.get("budget_tokens")
            if isinstance(bt, bool) or not isinstance(bt, int) or bt < 1024:
                return payload, 0, "thinking.budget_tokens must be an integer >= 1024"
            if bt >= effective_cap:
                return payload, 0, f"thinking.budget_tokens ({bt}) must be less than clamped max_tokens ({effective_cap})"
            if "top_k" in out or ("temperature" in out and out["temperature"] != 1):
                return payload, 0, "Anthropic enabled thinking cannot be combined with top_k or temperature != 1"
            clean_th = {"type": "enabled", "budget_tokens": bt}
            if "display" in th and th["display"] is not None:
                if not isinstance(th["display"], str) or th["display"] not in ALLOWED_ANTHROPIC_THINKING_DISPLAYS:
                    return payload, 0, f"unsupported thinking.display {th['display']!r}"
                clean_th["display"] = th["display"]
            out["thinking"] = clean_th
        else:
            return payload, 0, "unsupported thinking configuration"

    if "output_config" in payload and payload["output_config"] is not None:
        oc = payload["output_config"]
        effort = oc.get("effort") if isinstance(oc, dict) else None
        if not isinstance(oc, dict) or set(oc) != {"effort"} or not isinstance(effort, str) or effort not in ALLOWED_ANTHROPIC_EFFORTS:
            return payload, 0, "output_config must be an object with 'effort' in ('low', 'medium', 'high', 'max')"
        out["output_config"] = {"effort": effort}

    if allow_tool_calls:
        raw_tools = payload.get("tools")
        if raw_tools not in (None, []):
            clean_tools, tool_err = _validate_anthropic_tools(raw_tools)
            if tool_err is not None or clean_tools is None:
                return payload, 0, tool_err or "invalid tools"
            out["tools"] = clean_tools
        if "tool_choice" in payload and payload["tool_choice"] is not None:
            tc = payload["tool_choice"]
            if not isinstance(tc, dict) or not set(tc).issubset({"type", "name", "disable_parallel_tool_use"}):
                return payload, 0, "invalid Anthropic tool_choice object"
            tc_type = tc.get("type")
            if "disable_parallel_tool_use" in tc and not isinstance(tc["disable_parallel_tool_use"], bool):
                return payload, 0, "tool_choice.disable_parallel_tool_use must be a boolean"
            thinking_cfg = out.get("thinking")
            thinking_active = isinstance(thinking_cfg, dict) and thinking_cfg.get("type") in ("enabled", "adaptive")
            if thinking_active and tc_type in ("any", "tool"):
                return payload, 0, f"Anthropic thinking cannot be combined with forced tool_choice ({tc_type!r})"
            if tc_type == "none":
                if "disable_parallel_tool_use" in tc or "name" in tc:
                    return payload, 0, "tool_choice 'none' does not accept 'disable_parallel_tool_use' or 'name'"
                clean_tc: dict[str, Any] = {"type": "none"}
            elif tc_type in ("auto", "any"):
                if "name" in tc:
                    return payload, 0, f"tool_choice {tc_type!r} does not accept 'name'"
                if "tools" not in out:
                    return payload, 0, f"tool_choice {tc_type!r} requires a non-empty tools list"
                clean_tc = {"type": tc_type}
            elif tc_type == "tool":
                if "tools" not in out:
                    return payload, 0, "tool_choice 'tool' requires a non-empty tools list"
                tname = tc.get("name")
                declared = {t["name"] for t in out["tools"]}
                if not isinstance(tname, str) or tname not in declared:
                    return payload, 0, f"tool_choice tool {tname!r} is not declared in tools"
                clean_tc = {"type": "tool", "name": tname}
            else:
                return payload, 0, "tool_choice.type must be 'auto', 'any', 'none', or 'tool'"
            if "disable_parallel_tool_use" in tc:
                clean_tc["disable_parallel_tool_use"] = tc["disable_parallel_tool_use"]
            out["tool_choice"] = clean_tc

    return out, effective_cap, None


def estimate_prompt_tokens(fwd_bytes: bytes) -> int:
    """Conservative local prompt-token estimate for pre-request reservation."""
    base_est = max(1, len(fwd_bytes) + PROMPT_OVERHEAD_TOKENS)
    if b'"cache_control"' in fwd_bytes:
        # Reserve an extra 25% headroom to cover Anthropic 5m ephemeral cache-write multipliers.
        return math.ceil(base_est * 1.25)
    return base_est


def extract_verified_usage(
    resp_bytes: bytes, *, anthropic_messages: bool | None = None
) -> tuple[int, int, int] | None:
    """Extract (actual_prompt, actual_completion, billable_prompt) tokens from usage JSON.

    Actual prompt tokens drive MAX_TOTAL_TOKENS so cache discounts never weaken token limits;
    billable prompt tokens apply provider cache multipliers (1.25x 5m write, 0.10x Anthropic read)
    for MAX_USD spend accounting.
    """
    try:
        parsed = json.loads(resp_bytes.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("usage"), dict):
        usage = parsed["usage"]
        if anthropic_messages is not True:
            pt = usage.get("prompt_tokens")
            ct = usage.get("completion_tokens")
            raw_chat_cc = usage.get("cache_creation_input_tokens")
            chat_cache_create = 0 if raw_chat_cc is None else raw_chat_cc
            pt_details = usage.get("prompt_tokens_details")
            raw_detail_cc = pt_details.get("cache_creation_tokens") if isinstance(pt_details, dict) else None
            detail_cache_create = 0 if raw_detail_cc is None else raw_detail_cc
            if (
                isinstance(pt, int)
                and not isinstance(pt, bool)
                and 0 <= pt <= 10_000_000_000
                and isinstance(ct, int)
                and not isinstance(ct, bool)
                and 0 <= ct <= 10_000_000_000
                and isinstance(chat_cache_create, int)
                and not isinstance(chat_cache_create, bool)
                and 0 <= chat_cache_create <= 10_000_000_000
                and isinstance(detail_cache_create, int)
                and not isinstance(detail_cache_create, bool)
                and 0 <= detail_cache_create <= 10_000_000_000
            ):
                surcharge = math.ceil(max(chat_cache_create, detail_cache_create) * 0.25)
                weighted_pt = pt + surcharge
                return weighted_pt, ct, weighted_pt
        if anthropic_messages is not False:
            in_tok = usage.get("input_tokens")
            out_tok = usage.get("output_tokens")
            raw_cc = usage.get("cache_creation_input_tokens")
            raw_cr = usage.get("cache_read_input_tokens")
            cache_create = 0 if raw_cc is None else raw_cc
            cache_read = 0 if raw_cr is None else raw_cr
            if (
                isinstance(in_tok, int)
                and not isinstance(in_tok, bool)
                and 0 <= in_tok <= 10_000_000_000
                and isinstance(out_tok, int)
                and not isinstance(out_tok, bool)
                and 0 <= out_tok <= 10_000_000_000
                and isinstance(cache_create, int)
                and not isinstance(cache_create, bool)
                and 0 <= cache_create <= 10_000_000_000
                and isinstance(cache_read, int)
                and not isinstance(cache_read, bool)
                and 0 <= cache_read <= 10_000_000_000
            ):
                # Keep 1.25x 5m cache-write surcharge + full cache_read in the token ledger so
                # MAX_TOTAL_TOKENS is never loosened; apply Anthropic's 0.10x cache-read discount
                # strictly to billable_in for MAX_USD spend accounting.
                cc_weighted = math.ceil(cache_create * 1.25)
                token_in = in_tok + cc_weighted + cache_read
                billable_in = in_tok + cc_weighted + math.ceil(cache_read * 0.10)
                return token_in, out_tok, billable_in
    return None


def _build_upstream_auth_headers(
    api_key: str,
    *,
    is_anthropic_messages: bool,
    auth_scheme: str = "auto",
) -> dict[str, str]:
    """Return a single upstream authentication header based on configured auth scheme or provider."""
    if not api_key:
        return {}
    if auth_scheme == "x-api-key":
        return {"x-api-key": api_key}
    if auth_scheme == "bearer":
        return {"Authorization": f"Bearer {api_key}"}
    if auth_scheme != "auto":
        raise ValueError(f"unsupported upstream_auth_scheme: {auth_scheme!r}")
    if is_anthropic_messages:
        return {"x-api-key": api_key}
    return {"Authorization": f"Bearer {api_key}"}


def _extract_bearer_token(header_value: str | None) -> str:
    if not header_value:
        return ""
    parts = header_value.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def _validate_upstream_config(cfg: BudgetConfig) -> str:
    base = cfg.upstream_base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError("upstream_base_url must not contain userinfo, query string, or fragment")
    if parsed.scheme == "https" and parsed.hostname:
        if cfg.upstream_api_key and not cfg.client_auth_token:
            raise ValueError("client_auth_token (BUDGET_PROXY_TOKEN) is required when upstream_api_key is configured")
        return base
    if parsed.scheme == "http" and parsed.hostname and parsed.hostname.lower() in LOCAL_MOCK_HOSTS:
        if not cfg.allow_insecure_local_upstream:
            raise ValueError("plain http:// upstream requires allow_insecure_local_upstream=True (test/mock mode only)")
        if cfg.upstream_api_key:
            raise ValueError("upstream_api_key cannot be sent over plain http:// upstream")
        return base
    raise ValueError("upstream_base_url must use https:// with a valid host")


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer capped to a bounded number of concurrent handler threads."""

    max_concurrent_connections: ClassVar[int] = 32

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        self._conn_sem = threading.BoundedSemaphore(self.max_concurrent_connections)
        super().__init__(server_address, handler_cls)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def make_handler(ledger: BudgetLedger) -> type[BaseHTTPRequestHandler]:
    base = _validate_upstream_config(ledger.cfg)
    upstream_host = (urllib.parse.urlparse(base).hostname or "").lower()
    handlers: list[Any] = [_NoRedirectHandler()]
    if ledger.cfg.allow_insecure_local_upstream:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    upstream_chat_url = (base + "/chat/completions") if base.endswith("/v1") else (base + "/v1/chat/completions" if upstream_host == "api.anthropic.com" else base + "/chat/completions")
    upstream_messages_url = (base + "/messages") if base.endswith("/v1") else (base + "/v1/messages")

    class BudgetProxyHandler(BaseHTTPRequestHandler):
        protocol_version: ClassVar[str] = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(INBOUND_READ_TIMEOUT_SECONDS)

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            close: bool = False,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            if close:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for hk, hv in (extra_headers or {}).items():
                self.send_header(hk, hv)
            if close:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _check_client_auth(self) -> bool:
            expected = ledger.cfg.client_auth_token
            if not expected:
                return ledger.cfg.allow_insecure_local_upstream
            bearer = _extract_bearer_token(self.headers.get("Authorization"))
            x_api_key = (self.headers.get("x-api-key") or "").strip()
            if not bearer and not x_api_key:
                return False
            if bearer and (not bearer.isascii() or not hmac.compare_digest(bearer, expected)):
                return False
            return not (x_api_key and (not x_api_key.isascii() or not hmac.compare_digest(x_api_key, expected)))

        def do_GET(self) -> None:
            cl_vals = self.headers.get_all("Content-Length") or []
            if self.headers.get_all("Transfer-Encoding") or len(cl_vals) > 1 or any(v.strip() != "0" for v in cl_vals):
                self._send_json(400, {"error": "get_body_not_allowed"}, close=True)
                return
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                if not ledger.cfg.allow_insecure_local_upstream and (
                    not ledger.cfg.upstream_api_key or not ledger.cfg.client_auth_token
                ):
                    self._send_json(503, {"status": "unconfigured", "service": "llm-budget-proxy"})
                    return
                self._send_json(200, {"status": "ok", "service": "llm-budget-proxy"})
                return
            if path == "/_budget/stats":
                if not self._check_client_auth():
                    self._send_json(401, {"error": {"message": "unauthorized", "type": "auth_error"}})
                    return
                self._send_json(200, ledger.snapshot())
                return
            if path in ("/v1/models", "/models"):
                if not self._check_client_auth():
                    self._send_json(401, {"error": {"message": "unauthorized", "type": "auth_error"}})
                    return
                self._send_json(
                    200,
                    {"object": "list", "data": [{"id": ledger.cfg.allowed_model, "object": "model"}]},
                )
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            is_anthropic_messages = path in ("/v1/messages", "/messages")
            if not is_anthropic_messages and path not in ("/v1/chat/completions", "/chat/completions"):
                self._send_json(404, {"error": "only /v1/chat/completions and /v1/messages are permitted"}, close=True)
                return

            if not self._check_client_auth():
                self._send_json(
                    401,
                    {"error": {"message": "invalid or missing proxy bearer token", "type": "auth_error"}},
                    close=True,
                )
                return

            if self.headers.get_all("Transfer-Encoding"):
                self._send_json(411, {"error": "transfer_encoding_not_supported"}, close=True)
                return
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) != 1:
                self._send_json(411 if not cl_vals else 400, {"error": "single_content_length_required"}, close=True)
                return
            raw_cl = cl_vals[0].strip()
            try:
                length = int(raw_cl)
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"}, close=True)
                return
            if length <= 0 or length > ledger.cfg.max_request_body_bytes:
                self._send_json(
                    413,
                    {"error": "payload_out_of_bounds", "max_bytes": ledger.cfg.max_request_body_bytes},
                    close=True,
                )
                return

            try:
                raw_req = self.rfile.read(length)
            except (TimeoutError, OSError):
                self._send_json(408, {"error": "request_body_timeout"}, close=True)
                return
            if len(raw_req) < length:
                self._send_json(400, {"error": "truncated_request_body"}, close=True)
                return

            try:
                payload = json.loads(raw_req.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                self._send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "json_object_required"})
                return

            if is_anthropic_messages:
                clamped, effective_completion_cap, err_msg = clamp_anthropic_messages_request(
                    payload,
                    ledger.cfg.max_completion_tokens,
                    ledger.cfg.allowed_model,
                    allow_tool_calls=ledger.cfg.allow_tool_calls,
                )
            else:
                clamped, effective_completion_cap, err_msg = clamp_chat_request(
                    payload,
                    ledger.cfg.max_completion_tokens,
                    ledger.cfg.allowed_model,
                    allow_tool_calls=ledger.cfg.allow_tool_calls,
                    upstream_host=upstream_host,
                )
            if err_msg is not None:
                self._send_json(400, {"error": {"message": err_msg, "type": "budget_policy_error"}})
                return

            outbound_headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            if is_anthropic_messages:
                raw_ver = (self.headers.get("anthropic-version") or "").strip()
                outbound_headers["anthropic-version"] = (
                    raw_ver
                    if len(raw_ver) == 10
                    and raw_ver[4] == "-"
                    and raw_ver[7] == "-"
                    and raw_ver.replace("-", "").isdigit()
                    else DEFAULT_ANTHROPIC_VERSION
                )
            if ledger.cfg.upstream_api_key:
                outbound_headers.update(
                    _build_upstream_auth_headers(
                        ledger.cfg.upstream_api_key,
                        is_anthropic_messages=is_anthropic_messages,
                        auth_scheme=ledger.cfg.upstream_auth_scheme,
                    )
                )
            elif not ledger.cfg.allow_insecure_local_upstream:
                self._send_json(503, {"error": {"message": "upstream API key is not configured", "type": "auth_error"}})
                return

            try:
                fwd_bytes = json.dumps(clamped, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, RecursionError):
                self._send_json(400, {"error": "unserializable_json"})
                return

            est_prompt_tokens = estimate_prompt_tokens(fwd_bytes)
            reservation, reason = ledger.try_admit(est_prompt_tokens, effective_completion_cap)
            if reservation is None:
                self._send_json(
                    429,
                    {
                        "error": {
                            "message": f"LLM budget cap reached: {reason}",
                            "type": "budget_exhausted",
                        },
                        "budget": ledger.snapshot(),
                    },
                    extra_headers={BUDGET_EXHAUSTED_HEADER: "budget_exhausted"},
                )
                return

            fwd_req = urllib.request.Request(
                upstream_messages_url if is_anthropic_messages else upstream_chat_url,
                data=fwd_bytes,
                headers=outbound_headers,
                method="POST",
            )
            status = 502
            resp_bytes = b""
            succeeded = False
            usage_verified = False
            actual_pt: int | None = None
            actual_ct: int | None = None
            billable_pt: int | None = None
            transport_error_name: str | None = None
            response_truncated = False

            try:
                try:
                    with opener.open(fwd_req, timeout=ledger.cfg.timeout_seconds) as resp:
                        status = resp.status
                        declared_cl = resp.headers.get("Content-Length")
                        chunk = resp.read(MAX_RESPONSE_BODY_BYTES + 1)
                        if len(chunk) > MAX_RESPONSE_BODY_BYTES:
                            response_truncated = True
                        elif declared_cl is not None and declared_cl.isdigit() and len(chunk) < int(declared_cl):
                            transport_error_name = "IncompleteRead"
                        else:
                            resp_bytes = chunk
                            succeeded = 200 <= status < 300
                            if succeeded:
                                parsed_usage = extract_verified_usage(
                                    resp_bytes, anthropic_messages=is_anthropic_messages
                                )
                                if parsed_usage is not None:
                                    actual_pt, actual_ct, billable_pt = parsed_usage
                                    usage_verified = True
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    declared_cl = exc.headers.get("Content-Length") if exc.headers else None
                    try:
                        with exc:
                            chunk = exc.read(MAX_RESPONSE_BODY_BYTES + 1)
                        if len(chunk) > MAX_RESPONSE_BODY_BYTES:
                            response_truncated = True
                        elif declared_cl is not None and declared_cl.isdigit() and len(chunk) < int(declared_cl):
                            transport_error_name = "IncompleteRead"
                        else:
                            resp_bytes = chunk
                            parsed_usage = extract_verified_usage(
                                resp_bytes, anthropic_messages=is_anthropic_messages
                            )
                            if parsed_usage is not None:
                                actual_pt, actual_ct, billable_pt = parsed_usage
                                usage_verified = True
                    except (http.client.HTTPException, TimeoutError, OSError):
                        resp_bytes = b'{"error":{"message":"upstream_error_body_read_failed"}}'
                except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                    transport_error_name = type(exc).__name__
            finally:
                ledger.reconcile(
                    reservation,
                    actual_pt,
                    actual_ct,
                    billable_prompt_tokens=billable_pt,
                    succeeded=succeeded,
                    usage_verified=usage_verified,
                )

            if transport_error_name is not None:
                self._send_json(502, {"error": {"message": f"upstream_error: {transport_error_name}"}})
                return
            if response_truncated:
                self._send_json(502, {"error": {"message": "upstream_response_exceeded_max_bytes"}})
                return

            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp_bytes)))
            self.end_headers()
            self.wfile.write(resp_bytes)

        def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
            raw_path = (getattr(self, "path", "") or "").split("?", 1)[0]
            route = (
                raw_path
                if raw_path
                in (
                    "/healthz",
                    "/_budget/stats",
                    "/v1/models",
                    "/models",
                    "/v1/chat/completions",
                    "/chat/completions",
                    "/v1/messages",
                    "/messages",
                )
                else "/<other>"
            )
            raw_method = getattr(self, "command", "")
            method = raw_method if raw_method in ("GET", "POST", "HEAD", "OPTIONS") else "<OTHER>"
            sys.stdout.write(f"[llm-budget-proxy] {self.address_string()} {method} {route} {code}\n")
            sys.stdout.flush()

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return BudgetProxyHandler


def _env_positive_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    val = float(raw)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{name} must be a finite positive number")
    return val


def _env_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    val = int(raw)
    if val <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return val


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be a boolean (true/false/1/0)")


def _env_model(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if not raw:
        return default
    model = raw.strip()
    if not model or "," in model:
        raise ValueError(f"{name} must specify a single model identifier matching the configured rates")
    return model


def _resolve_upstream_api_key(upstream_base_url: str, environ: dict[str, str] | os._Environ[str]) -> str:
    explicit = (environ.get("UPSTREAM_API_KEY") or "").strip()
    if explicit:
        return explicit
    norm_base = upstream_base_url.strip().rstrip("/")
    # Only fall back to provider-specific env keys when targeting the exact official provider base URL.
    if norm_base == DEFAULT_UPSTREAM_BASE_URL:
        return (environ.get("FIREWORKS_API_KEY") or "").strip()
    if norm_base in ANTHROPIC_UPSTREAM_URLS:
        return (environ.get("ANTHROPIC_API_KEY") or "").strip()
    return ""


def _resolve_model_rates(
    upstream_base_url: str,
    allowed_model: str,
    environ: dict[str, str] | os._Environ[str],
) -> tuple[float, float]:
    raw_in = (environ.get("INPUT_USD_PER_1M") or "").strip()
    raw_out = (environ.get("OUTPUT_USD_PER_1M") or "").strip()
    is_default = (
        upstream_base_url.strip().rstrip("/") == DEFAULT_UPSTREAM_BASE_URL
        and allowed_model == DEFAULT_ALLOWED_MODEL
    )
    if not raw_in or not raw_out:
        if not is_default:
            raise ValueError(
                "INPUT_USD_PER_1M and OUTPUT_USD_PER_1M must be explicitly set when overriding ALLOWED_MODEL or UPSTREAM_BASE_URL"
            )
        in_rate = DEFAULT_INPUT_USD_PER_1M if not raw_in else float(raw_in)
        out_rate = DEFAULT_OUTPUT_USD_PER_1M if not raw_out else float(raw_out)
    else:
        in_rate = float(raw_in)
        out_rate = float(raw_out)
    if not math.isfinite(in_rate) or in_rate < 0 or not math.isfinite(out_rate) or out_rate < 0:
        raise ValueError("INPUT_USD_PER_1M and OUTPUT_USD_PER_1M must be finite non-negative numbers")
    return in_rate, out_rate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Budget-limiting OpenAI-compatible LLM proxy (Fireworks default).")
    parser.add_argument("--bind", default=os.environ.get("BUDGET_PROXY_BIND", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=_env_positive_int("BUDGET_PROXY_PORT", 4000))
    args = parser.parse_args(argv)

    upstream_base = os.environ.get("UPSTREAM_BASE_URL", DEFAULT_UPSTREAM_BASE_URL).strip()
    allowed_model = _env_model("ALLOWED_MODEL", DEFAULT_ALLOWED_MODEL)
    api_key = _resolve_upstream_api_key(upstream_base, os.environ)
    in_rate, out_rate = _resolve_model_rates(upstream_base, allowed_model, os.environ)
    client_token = (os.environ.get("BUDGET_PROXY_TOKEN") or "").strip()
    auth_scheme = (os.environ.get("UPSTREAM_AUTH_SCHEME") or "auto").strip().lower()
    cfg = BudgetConfig(
        upstream_base_url=upstream_base,
        upstream_api_key=api_key,
        upstream_auth_scheme=auth_scheme,
        client_auth_token=client_token,
        allowed_model=allowed_model,
        max_requests=_env_positive_int("MAX_LLM_REQUESTS", 30),
        max_total_tokens=_env_positive_int("MAX_TOTAL_TOKENS", 150_000),
        max_usd=_env_positive_float("MAX_USD", 0.25),
        max_completion_tokens=_env_positive_int("MAX_COMPLETION_TOKENS", 1024),
        input_usd_per_1m=in_rate,
        output_usd_per_1m=out_rate,
        allow_tool_calls=_env_bool("ALLOW_TOOL_CALLS", False),
        timeout_seconds=_env_positive_float("UPSTREAM_TIMEOUT_SECONDS", DEFAULT_UPSTREAM_TIMEOUT_SECONDS),
        max_request_body_bytes=_env_positive_int("MAX_REQUEST_BODY_BYTES", MAX_REQUEST_BODY_BYTES),
    )
    ledger = BudgetLedger(cfg)
    handler_cls = make_handler(ledger)
    srv = BoundedThreadingHTTPServer((args.bind, args.port), handler_cls)
    srv.timeout = 0.25
    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    sys.stdout.write(
        f"[llm-budget-proxy] listening on {args.bind}:{args.port} -> {cfg.upstream_base_url} "
        f"(caps: requests={cfg.max_requests}, tokens={cfg.max_total_tokens}, usd=${cfg.max_usd:.2f}, "
        f"max_completion={cfg.max_completion_tokens}, model={cfg.allowed_model}, "
        f"allow_tool_calls={cfg.allow_tool_calls}, "
        f"key_configured={bool(api_key)}, client_auth={bool(client_token)})\n"
    )
    sys.stdout.flush()
    try:
        while not stop_requested:
            srv.handle_request()
    finally:
        # Stop accepting new connections, then give active paid requests up to 5s to reconcile.
        srv.server_close()
        drain_deadline = time.monotonic() + 5.0
        while ledger.snapshot()["in_flight"] > 0 and time.monotonic() < drain_deadline:
            time.sleep(0.05)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
