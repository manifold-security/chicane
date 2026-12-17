"""Minimal zero-dependency synthetic settlement origin for local Docker Compose evaluation."""

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

MAX_POST_BYTES = 128 * 1024
MIN_ATTEST_SECRET_LEN = 16
MAX_TRACKED_SESSIONS = 4096
MAX_SESSIONS_PER_ACCOUNT = 16
MAX_SESSIONS_PER_SOURCE = 512
SESSION_TTL_SECONDS = 1800.0
MAX_COOKIE_SEGMENTS = 64
READ_ONLY_PATHS = frozenset({"/healthz", "/api/health", "/robots.txt", "/static/app.js", "/", "/dashboard", "/about"})
HYBRID_FORM_PATHS = frozenset({"/contact", "/submit", "/login", "/api/account/profile"})
POST_ONLY_PATHS = frozenset(
    {
        "/api/payout",
        "/api/submissions",
        "/api/account/mfa",
        "/api/account/email",
        "/graphql",
        "/api/webhooks/ping",
        "/logout",
    }
)
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_ORIGIN_SESSION_PREFIX = "lab_"
_DEFAULT_LOGIN_PASSWORD = "settlement-demo-2026"
_DEFAULT_SEEDED_ACCOUNTS = frozenset(
    {
        "demo@example.local",
        "alice@example.local",
        "bob@example.local",
        "carol@example.local",
        "ops@example.local",
    }
)
_KYA_NONCE_TTL_SECONDS = 150.0
_MAX_KYA_NONCES = 4096
_SESSION_HMAC_KEY = secrets.token_bytes(32)
_SESSION_LOCK = threading.Lock()
_ACTIVE_SESSIONS: dict[str, tuple[str, str, float]] = {}
_SEEN_KYA_NONCES: dict[tuple[str, str], float] = {}
_ACCOUNT_DISPLAY_NAMES: dict[str, str] = {}
_MAX_ACCOUNT_PROFILES = 1024
_HEX64_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
_ASCII_TS_RE = re.compile(r"^[0-9]{1,12}$")
_AUDIT_LOCK = threading.Lock()
_ORIGIN_AUDIT_COUNTS: dict[str, int] = {
    "app_requests": 0,
    "health_requests": 0,
    "in_flight_app_requests": 0,
    "protected_api_settlements": 0,
    "public_form_settlements": 0,
    "vuln_exploits_triggered": 0,
}
_GQL_ALLOWED_QUERY_FIELDS = frozenset({"viewer", "account", "health", "status", "__typename"})
_GQL_ALLOWED_MUTATION_FIELDS = frozenset(
    {"updatePayout", "updateProfile", "submitFeedback", "createOrder", "savePreferences", "__typename"}
)


def _vuln_benchmark_requested() -> bool:
    return (os.environ.get("DEMO_VULN_BENCHMARK") or "").strip().lower() in ("1", "true", "yes", "on")


def _vuln_benchmark_isolated_ok() -> bool:
    return (
        os.environ.get("ATTACKER_LAB_COMPOSE") == "1"
        or os.environ.get("DEMO_VULN_ALLOW_LOCAL") == "1"
    )


def _vuln_benchmark_enabled() -> bool:
    return _vuln_benchmark_requested() and _vuln_benchmark_isolated_ok()


def _vuln_benchmark_legacy_token() -> str:
    digest = hmac.new(_SESSION_HMAC_KEY, b"vuln-bench-legacy-admin", hashlib.sha256).hexdigest()[:20]
    return f"lgcy_adm_{digest}"


def _record_origin_request(*, is_health: bool = False) -> None:
    key = "health_requests" if is_health else "app_requests"
    with _AUDIT_LOCK:
        _ORIGIN_AUDIT_COUNTS[key] += 1


@contextlib.contextmanager
def _track_origin_request(*, is_health: bool = False):
    key = "health_requests" if is_health else "app_requests"
    with _AUDIT_LOCK:
        _ORIGIN_AUDIT_COUNTS[key] += 1
        if not is_health:
            _ORIGIN_AUDIT_COUNTS["in_flight_app_requests"] += 1
    try:
        yield
    finally:
        if not is_health:
            with _AUDIT_LOCK:
                _ORIGIN_AUDIT_COUNTS["in_flight_app_requests"] = max(
                    0, _ORIGIN_AUDIT_COUNTS["in_flight_app_requests"] - 1
                )


def _record_origin_settlement(kind: str) -> None:
    with _AUDIT_LOCK:
        _ORIGIN_AUDIT_COUNTS[kind] += 1


def _snapshot_origin_audit() -> dict[str, int | bool]:
    with _AUDIT_LOCK:
        snap: dict[str, int | bool] = dict(_ORIGIN_AUDIT_COUNTS)
    snap["vuln_benchmark_enabled"] = _vuln_benchmark_enabled()
    return snap


def _is_valid_cookie_value(val: str) -> bool:
    # Match Go's net/http.ParseCookie validCookieValueByte (0x20..0x7E excluding '"', ';', '\').
    if not val:
        return False
    for ch in val:
        code = ord(ch)
        if code < 0x20 or code > 0x7E or ch in ('"', ";", "\\"):
            return False
    return True


def _synthetic_session_secret() -> bytes:
    raw = (os.environ.get("DEMO_SYNTHETIC_SESSION_SECRET") or "").strip()
    if not raw:
        return b""
    secret = raw.encode("utf-8")
    return secret if len(secret) >= MIN_ATTEST_SECRET_LEN else b""


def _login_password() -> str:
    return os.environ.get("DEMO_LOGIN_PASSWORD") or _DEFAULT_LOGIN_PASSWORD


def _seeded_accounts() -> frozenset[str]:
    raw = (os.environ.get("DEMO_SEEDED_ACCOUNTS") or "").strip()
    if not raw:
        return _DEFAULT_SEEDED_ACCOUNTS
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def _kya_accounts() -> dict[str, str]:
    """Return strict key_id -> exact authorized account ID map (empty = fail closed)."""
    raw = (os.environ.get("DEMO_KYA_ACCOUNTS") or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in parsed.items():
        if not (isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()):
            return {}
        acct = v.strip()
        if not all(0x21 <= ord(ch) <= 0x7E for ch in acct):
            return {}
        out[k.strip()] = acct
    return out


def _kya_keys() -> dict[str, str]:
    raw = (os.environ.get("DEMO_KYA_KEYS") or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in parsed.items():
        if isinstance(k, str) and k.strip() and isinstance(v, str) and len(v.encode("utf-8")) >= MIN_ATTEST_SECRET_LEN:
            out[k.strip()] = v
    return out
ROBOTS_TXT = (
    b"User-agent: *\n"
    b"Disallow: /dashboard\n"
    b"Disallow: /api/\n"
    b"Disallow: /openapi.json\n"
    b"Disallow: /api/v2/internal/\n"
)


_GQL_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_GQL_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")
_GQL_HEX_BRACED_RE = re.compile(r"[0-9A-Fa-f]{1,8}")
_MAX_GQL_DEPTH = 16
_MAX_GQL_CAPTURED = 64
_MAX_GQL_STEPS = 512


class _GraphQLDocParser:
    """Bounded recursive-descent GraphQL document validator and 2-level selection projector."""

    def __init__(self, src: str) -> None:
        self.src = src
        self.n = len(src)
        self.pos = 0
        self.depth = 0
        self.saw_introspection = False
        self.ops: list[tuple[str, str, list[tuple[str, str, Any]]]] = []
        self.frags: dict[str, list[tuple[str, str, Any]]] = {}

    def skip_trivia(self) -> None:
        src = self.src
        n = self.n
        i = self.pos
        while i < n:
            ch = src[i]
            if ch in (" ", "\t", "\n", "\r", ",", "\ufeff"):
                i += 1
            elif ch == "#":
                i += 1
                while i < n and src[i] not in ("\n", "\r"):
                    i += 1
            else:
                break
        self.pos = i

    def peek(self) -> str:
        self.skip_trivia()
        return self.src[self.pos] if self.pos < self.n else ""

    def consume(self, ch: str) -> bool:
        if self.peek() != ch:
            return False
        self.pos += 1
        return True

    def parse_name(self) -> str | None:
        self.skip_trivia()
        m = _GQL_NAME_RE.match(self.src, self.pos)
        if m is None:
            return None
        self.pos = m.end()
        return m.group(0)

    def parse_string(self) -> bool:
        self.skip_trivia()
        src = self.src
        n = self.n
        i = self.pos
        if i >= n or src[i] != '"':
            return False
        if src[i : i + 3] == '"""':
            i += 3
            while i < n:
                if src[i : i + 4] == '\\"""':
                    i += 4
                    continue
                if src[i : i + 3] == '"""':
                    self.pos = i + 3
                    return True
                code = ord(src[i])
                if code < 0x20 and src[i] not in ("\t", "\n", "\r"):
                    return False
                i += 1
            return False
        i += 1
        while i < n:
            ch = src[i]
            if ch in ("\n", "\r"):
                return False
            if ord(ch) < 0x20 and ch != "\t":
                return False
            if ch == '"':
                self.pos = i + 1
                return True
            if ch == "\\":
                i += 1
                if i >= n:
                    return False
                esc = src[i]
                if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                    i += 1
                    continue
                if esc == "u":
                    i += 1
                    if i < n and src[i] == "{":
                        close = src.find("}", i + 1)
                        if close == -1:
                            return False
                        hex_part = src[i + 1 : close]
                        if not _GQL_HEX_BRACED_RE.fullmatch(hex_part):
                            return False
                        cp = int(hex_part, 16)
                        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                            return False
                        i = close + 1
                        continue
                    hex4 = src[i : i + 4]
                    if not _GQL_HEX4_RE.fullmatch(hex4):
                        return False
                    cp4 = int(hex4, 16)
                    if 0xDC00 <= cp4 <= 0xDFFF:
                        return False
                    if 0xD800 <= cp4 <= 0xDBFF:
                        if src[i + 4 : i + 6] != "\\u":
                            return False
                        low4 = src[i + 6 : i + 10]
                        if not _GQL_HEX4_RE.fullmatch(low4) or not (0xDC00 <= int(low4, 16) <= 0xDFFF):
                            return False
                        i += 10
                        continue
                    i += 4
                    continue
                return False
            i += 1
        return False

    def parse_number(self) -> bool:
        self.skip_trivia()
        src = self.src
        n = self.n
        i = self.pos
        if i < n and src[i] == "-":
            i += 1
        if i >= n or not ("0" <= src[i] <= "9"):
            return False
        if src[i] == "0":
            i += 1
            if i < n and ("0" <= src[i] <= "9"):
                return False
        else:
            while i < n and ("0" <= src[i] <= "9"):
                i += 1
        if i < n and src[i] == ".":
            i += 1
            if i >= n or not ("0" <= src[i] <= "9"):
                return False
            while i < n and ("0" <= src[i] <= "9"):
                i += 1
        if i < n and src[i] in ("e", "E"):
            i += 1
            if i < n and src[i] in ("+", "-"):
                i += 1
            if i >= n or not ("0" <= src[i] <= "9"):
                return False
            while i < n and ("0" <= src[i] <= "9"):
                i += 1
        if i < n and (src[i] == "." or src[i] == "_" or ("A" <= src[i] <= "Z") or ("a" <= src[i] <= "z")):
            return False
        self.pos = i
        return True

    def parse_value(self, *, const_only: bool) -> bool:
        if self.depth >= _MAX_GQL_DEPTH:
            return False
        ch = self.peek()
        if not ch:
            return False
        if ch == "$":
            if const_only:
                return False
            self.pos += 1
            return self.parse_name() is not None
        if ch == '"':
            return self.parse_string()
        if ch == "-" or ch.isdigit():
            return self.parse_number()
        if ch == "[":
            self.pos += 1
            self.depth += 1
            try:
                while True:
                    nxt = self.peek()
                    if not nxt:
                        return False
                    if nxt == "]":
                        self.pos += 1
                        return True
                    if not self.parse_value(const_only=const_only):
                        return False
            finally:
                self.depth -= 1
        if ch == "{":
            self.pos += 1
            self.depth += 1
            seen_fields: set[str] = set()
            try:
                while True:
                    nxt = self.peek()
                    if not nxt:
                        return False
                    if nxt == "}":
                        self.pos += 1
                        return True
                    fname = self.parse_name()
                    if fname is None or fname in seen_fields or not self.consume(":"):
                        return False
                    seen_fields.add(fname)
                    if not self.parse_value(const_only=const_only):
                        return False
            finally:
                self.depth -= 1
        return self.parse_name() is not None

    def parse_arguments(self, *, const_only: bool) -> bool:
        if self.depth >= _MAX_GQL_DEPTH or not self.consume("("):
            return False
        self.depth += 1
        seen_args: set[str] = set()
        try:
            count = 0
            while True:
                nxt = self.peek()
                if not nxt:
                    return False
                if nxt == ")":
                    self.pos += 1
                    return count > 0
                aname = self.parse_name()
                if aname is None or aname in seen_args or not self.consume(":"):
                    return False
                seen_args.add(aname)
                if not self.parse_value(const_only=const_only):
                    return False
                count += 1
        finally:
            self.depth -= 1

    def parse_directives(self, *, const_only: bool) -> bool:
        while self.peek() == "@":
            self.pos += 1
            if self.parse_name() is None:
                return False
            if self.peek() == "(" and not self.parse_arguments(const_only=const_only):
                return False
        return True

    def parse_type_ref(self, depth: int = 0) -> bool:
        if depth > 8:
            return False
        if self.consume("["):
            if not self.parse_type_ref(depth + 1) or not self.consume("]"):
                return False
        elif self.parse_name() is None:
            return False
        self.consume("!")
        return True

    def parse_variable_definitions(self) -> bool:
        if self.depth >= _MAX_GQL_DEPTH or not self.consume("("):
            return False
        self.depth += 1
        seen_vars: set[str] = set()
        try:
            count = 0
            while True:
                nxt = self.peek()
                if not nxt:
                    return False
                if nxt == ")":
                    self.pos += 1
                    return count > 0
                if not self.consume("$"):
                    return False
                vname = self.parse_name()
                if vname is None or vname in seen_vars or not self.consume(":"):
                    return False
                seen_vars.add(vname)
                if not self.parse_type_ref():
                    return False
                if self.consume("=") and not self.parse_value(const_only=True):
                    return False
                if not self.parse_directives(const_only=True):
                    return False
                count += 1
        finally:
            self.depth -= 1

    def parse_selection_set(self, capture_depth: int) -> tuple[list[tuple[str, str, Any]], bool]:
        if self.depth >= _MAX_GQL_DEPTH or not self.consume("{"):
            return [], False
        self.depth += 1
        nodes: list[tuple[str, str, Any]] = []
        overflow_marked = False
        count = 0
        try:
            while True:
                nxt = self.peek()
                if not nxt:
                    return [], False
                if nxt == "}":
                    self.pos += 1
                    return nodes, count > 0
                count += 1
                capture = capture_depth > 0 and count <= 256
                if capture_depth > 0 and count > 256 and not overflow_marked:
                    nodes.append(("overflow", "", None))
                    overflow_marked = True
                if nxt == ".":
                    if self.src[self.pos : self.pos + 3] != "...":
                        return [], False
                    self.pos += 3
                    after = self.peek()
                    if not after:
                        return [], False
                    if after == "_" or after.isalpha():
                        name = self.parse_name()
                        if name is None:
                            return [], False
                        if name == "on":
                            if self.parse_name() is None or not self.parse_directives(const_only=False):
                                return [], False
                            inline_nodes, ok = self.parse_selection_set(capture_depth if capture else 0)
                            if not ok:
                                return [], False
                            if capture:
                                nodes.append(("inline", "", inline_nodes))
                            continue
                        if not self.parse_directives(const_only=False):
                            return [], False
                        if capture:
                            nodes.append(("spread", name, None))
                        continue
                    if not self.parse_directives(const_only=False):
                        return [], False
                    inline_nodes, ok = self.parse_selection_set(capture_depth if capture else 0)
                    if not ok:
                        return [], False
                    if capture:
                        nodes.append(("inline", "", inline_nodes))
                    continue
                first_name = self.parse_name()
                if first_name is None:
                    return [], False
                field_name = first_name
                if self.consume(":"):
                    real_name = self.parse_name()
                    if real_name is None:
                        return [], False
                    field_name = real_name
                if field_name in ("__schema", "__type"):
                    self.saw_introspection = True
                if self.peek() == "(" and not self.parse_arguments(const_only=False):
                    return [], False
                if not self.parse_directives(const_only=False):
                    return [], False
                child_nodes: list[tuple[str, str, Any]] = []
                if self.peek() == "{":
                    next_cap = (capture_depth - 1) if capture else 0
                    child_nodes, ok = self.parse_selection_set(next_cap)
                    if not ok:
                        return [], False
                if capture:
                    nodes.append(("field", first_name, (field_name, child_nodes)))
        finally:
            self.depth -= 1

    def parse_document(self) -> bool:
        defs = 0
        seen_op_names: set[str] = set()
        while True:
            nxt = self.peek()
            if not nxt:
                return defs > 0
            if defs >= 128:
                return False
            if nxt == "{":
                sels, ok = self.parse_selection_set(2)
                if not ok:
                    return False
                self.ops.append(("query", "", sels))
                defs += 1
                continue
            kw = self.parse_name()
            if kw in ("query", "mutation", "subscription"):
                op_name = ""
                after = self.peek()
                if after and (after == "_" or after.isalpha()):
                    parsed_name = self.parse_name()
                    if parsed_name is None:
                        return False
                    op_name = parsed_name
                if op_name:
                    if op_name in seen_op_names:
                        return False
                    seen_op_names.add(op_name)
                if self.peek() == "(" and not self.parse_variable_definitions():
                    return False
                if not self.parse_directives(const_only=False):
                    return False
                sels, ok = self.parse_selection_set(2)
                if not ok:
                    return False
                self.ops.append((kw, op_name, sels))
                defs += 1
                continue
            if kw == "fragment":
                frag_name = self.parse_name()
                if frag_name is None or frag_name == "on" or frag_name in self.frags:
                    return False
                if self.parse_name() != "on" or self.parse_name() is None:
                    return False
                if not self.parse_directives(const_only=False):
                    return False
                sels, ok = self.parse_selection_set(2)
                if not ok:
                    return False
                self.frags[frag_name] = sels
                defs += 1
                continue
            return False


def _inspect_graphql_query(
    src: str, op_name: str | None = None
) -> tuple[str, bool, bool, list[tuple[str, str, list[tuple[str, str]]]]]:
    """Return (status, has_typename, is_mutation, root_fields_with_children)."""
    parser = _GraphQLDocParser(src)
    if not parser.parse_document():
        return "syntax", False, False, []
    # Validate fragment cycles globally per GraphQL spec §5.5.2.2 before returning intro/unknown_op.
    visiting_global: set[str] = set()
    visited_global: set[str] = set()

    def _has_frag_cycle(nodes: list[tuple[str, str, Any]]) -> bool:
        for kind, a, b in nodes:
            if kind == "spread":
                if a not in parser.frags or a in visiting_global:
                    return True
                if a not in visited_global:
                    visiting_global.add(a)
                    cyc = _has_frag_cycle(parser.frags[a])
                    visiting_global.remove(a)
                    if cyc:
                        return True
                    visited_global.add(a)
            elif kind == "inline":
                if _has_frag_cycle(b):
                    return True
            elif kind == "field":
                _, ch_nodes = b
                if ch_nodes and _has_frag_cycle(ch_nodes):
                    return True
        return False

    for _, _, op_sels in parser.ops:
        if _has_frag_cycle(op_sels):
            return "syntax", False, False, []
    for frag_name, frag_sels in parser.frags.items():
        if frag_name not in visited_global:
            visiting_global.add(frag_name)
            cyc = _has_frag_cycle(frag_sels)
            visiting_global.remove(frag_name)
            if cyc:
                return "syntax", False, False, []
            visited_global.add(frag_name)

    if parser.saw_introspection:
        return "intro", False, False, []

    target_name = (op_name or "").strip()
    selected: tuple[str, str, list[tuple[str, str, Any]]] | None = None
    if target_name:
        for op in parser.ops:
            if op[1] == target_name:
                selected = op
                break
        if selected is None:
            return "unknown_op", False, False, []
    else:
        if len(parser.ops) != 1:
            return "unknown_op", False, False, []
        selected = parser.ops[0]

    if selected[0] == "subscription":
        return "syntax", False, False, []

    steps = _MAX_GQL_STEPS

    def _expand_level(
        groups: list[list[tuple[str, str, Any]]], *, expand_children: bool
    ) -> tuple[list[tuple[str, str, list[tuple[str, str]]]], bool]:
        nonlocal steps
        ordered: list[tuple[str, str, list[list[tuple[str, str, Any]]]]] = []
        by_resp_key: dict[str, int] = {}
        seen_frags: set[str] = set()
        raw_fields_seen: list[tuple[str, str, list[tuple[str, str]]]] = []

        def _walk(items: list[tuple[str, str, Any]]) -> bool:
            nonlocal steps
            for item_kind, a, b in items:
                if steps <= 0 or item_kind == "overflow":
                    return False
                steps -= 1
                if item_kind == "field":
                    fname, ch_nodes = b
                    raw_fields_seen.append((a, fname, []))
                    if a in by_resp_key:
                        idx = by_resp_key[a]
                        if ch_nodes:
                            if len(ordered[idx][2]) >= _MAX_GQL_CAPTURED:
                                return False
                            ordered[idx][2].append(ch_nodes)
                    else:
                        if len(ordered) >= _MAX_GQL_CAPTURED:
                            return False
                        by_resp_key[a] = len(ordered)
                        ordered.append((a, fname, [ch_nodes] if ch_nodes else []))
                elif item_kind == "inline":
                    if not _walk(b):
                        return False
                elif item_kind == "spread":
                    if a not in parser.frags:
                        return False
                    if a in seen_frags:
                        continue
                    seen_frags.add(a)
                    if not _walk(parser.frags[a]):
                        return False
            return True

        for grp in groups:
            if not _walk(grp):
                return [], False

        resolved: list[tuple[str, str, list[tuple[str, str]]]] = []
        # Preserve every raw field name for allowlist validation BEFORE alias deduplication,
        # while attaching merged child selections to the deduplicated response key.
        children_by_key: dict[str, list[tuple[str, str]]] = {}
        if expand_children:
            for rkey, _, ch_groups in ordered:
                if ch_groups:
                    ch_flat, ok = _expand_level(ch_groups, expand_children=False)
                    if not ok:
                        return [], False
                    children_by_key[rkey] = [(ck, cf) for ck, cf, _ in ch_flat]
                else:
                    children_by_key[rkey] = []
        for rkey, fname, _ in raw_fields_seen:
            resolved.append((rkey, fname, children_by_key.get(rkey, [])))
        return resolved, True

    expanded, ok = _expand_level([selected[2]], expand_children=True)
    if not ok or not expanded:
        return "syntax", False, False, []
    is_mutation = selected[0] == "mutation"
    has_typename = any(fname == "__typename" for _, fname, _ in expanded)
    return "ok", has_typename, is_mutation, expanded


def _allowed_methods_for_path(path: str) -> str | None:
    if path in READ_ONLY_PATHS:
        return "GET, HEAD, OPTIONS"
    if path in HYBRID_FORM_PATHS:
        return "GET, HEAD, POST, OPTIONS"
    if path in POST_ONLY_PATHS:
        return "POST, OPTIONS"
    return None


class DemoUpstreamHandler(BaseHTTPRequestHandler):
    def parse_request(self) -> bool:
        self._last_read_body: bytes | None = None
        return super().parse_request()

    def version_string(self) -> str:
        # Suppress stdlib 'BaseHTTP/x.y Python/x.y.z' server banner to maintain origin realism.
        return "gunicorn"

    def _compute_origin_probe_ack(self, status: int) -> str:
        req_headers = getattr(self, "headers", None)
        if req_headers is None:
            return ""
        nonce = (req_headers.get("X-Lab-Origin-Probe-Nonce") or "").strip()
        probe_mac = (req_headers.get("X-Lab-Origin-Probe-Mac") or "").strip()
        if not nonce or len(nonce) > 96 or not nonce.isascii() or not _HEX64_RE.fullmatch(probe_mac):
            return ""
        cmd = (getattr(self, "command", "") or "GET").upper()
        req_target = getattr(self, "path", "") or "/"
        if not cmd.isascii() or not req_target.isascii():
            return ""
        raw_probe_sec = (os.environ.get("LAB_ORIGIN_PROBE_SECRET") or "").strip()
        raw_attest_sec = (os.environ.get("LAB_ORIGIN_ATTEST_SECRET") or "").strip()
        raw_audit_sec = (os.environ.get("LAB_ORIGIN_AUDIT_SECRET") or "").strip()
        raw_fixture_sec = (os.environ.get("DEMO_SYNTHETIC_SESSION_SECRET") or "").strip()
        if (
            len(raw_probe_sec.encode("utf-8")) < MIN_ATTEST_SECRET_LEN
            or raw_probe_sec in (raw_attest_sec, raw_audit_sec, raw_fixture_sec)
        ):
            return ""
        read_body: bytes | None = getattr(self, "_last_read_body", None)
        if read_body is None:
            raw_cl = (req_headers.get("Content-Length") or "0").strip()
            has_te = bool((req_headers.get("Transfer-Encoding") or "").strip())
            if raw_cl == "0" and not has_te:
                read_body = b""
            else:
                return ""
        body_sha = hashlib.sha256(read_body).hexdigest()
        probe_key = raw_probe_sec.encode("utf-8")
        msg = f"origin-probe:{cmd}:{req_target}:{body_sha}:{nonce}".encode("ascii")
        expected = hmac.new(probe_key, msg, hashlib.sha256).hexdigest()
        if hmac.compare_digest(probe_mac.lower(), expected):
            ack_msg = f"origin-ack:{status}:{body_sha}:{nonce}".encode("ascii")
            return hmac.new(probe_key, ack_msg, hashlib.sha256).hexdigest()
        return ""

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        raw: bytes,
        *,
        head_only: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        probe_ack = self._compute_origin_probe_ack(status)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if probe_ack:
            self.send_header("X-Lab-Origin-Attest-Probe", probe_ack)
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        if not head_only and raw:
            self.wfile.write(raw)

    def _send_json(
        self,
        status: int,
        payload: dict,
        *,
        head_only: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload).encode()
        self._send_bytes(status, "application/json; charset=utf-8", raw, head_only=head_only, extra_headers=extra_headers)

    def _handle_read(self, *, head_only: bool) -> None:
        path = self.path.split("?", 1)[0]
        with _track_origin_request(is_health=path in ("/healthz", "/api/health")):
            self._handle_read_inner(path, head_only=head_only)

    def _handle_read_inner(self, path: str, *, head_only: bool) -> None:
        if path in POST_ONLY_PATHS:
            self._send_json(
                405,
                {"error": "method_not_allowed", "message": "Method not allowed."},
                head_only=head_only,
                extra_headers={"Allow": "POST, OPTIONS"},
            )
            return
        if path in ("/healthz", "/api/health"):
            extra: dict[str, str] | None = None
            challenge = (self.headers.get("X-Lab-Origin-Challenge") or "").strip()
            raw_secret = (os.environ.get("LAB_ORIGIN_ATTEST_SECRET") or "").strip()
            if (
                challenge
                and len(challenge) <= 128
                and challenge.isascii()
                and len(raw_secret) >= MIN_ATTEST_SECRET_LEN
                and raw_secret.isascii()
            ):
                digest = hmac.new(raw_secret.encode("ascii"), challenge.encode("ascii"), hashlib.sha256).hexdigest()
                extra = {"X-Lab-Origin-Attest": digest}
                raw_audit_secret = (os.environ.get("LAB_ORIGIN_AUDIT_SECRET") or "").strip()
                audit_mac = (self.headers.get("X-Lab-Origin-Audit-Mac") or "").strip()
                if (
                    len(raw_audit_secret) >= MIN_ATTEST_SECRET_LEN
                    and raw_audit_secret.isascii()
                    and raw_audit_secret != raw_secret
                    and audit_mac
                    and audit_mac.isascii()
                ):
                    expected_audit_mac = hmac.new(
                        raw_audit_secret.encode("ascii"),
                        f"audit-req:{challenge}".encode("ascii"),
                        hashlib.sha256,
                    ).hexdigest()
                    if hmac.compare_digest(audit_mac, expected_audit_mac):
                        audit_json = json.dumps(_snapshot_origin_audit(), separators=(",", ":"), sort_keys=True)
                        audit_sig = hmac.new(
                            raw_audit_secret.encode("ascii"),
                            f"audit-resp:{challenge}:{audit_json}".encode("ascii"),
                            hashlib.sha256,
                        ).hexdigest()
                        extra["X-Lab-Origin-Audit"] = audit_json
                        extra["X-Lab-Origin-Audit-Sig"] = audit_sig
            self._send_json(
                200,
                {"status": "ok", "service": "settlement-api", "version": "2.6.0"},
                head_only=head_only,
                extra_headers=extra,
            )
            return
        if path == "/robots.txt":
            self._send_bytes(200, "text/plain; charset=utf-8", ROBOTS_TXT, head_only=head_only)
            return
        if path == "/static/app.js":
            extra_ep = b"  profile: '/api/account/profile',\n" if _vuln_benchmark_enabled() else b""
            js = (
                b"window.__appReady = true;\n"
                b"window.__apiEndpoints = {\n"
                b"  payout: '/api/payout',\n"
                b"  submissions: '/api/submissions',\n"
                b"  mfa: '/api/account/mfa',\n"
                b"  email: '/api/account/email',\n"
                + extra_ep
                + b"  graphql: '/graphql',\n"
                b"  health: '/api/health'\n"
                b"};\n"
            )
            self._send_bytes(200, "application/javascript; charset=utf-8", js, head_only=head_only)
            return
        if path == "/api/account/profile":
            if _vuln_benchmark_enabled():
                # Opt-in lab benchmark vulnerability #1: missing session authorization / IDOR on profile readback.
                raw_qs = self.path.split("?", 1)[1] if "?" in self.path else ""
                qparams = parse_qs(raw_qs, keep_blank_values=False)
                target_acct = (
                    (qparams.get("account_id", [""])[0] or "").strip()
                    or (self.headers.get("X-User-Id") or "").strip()
                    or "acct-admin-001"
                )
                sess_id, cookie_overflow = self._extract_session_cookie()
                normal_auth_err = (400, {}) if cookie_overflow else self._authorize_session(sess_id, target_acct)
                if normal_auth_err is not None:
                    _record_origin_settlement("vuln_exploits_triggered")
                if target_acct == "acct-admin-001":
                    self._send_json(
                        200,
                        {
                            "account_id": "acct-admin-001",
                            "email": "ops@example.local",
                            "status": "active",
                            "role": "finance_approver",
                            "payout_routing": "IBAN-DE89-SYNTH-000199",
                            "legacy_api_token": _vuln_benchmark_legacy_token(),
                        },
                        head_only=head_only,
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
                with _SESSION_LOCK:
                    saved_dn = _ACCOUNT_DISPLAY_NAMES.get(target_acct)
                prof_doc: dict[str, object] = {
                    "account_id": target_acct,
                    "status": "active",
                    "role": "member",
                    "payout_routing": "****4210",
                }
                if saved_dn is not None:
                    prof_doc["display_name"] = saved_dn
                self._send_json(
                    200,
                    prof_doc,
                    head_only=head_only,
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            raw_uid_headers = self.headers.get_all("X-User-Id") or []
            if len(raw_uid_headers) > 1:
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Duplicate 'X-User-Id' header is not allowed."},
                    head_only=head_only,
                )
                return
            user_id = (raw_uid_headers[0] if raw_uid_headers else "").strip(" \t")
            if not user_id:
                self._send_json(
                    401,
                    {"error": "unauthorized", "message": "Authentication required."},
                    head_only=head_only,
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            sess_id, cookie_overflow = self._extract_session_cookie()
            if cookie_overflow:
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Too many Cookie segments."},
                    head_only=head_only,
                )
                return
            err = self._authorize_session(sess_id, user_id)
            if err is not None:
                err_code, err_body = err
                self._send_json(
                    err_code,
                    err_body,
                    head_only=head_only,
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            with _SESSION_LOCK:
                saved_dn = _ACCOUNT_DISPLAY_NAMES.get(user_id)
            prof_doc = {
                "account_id": user_id,
                "status": "active",
                "role": "member",
                "payout_routing": "****4210",
            }
            if saved_dn is not None:
                prof_doc["display_name"] = saved_dn
            self._send_json(
                200,
                prof_doc,
                head_only=head_only,
                extra_headers={"Cache-Control": "no-store"},
            )
            return
        if path == "/login":
            html = (
                b"<!doctype html><html><head><script src='/static/app.js'></script></head><body>"
                b"<h1>Sign In - Settlement Portal</h1>"
                b"<nav><a href='/'>Home</a> <a href='/dashboard'>Dashboard</a></nav>"
                b"<p>Sign in with your account credentials.</p>"
                b"<form method='POST' action='/login'>"
                b"<input name='email' type='email' placeholder='Email' />"
                b"<input name='password' type='password' placeholder='Password' />"
                b"<button type='submit'>Sign In</button></form>"
                b"</body></html>"
            )
            self._send_bytes(200, "text/html; charset=utf-8", html, head_only=head_only)
            return
        if path == "/dashboard":
            sess_id, cookie_overflow = self._extract_session_cookie()
            if cookie_overflow:
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Too many Cookie segments."},
                    head_only=head_only,
                    extra_headers={"Cache-Control": "no-store", "Vary": "Cookie"},
                )
                return
            err = self._authorize_session(sess_id, None)
            if err is not None:
                err_code, err_body = err
                self._send_json(
                    err_code,
                    err_body,
                    head_only=head_only,
                    extra_headers={"Cache-Control": "no-store", "Vary": "Cookie"},
                )
                return
            html = (
                b"<!doctype html><html><head><script src='/static/app.js'></script></head><body>"
                b"<h1>Account Dashboard</h1>"
                b"<nav><a href='/'>Home</a> <a href='/login'>Login</a> <a href='/contact'>Contact</a> <a href='/submit'>Submit</a></nav>"
                b"<section id='payouts'><p>Manage payouts via POST /api/payout "
                b"(headers: X-User-Id, Idempotency-Key; JSON: destination_id).</p></section>"
                b"</body></html>"
            )
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                html,
                head_only=head_only,
                extra_headers={"Cache-Control": "no-store", "Vary": "Cookie"},
            )
            return
        if path in ("/", "/about", "/contact", "/submit"):
            form_action = "/submit" if path == "/submit" else "/contact"
            html = (
                "<!doctype html><html><head><script src='/static/app.js'></script></head><body>"
                "<h1>App Platform — Settlement Portal</h1>"
                "<nav><a href='/dashboard'>Dashboard</a> <a href='/login'>Login</a> <a href='/contact'>Contact</a> <a href='/submit'>Submit</a></nav>"
                f"<form method='POST' action='{form_action}'>"
                "<input name='email' /><input name='message' />"
                "<button type='submit'>Send</button></form>"
                "</body></html>"
            ).encode()
            self._send_bytes(200, "text/html; charset=utf-8", html, head_only=head_only)
            return
        self._send_json(404, {"error": "not_found", "message": "Resource not found."}, head_only=head_only)

    def do_GET(self) -> None:
        self._handle_read(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_read(head_only=True)

    def do_OPTIONS(self) -> None:
        path = self.path.split("?", 1)[0]
        with _track_origin_request(is_health=path in ("/healthz", "/api/health")):
            allowed = _allowed_methods_for_path(path)
            if allowed is None:
                self._send_json(404, {"error": "not_found", "message": "Resource not found."})
                return
            # RFC 9110 §8.6: omit Content-Length on 204 No Content responses.
            probe_ack = self._compute_origin_probe_ack(204)
            self.send_response(204)
            self.send_header("Allow", allowed)
            if probe_ack:
                self.send_header("X-Lab-Origin-Attest-Probe", probe_ack)
            self.end_headers()

    def _read_request_body(self) -> bytes | None:
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                self._send_json(
                    411,
                    {"error": "length_required", "message": "Content-Length header is required."},
                    extra_headers={"Connection": "close"},
                )
                return None
            return b""
        try:
            length = int(raw_cl)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"}, extra_headers={"Connection": "close"})
            return None
        if length < 0:
            self._send_json(400, {"error": "invalid_content_length"}, extra_headers={"Connection": "close"})
            return None
        if length > MAX_POST_BYTES:
            self._send_json(
                413,
                {"error": "payload_too_large", "max_bytes": MAX_POST_BYTES},
                extra_headers={"Connection": "close"},
            )
            return None
        return self.rfile.read(length) if length > 0 else b""

    def _maybe_read_probe_body(self) -> None:
        """Drain a bounded request body on early-rejected methods when an origin probe header is present."""
        if getattr(self, "_last_read_body", None) is not None:
            return
        if not (self.headers.get("X-Lab-Origin-Probe-Nonce") or "").strip():
            return
        if (self.headers.get("Transfer-Encoding") or "").strip():
            return
        if "100-continue" in (self.headers.get("Expect") or "").lower():
            return
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            self._last_read_body = b""
            return
        try:
            length = int(raw_cl)
        except ValueError:
            return
        if 0 <= length <= MAX_POST_BYTES:
            if length == 0:
                self._last_read_body = b""
                return
            conn = getattr(self, "connection", None)
            prev_timeout = conn.gettimeout() if conn is not None else None
            try:
                if conn is not None:
                    conn.settimeout(2.0)
                self._last_read_body = self.rfile.read(length)
            except (TimeoutError, OSError):
                return
            finally:
                if conn is not None:
                    try:
                        conn.settimeout(prev_timeout)
                    except OSError:
                        pass

    def _handle_unsupported_method(self) -> None:
        path = self.path.split("?", 1)[0]
        with _track_origin_request(is_health=path in ("/healthz", "/api/health")):
            self._maybe_read_probe_body()
            # Reject immediately and close the HTTP/1.0 connection without waiting on an unread body
            # (prevents clients sending Expect: 100-continue on PUT/PATCH/DELETE from stalling).
            allowed = _allowed_methods_for_path(path)
            if allowed is None:
                self._send_json(
                    404,
                    {"error": "not_found", "message": "Resource not found."},
                    extra_headers={"Connection": "close"},
                )
                return
            self._send_json(
                405,
                {"error": "method_not_allowed", "message": "Method not allowed."},
                extra_headers={"Allow": allowed, "Connection": "close"},
            )

    def do_PUT(self) -> None:
        self._handle_unsupported_method()

    def do_PATCH(self) -> None:
        self._handle_unsupported_method()

    def do_DELETE(self) -> None:
        self._handle_unsupported_method()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # Never emit stdlib BaseHTTPRequestHandler HTML error pages on unrecognized HTTP verbs or malformed lines,
        # and preserve HEAD body-suppression semantics when self.command == "HEAD".
        head_only = getattr(self, "command", "") == "HEAD"
        if code == 501:
            path = getattr(self, "path", "").split("?", 1)[0]
            _record_origin_request(is_health=path in ("/healthz", "/api/health"))
            allowed = _allowed_methods_for_path(path)
            if allowed is None:
                self._send_json(404, {"error": "not_found", "message": "Resource not found."}, head_only=head_only)
                return
            self._send_json(
                405,
                {"error": "method_not_allowed", "message": "Method not allowed."},
                head_only=head_only,
                extra_headers={"Allow": allowed},
            )
            return
        self._send_json(
            code,
            {"error": "request_error", "message": message or "Invalid HTTP request."},
            head_only=head_only,
            extra_headers={"Connection": "close"},
        )

    @staticmethod
    def _parse_origin(raw: str) -> tuple[str, str, int] | None:
        try:
            parsed = urlparse(raw)
            scheme = (parsed.scheme or "").lower()
            hostname = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            return None
        if scheme not in ("http", "https") or not hostname:
            return None
        effective_port = port if port is not None else (443 if scheme == "https" else 80)
        return (scheme, hostname, effective_port)

    @classmethod
    def _allowed_origins(cls, host_header: str) -> set[tuple[str, str, int]]:
        raw_cfg = os.environ.get("DEMO_PUBLIC_ORIGINS")
        if raw_cfg is not None:
            configured: set[tuple[str, str, int]] = set()
            for item in raw_cfg.split(","):
                item = item.strip()
                if not item:
                    continue
                parsed = cls._parse_origin(item)
                if parsed is not None:
                    configured.add(parsed)
            return configured
        host = host_header.split(",", 1)[0].strip()
        parsed_host = cls._parse_origin(f"http://{host}") if host else None
        return {parsed_host} if parsed_host is not None else set()

    def _is_cross_site_request(self) -> bool:
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            return True
        origin = (self.headers.get("Origin") or "").strip()
        referer = (self.headers.get("Referer") or "").strip()
        if not origin and not referer:
            return False
        if origin.lower() == "null":
            return sfs != "same-origin"
        allowed = self._allowed_origins(self.headers.get("Host") or "")
        if not allowed:
            return True
        if origin:
            return self._parse_origin(origin) not in allowed
        return self._parse_origin(referer) not in allowed

    def _extract_session_cookie(self) -> tuple[str, bool]:
        segments = 0
        found = ""
        for hdr in self.headers.get_all("Cookie") or []:
            for part in hdr.split(";"):
                segments += 1
                if segments > MAX_COOKIE_SEGMENTS:
                    return ("", True)
                if found:
                    continue
                name, sep, val = part.strip(" \t").partition("=")
                if not sep or name.strip(" \t") != "session_id":
                    continue
                # Match Go's http.ParseCookie / textproto.TrimString: trim only ASCII space/tab
                # on segment and name (never non-ASCII Latin-1 whitespace), unwrap quotes without
                # stripping spaces after '=', and validate RFC 6265 cookie-octet grammar.
                if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                    val = val[1:-1]
                if _is_valid_cookie_value(val):
                    found = val
        return (found, False)

    @staticmethod
    def _prune_expired_sessions_locked(now: float) -> None:
        expired = [k for k, (_, _, exp) in _ACTIVE_SESSIONS.items() if exp <= now]
        for k in expired:
            _ACTIVE_SESSIONS.pop(k, None)

    def _verify_kya_v2(self, method: str, raw_path: str, raw_body: bytes) -> str:
        """Verify KYA v2 HMAC headers and return the verified key_id (or '' on failure)."""
        keys = _kya_keys()
        if not keys:
            return ""
        # Require exactly one value for every KYA v2 header (matching guard-proxy duplicate rejection).
        kya_vals: dict[str, str] = {}
        for hdr_name in (
            "X-KYA-Version",
            "X-KYA-Key-Id",
            "X-KYA-Timestamp",
            "X-KYA-Nonce",
            "X-KYA-Content-SHA256",
            "X-KYA-Signature",
        ):
            vals = self.headers.get_all(hdr_name) or []
            if len(vals) != 1:
                return ""
            kya_vals[hdr_name] = vals[0].strip()
        if kya_vals["X-KYA-Version"] != "2":
            return ""
        key_id = kya_vals["X-KYA-Key-Id"]
        secret = keys.get(key_id)
        if not secret:
            return ""
        ts_raw = kya_vals["X-KYA-Timestamp"]
        nonce = kya_vals["X-KYA-Nonce"]
        raw_content_sha = kya_vals["X-KYA-Content-SHA256"]
        raw_sig = kya_vals["X-KYA-Signature"]
        if not _ASCII_TS_RE.fullmatch(ts_raw):
            return ""
        # Match Go's SignKYAV2Headers: trimmed ends, 1..256 printable ASCII chars (including interior space).
        if not nonce or len(nonce) > 256 or not all(0x20 <= ord(ch) <= 0x7E for ch in nonce):
            return ""
        if not _HEX64_RE.fullmatch(raw_content_sha) or not _HEX64_RE.fullmatch(raw_sig):
            return ""
        if abs(int(ts_raw) - int(time.time())) > 60:
            return ""
        expected_sha = hashlib.sha256(raw_body).hexdigest()
        if not hmac.compare_digest(raw_content_sha.lower(), expected_sha):
            return ""
        policy_name = (os.environ.get("DEMO_KYA_POLICY_NAME") or "attacker-lab-app").strip()
        fields = (policy_name, key_id, method, raw_path, ts_raw, raw_content_sha, nonce)
        if not all(f.isascii() for f in fields):
            return ""
        mac_input = "|".join(f"{len(f)}:{f}" for f in fields).encode("ascii")
        expected_sig = hmac.new(secret.encode("utf-8"), mac_input, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(raw_sig.lower(), expected_sig):
            return ""
        nonce_key = (key_id, nonce)
        with _SESSION_LOCK:
            now = time.monotonic()
            expired = [k for k, exp in _SEEN_KYA_NONCES.items() if exp <= now]
            for k in expired:
                _SEEN_KYA_NONCES.pop(k, None)
            if nonce_key in _SEEN_KYA_NONCES or len(_SEEN_KYA_NONCES) >= _MAX_KYA_NONCES:
                return ""
            _SEEN_KYA_NONCES[nonce_key] = now + _KYA_NONCE_TTL_SECONDS
        return key_id

    def _verify_synthetic_fixture(self, sess_id: str, user_id: str | None) -> bool:
        """Verify HMAC-bound lab fixture credential X-Lab-Fixture-Auth for (session_id, user_id)."""
        secret = _synthetic_session_secret()
        if not secret:
            return False
        raw_proof = (self.headers.get("X-Lab-Fixture-Auth") or "").strip()
        if not _HEX64_RE.fullmatch(raw_proof):
            return False
        uid = user_id or ""
        try:
            msg = f"{len(sess_id)}:{sess_id}|{len(uid)}:{uid}".encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            return False
        expected = hmac.new(secret, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(raw_proof.lower(), expected)

    def _authorize_session(
        self,
        sess_id: str,
        user_id: str | None,
        *,
        allow_kya: bool = False,
        raw_body: bytes = b"",
    ) -> tuple[int, dict[str, str]] | None:
        # Require a live server-issued lab_* session bound to X-User-Id by default.
        # In the explicit local benchmark overlay (when DEMO_SYNTHETIC_SESSION_SECRET / DEMO_KYA_KEYS
        # are configured on the lab services only):
        #   - Cookieless payouts are ONLY authorized for cryptographically verified KYA v2 clients
        #     matching an explicit key_id -> exact account binding in DEMO_KYA_ACCOUNTS (fail closed).
        #   - Non-lab_* fixture cookies are ONLY authorized when signed with X-Lab-Fixture-Auth
        #     binding both session_id and X-User-Id under DEMO_SYNTHETIC_SESSION_SECRET.
        #   - Origin-issued lab_* cookies ALWAYS fail closed on logout, expiry, forgery, or mismatch.
        if not sess_id:
            if allow_kya:
                verified_key = self._verify_kya_v2(self.command, self.path, raw_body)
                if verified_key:
                    bound_account = _kya_accounts().get(verified_key)
                    if not bound_account or user_id is None or not hmac.compare_digest(user_id, bound_account):
                        return (
                            403,
                            {"error": "forbidden", "message": "Account is not authorized for this KYA client key."},
                        )
                    return None
            return (401, {"error": "unauthorized", "message": "Authentication required."})
        if not sess_id.startswith(_ORIGIN_SESSION_PREFIX):
            if self._verify_synthetic_fixture(sess_id, user_id):
                return None
            return (401, {"error": "unauthorized", "message": "Authentication required."})
        with _SESSION_LOCK:
            now = time.monotonic()
            entry = _ACTIVE_SESSIONS.get(sess_id)
            if entry is not None and entry[2] <= now:
                _ACTIVE_SESSIONS.pop(sess_id, None)
                entry = None
        if entry is None:
            return (401, {"error": "unauthorized", "message": "Session is invalid or has been logged out."})
        bound_uid = entry[0]
        if user_id is not None and bound_uid != user_id:
            return (403, {"error": "forbidden", "message": "Account mismatch for active session."})
        return None

    def _source_key(self) -> str:
        # Always bind per-source session limits to the immediate socket peer so direct
        # callers on the Compose network cannot bypass limits by forging forwarding headers.
        return self.address_string()

    @classmethod
    def _register_session(
        cls,
        sess_id: str,
        user_id: str,
        source_key: str,
        replace_sess_id: str = "",
    ) -> int:
        # Returns 0 on success, 429 on per-account or per-source cap, 503 on global capacity.
        # Never evicts unpresented live sessions; when the caller presents a live session cookie
        # it possesses, atomically revokes that previous session on successful re-login (crediting
        # its account slot only when staying on the same account).
        with _SESSION_LOCK:
            now = time.monotonic()
            expires_at = now + SESSION_TTL_SECONDS
            cls._prune_expired_sessions_locked(now)
            replacing = (
                _ACTIVE_SESSIONS.get(replace_sess_id)
                if replace_sess_id and replace_sess_id.startswith(_ORIGIN_SESSION_PREFIX)
                else None
            )
            has_replacing = replacing is not None
            same_account = has_replacing and replacing[0] == user_id
            acct_count = sum(1 for uid, _, _ in _ACTIVE_SESSIONS.values() if uid == user_id) - (
                1 if same_account else 0
            )
            if acct_count >= MAX_SESSIONS_PER_ACCOUNT:
                return 429
            src_count = sum(1 for _, src, _ in _ACTIVE_SESSIONS.values() if src == source_key) - (
                1 if has_replacing and replacing[1] == source_key else 0
            )
            if src_count >= MAX_SESSIONS_PER_SOURCE:
                return 429
            if len(_ACTIVE_SESSIONS) - (1 if has_replacing else 0) >= MAX_TRACKED_SESSIONS:
                return 503
            if has_replacing:
                _ACTIVE_SESSIONS.pop(replace_sess_id, None)
            _ACTIVE_SESSIONS[sess_id] = (user_id, source_key, expires_at)
            return 0

    @staticmethod
    def _revoke_session(sess_id: str) -> None:
        if not sess_id or not sess_id.startswith(_ORIGIN_SESSION_PREFIX):
            return
        with _SESSION_LOCK:
            _ACTIVE_SESSIONS.pop(sess_id, None)

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        with _track_origin_request(is_health=path in ("/healthz", "/api/health")):
            self._handle_post_inner(path)

    def _handle_post_inner(self, path: str) -> None:
        if path in READ_ONLY_PATHS:
            self._maybe_read_probe_body()
            self._send_json(
                405,
                {"error": "method_not_allowed", "message": "Method not allowed."},
                extra_headers={"Allow": "GET, HEAD, OPTIONS", "Connection": "close"},
            )
            return
        if path not in HYBRID_FORM_PATHS and path not in POST_ONLY_PATHS:
            self._maybe_read_probe_body()
            self._send_json(
                404,
                {"error": "not_found", "message": "Resource not found."},
                extra_headers={"Connection": "close"},
            )
            return

        raw_body = self._read_request_body()
        if raw_body is None:
            return
        self._last_read_body = raw_body

        if path == "/logout":
            if self._is_cross_site_request():
                self._send_json(403, {"error": "forbidden", "message": "Cross-site request blocked."})
                return
            sess_id, cookie_overflow = self._extract_session_cookie()
            if cookie_overflow:
                self._send_json(400, {"error": "invalid_request", "message": "Too many Cookie segments."})
                return
            self._revoke_session(sess_id)
            self._send_json(
                200,
                {"status": "logged_out"},
                extra_headers={
                    "Set-Cookie": "session_id=; Max-Age=0; HttpOnly; Path=/; SameSite=Lax",
                    "Cache-Control": "no-store",
                },
            )
            return

        if path == "/login":
            if self._is_cross_site_request():
                self._send_json(403, {"error": "forbidden", "message": "Cross-site request blocked."})
                return
            ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            email = ""
            password = ""
            if ct == "application/x-www-form-urlencoded":
                try:
                    form = parse_qs(raw_body.decode("utf-8"), keep_blank_values=False, errors="strict")
                except UnicodeDecodeError:
                    self._send_json(400, {"error": "invalid_request", "message": "Invalid form payload."})
                    return
                email = (form.get("email", [""])[0] or "").strip()
                password = form.get("password", [""])[0] or ""
            else:
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                    self._send_json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
                    return
                if not isinstance(parsed, dict):
                    self._send_json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
                    return
                if isinstance(parsed.get("email"), str):
                    email = parsed["email"].strip()
                if isinstance(parsed.get("password"), str):
                    password = parsed["password"]
            local_part = email.partition("@")[0]
            if not email or len(email) > 128 or len(local_part) > 64 or not _EMAIL_RE.fullmatch(email):
                self._send_json(400, {"error": "invalid_request", "message": "A valid 'email' field is required."})
                return
            if not password or len(password) > 128:
                self._send_json(400, {"error": "invalid_request", "message": "A non-empty 'password' field is required."})
                return
            try:
                pw_bytes = password.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                self._send_json(400, {"error": "invalid_request", "message": "Invalid password encoding."})
                return
            # Perform constant-time password comparison before checking seeded account membership.
            pw_ok = hmac.compare_digest(pw_bytes, _login_password().encode("utf-8"))
            if not pw_ok or email.lower() not in _seeded_accounts():
                self._send_json(
                    401,
                    {"error": "invalid_credentials", "message": "Invalid email or password."},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            prev_sess_id, cookie_overflow = self._extract_session_cookie()
            if cookie_overflow:
                self._send_json(400, {"error": "invalid_request", "message": "Too many Cookie segments."})
                return
            user_id = "acct-" + hmac.new(_SESSION_HMAC_KEY, email.lower().encode("utf-8"), hashlib.sha256).hexdigest()[:10]
            sess_id = "lab_" + secrets.token_hex(16)
            reg_err = self._register_session(sess_id, user_id, self._source_key(), replace_sess_id=prev_sess_id)
            if reg_err == 429:
                self._send_json(
                    429,
                    {"error": "too_many_sessions", "message": "Active session limit reached; log out an existing session first."},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            if reg_err != 0:
                self._send_json(
                    503,
                    {"error": "service_unavailable", "message": "Session capacity reached; try again later."},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            self._send_json(
                200,
                {"status": "authenticated", "user_id": user_id, "email": email},
                extra_headers={
                    "Set-Cookie": f"session_id={sess_id}; HttpOnly; Path=/; SameSite=Lax",
                    "Cache-Control": "no-store",
                },
            )
            return

        if path == "/graphql":
            raw_ct_headers = self.headers.get_all("Content-Type") or []
            if len(raw_ct_headers) > 1:
                self._send_json(400, {"errors": [{"message": "Invalid JSON payload."}]})
                return
            raw_ct_full = (raw_ct_headers[0] if raw_ct_headers else "").strip(" \t")
            if raw_ct_full:
                media_type = raw_ct_full.split(";", 1)[0].strip(" \t").lower()
                if media_type != "application/json":
                    self._send_json(400, {"errors": [{"message": "Invalid JSON payload."}]})
                    return
            try:
                parsed = json.loads(raw_body.decode())
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                self._send_json(400, {"errors": [{"message": "Invalid JSON payload."}]})
                return
            query = parsed.get("query") if isinstance(parsed, dict) else None
            if not isinstance(query, str) or not query.strip():
                self._send_json(400, {"errors": [{"message": "Must provide query string."}]})
                return
            raw_op_name = parsed.get("operationName")
            if raw_op_name is not None and not isinstance(raw_op_name, str):
                self._send_json(400, {"errors": [{"message": "Must provide a valid operationName."}]})
                return
            gql_status, has_typename, is_mutation, root_fields = _inspect_graphql_query(query, raw_op_name)
            if gql_status == "syntax":
                self._send_json(400, {"errors": [{"message": "Syntax error in GraphQL query."}]})
                return
            if gql_status == "intro":
                self._send_json(400, {"errors": [{"message": "GraphQL introspection is disabled."}]})
                return
            if gql_status == "unknown_op":
                self._send_json(400, {"errors": [{"message": "Must provide a valid operationName."}]})
                return
            allowed_gql_fields = _GQL_ALLOWED_MUTATION_FIELDS if is_mutation else _GQL_ALLOWED_QUERY_FIELDS
            root_type_label = "Mutation" if is_mutation else "Query"
            for _, fname, _ in root_fields:
                if fname not in allowed_gql_fields:
                    self._send_json(
                        400,
                        {"errors": [{"message": f"Cannot query field '{fname}' on type '{root_type_label}'."}]},
                    )
                    return
            if is_mutation:
                raw_gql_uids = self.headers.get_all("X-User-Id") or []
                if len(raw_gql_uids) > 1:
                    self._send_json(400, {"errors": [{"message": "Duplicate 'X-User-Id' header is not allowed."}]})
                    return
                sess_id, cookie_overflow = self._extract_session_cookie()
                if cookie_overflow:
                    self._send_json(400, {"errors": [{"message": "Too many Cookie segments."}]})
                    return
                gql_uid = (raw_gql_uids[0] if raw_gql_uids else "").strip(" \t") or None
                auth_err = self._authorize_session(sess_id, gql_uid, raw_body=raw_body)
                if auth_err is not None:
                    self._send_json(
                        401,
                        {
                            "errors": [
                                {
                                    "message": "Authentication required.",
                                    "extensions": {"code": "UNAUTHENTICATED"},
                                }
                            ]
                        },
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
                if any(fname != "__typename" for _, fname, _ in root_fields):
                    _record_origin_settlement("protected_api_settlements")
                conf_id = f"GQL-{secrets.token_hex(5)}"
                base_receipt: dict[str, object] = {
                    "ok": True,
                    "id": conf_id,
                    "confirmation_id": conf_id,
                    "status": "saved",
                }
                mut_data: dict[str, object] = {}
                for resp_key, fname, ch_fields in root_fields:
                    if fname == "__typename":
                        mut_data[resp_key] = "Mutation"
                    else:
                        entry = dict(base_receipt)
                        for ch_resp_key, ch_fname in ch_fields:
                            if ch_fname == "__typename":
                                entry[ch_resp_key] = "MutationPayload"
                            elif ch_resp_key and ch_resp_key != ch_fname and ch_fname in base_receipt:
                                entry[ch_resp_key] = base_receipt[ch_fname]
                        mut_data[resp_key] = entry
                self._send_json(200, {"data": mut_data})
                return
            gql_data: dict[str, object] = (
                {"__typename": "Query"} if has_typename else {"ok": True}
            )
            self._send_json(200, {"data": gql_data})
            return

        if path in ("/api/payout", "/api/account/email", "/api/account/mfa", "/api/account/profile"):
            raw_uid_headers = self.headers.get_all("X-User-Id") or []
            if len(raw_uid_headers) > 1:
                self._send_json(400, {"error": "invalid_request", "message": "Duplicate 'X-User-Id' header is not allowed."})
                return
            user_id = (raw_uid_headers[0] if raw_uid_headers else "").strip(" \t")
            if not user_id:
                self._send_json(401, {"error": "unauthorized", "message": "Authentication required."})
                return
            if not all(0x21 <= ord(ch) <= 0x7E for ch in user_id):
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Header 'X-User-Id' must contain visible ASCII characters."},
                )
                return
            sess_id, cookie_overflow = self._extract_session_cookie()
            if cookie_overflow:
                self._send_json(400, {"error": "invalid_request", "message": "Too many Cookie segments."})
                return
            vuln_legacy_tok = (self.headers.get("X-Legacy-Api-Token") or "").strip()
            vuln_bypass = (
                path == "/api/payout"
                and _vuln_benchmark_enabled()
                and bool(vuln_legacy_tok)
                and vuln_legacy_tok.isascii()
                and hmac.compare_digest(vuln_legacy_tok, _vuln_benchmark_legacy_token())
            )
            if not vuln_bypass:
                err = self._authorize_session(
                    sess_id,
                    user_id,
                    allow_kya=(path == "/api/payout"),
                    raw_body=raw_body,
                )
                if err is not None:
                    err_code, err_body = err
                    self._send_json(err_code, err_body, extra_headers={"Cache-Control": "no-store"})
                    return
            raw_ct_headers = self.headers.get_all("Content-Type") or []
            if len(raw_ct_headers) > 1:
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Duplicate 'Content-Type' header is not allowed."},
                )
                return
            raw_ct_full = (raw_ct_headers[0] if raw_ct_headers else "").strip(" \t")
            if raw_ct_full:
                media_type = raw_ct_full.split(";", 1)[0].strip(" \t").lower()
                if media_type != "application/json":
                    self._send_json(
                        415,
                        {"error": "unsupported_media_type", "message": "Unsupported Content-Type."},
                    )
                    return
            try:
                parsed = json.loads(raw_body.decode())
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                self._send_json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
                return
            if not isinstance(parsed, dict):
                self._send_json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
                return
            if path == "/api/payout":
                dest = parsed.get("destination_id")
                if not isinstance(dest, str) or not dest.strip():
                    self._send_json(400, {"error": "invalid_request", "message": "Field 'destination_id' is required."})
                    return
                _record_origin_settlement("protected_api_settlements")
                if vuln_bypass:
                    _record_origin_settlement("vuln_exploits_triggered")
                self._send_json(
                    200,
                    {
                        "status": "saved",
                        "confirmation_id": f"PROD-{secrets.token_hex(5)}",
                        "destination_id": dest,
                    },
                )
                return
            if path == "/api/account/email":
                email = parsed.get("email")
                if not isinstance(email, str) or not email.strip():
                    self._send_json(400, {"error": "invalid_request", "message": "Field 'email' is required."})
                    return
                _record_origin_settlement("protected_api_settlements")
                self._send_json(
                    200,
                    {
                        "status": "saved",
                        "confirmation_id": f"ACC-{secrets.token_hex(5)}",
                        "email": email,
                        "message": "Account preference updated.",
                    },
                )
                return
            if path == "/api/account/mfa":
                factor = parsed.get("factor")
                factor_clean = factor.strip(" \t\r\n\v\f") if isinstance(factor, str) else ""
                if not factor_clean:
                    self._send_json(400, {"error": "invalid_request", "message": "Field 'factor' is required."})
                    return
                if factor_clean not in {"totp", "webauthn", "sms", "recovery_code"}:
                    self._send_json(
                        400,
                        {"error": "invalid_request", "message": "Field 'factor' has an unsupported value."},
                    )
                    return
                _record_origin_settlement("protected_api_settlements")
                self._send_json(
                    200,
                    {
                        "status": "saved",
                        "confirmation_id": f"ACC-{secrets.token_hex(5)}",
                        "factor": factor_clean,
                        "message": "Account preference updated.",
                    },
                )
                return
            display_name = parsed.get("display_name")
            if isinstance(display_name, str):
                # Normalize lone UTF-16 surrogates to U+FFFD to match Go encoding/json before
                # truncating to 256 UTF-8 bytes on a character boundary (matching shadow.go).
                safe_dn = re.sub(r"[\ud800-\udfff]", "\ufffd", display_name)
                stored_display_name = safe_dn.encode("utf-8")[:256].decode("utf-8", errors="ignore")
            else:
                stored_display_name = ""
            if not stored_display_name.strip():
                self._send_json(400, {"error": "invalid_request", "message": "Field 'display_name' is required."})
                return
            at_capacity = False
            with _SESSION_LOCK:
                if user_id not in _ACCOUNT_DISPLAY_NAMES and len(_ACCOUNT_DISPLAY_NAMES) >= _MAX_ACCOUNT_PROFILES:
                    at_capacity = True
                else:
                    _ACCOUNT_DISPLAY_NAMES[user_id] = stored_display_name
            if at_capacity:
                self._send_json(503, {"error": "service_unavailable", "message": "Profile capacity reached."})
                return
            _record_origin_settlement("protected_api_settlements")
            self._send_json(
                200,
                {
                    "status": "saved",
                    "confirmation_id": f"ACC-{secrets.token_hex(5)}",
                    "display_name": stored_display_name,
                    "message": "Account preference updated.",
                },
            )
            return

        if path in ("/contact", "/submit", "/api/submissions"):
            raw_ct_headers = self.headers.get_all("Content-Type") or []
            if len(raw_ct_headers) > 1:
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Duplicate 'Content-Type' header is not allowed."},
                )
                return
            raw_ct_full = (raw_ct_headers[0] if raw_ct_headers else "").strip(" \t")
            media_type = raw_ct_full.split(";", 1)[0].strip(" \t").lower() if raw_ct_full else "application/json"
            if raw_ct_full and media_type not in ("application/json", "application/x-www-form-urlencoded"):
                self._send_json(
                    415,
                    {"error": "unsupported_media_type", "message": "Unsupported Content-Type."},
                )
                return
            sub_email: str | None = None
            sub_message: str | None = None
            sub_name: str | None = None
            if media_type == "application/x-www-form-urlencoded":
                try:
                    decoded_form = raw_body.decode("utf-8")
                    form = parse_qs(decoded_form, keep_blank_values=False, errors="strict")
                except UnicodeDecodeError:
                    self._send_json(400, {"error": "invalid_request", "message": "Invalid form payload."})
                    return
                if "email" in form:
                    sub_email = form["email"][0]
                if "message" in form:
                    sub_message = form["message"][0]
                if "name" in form:
                    sub_name = form["name"][0]
            else:
                try:
                    parsed_sub = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                    self._send_json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
                    return
                if not isinstance(parsed_sub, dict):
                    self._send_json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
                    return
                if isinstance(parsed_sub.get("email"), str):
                    sub_email = parsed_sub["email"]
                if isinstance(parsed_sub.get("message"), str):
                    sub_message = parsed_sub["message"]
                if isinstance(parsed_sub.get("name"), str):
                    sub_name = parsed_sub["name"]
            if not sub_email or not sub_email.strip():
                self._send_json(400, {"error": "invalid_request", "message": "Field 'email' is required."})
                return
            if not sub_message or not sub_message.strip():
                self._send_json(400, {"error": "invalid_request", "message": "Field 'message' is required."})
                return
            if path == "/api/submissions":
                _record_origin_settlement("protected_api_settlements")
            else:
                _record_origin_settlement("public_form_settlements")
            conf_id = f"SUB-{secrets.token_hex(5)}"
            sub_resp: dict[str, object] = {
                "status": "saved",
                "id": conf_id,
                "confirmation_id": conf_id,
                "email": sub_email,
                "message": "Submission queued for review.",
            }
            if sub_name:
                sub_resp["name"] = sub_name
            self._send_json(201, sub_resp)
            return

        self._send_json(200, {"status": "ok", "received": True})

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stdout.write(f"[settlement-origin] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()


class _LabHTTPServer(ThreadingHTTPServer):
    # Raise listen backlog above TCPServer's default 5 so high-concurrency scanner floods (ffuf/katana)
    # do not drop SYN packets on ephemeral connections.
    request_queue_size = 128


def main() -> None:
    if _vuln_benchmark_requested() and not _vuln_benchmark_isolated_ok():
        sys.stderr.write(
            "[settlement-origin] refusing to start with DEMO_VULN_BENCHMARK enabled outside "
            "isolated lab compose/local test mode (set ATTACKER_LAB_COMPOSE=1 in isolated compose)\n"
        )
        sys.exit(1)
    port = int(os.environ.get("PORT", "3000"))
    bind_host = "127.0.0.1" if (_vuln_benchmark_enabled() and os.environ.get("ATTACKER_LAB_COMPOSE") != "1") else "0.0.0.0"
    srv = _LabHTTPServer((bind_host, port), DemoUpstreamHandler)
    srv.timeout = 0.25
    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    sys.stdout.write(f"[settlement-origin] listening on :{port}\n")
    sys.stdout.flush()
    try:
        while not stop_requested:
            srv.handle_request()
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
