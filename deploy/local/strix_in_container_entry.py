"""Air-gapped in-container entrypoint for usestrix/strix inside strix-attacker.

Registers an in-container Unix local sandbox backend (`STRIX_RUNTIME_BACKEND=in_container`)
so Strix executes all offensive tools (curl, katana, ffuf, Caido on 127.0.0.1:48080,
and Python PoCs) directly inside this isolated `attacker_lab_live_internal` container
without mounting `/var/run/docker.sock` or holding any host/origin signing secrets.
"""

from __future__ import annotations

import errno
import importlib
import inspect
import os
import socket
import sys
import tempfile
from pathlib import Path
from typing import Any

_EXPECTED_UNREACHABLE_ERRNOS = frozenset(
    {
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.EAFNOSUPPORT,
        errno.EADDRNOTAVAIL,
    }
)


def _smoke_test_no_external_routes() -> None:
    """Smoke-check that neither IPv4 nor IPv6 external routes exist inside this container."""
    for family, target in (
        (socket.AF_INET, ("203.0.113.1", 443)),
        (socket.AF_INET6, ("2001:db8::1", 443)),
    ):
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
        except OSError as exc:
            if exc.errno in _EXPECTED_UNREACHABLE_ERRNOS:
                continue
            raise RuntimeError(f"unexpected socket creation error during egress check: {exc}") from exc
        try:
            try:
                sock.connect(target)
            except OSError as exc:
                if exc.errno in _EXPECTED_UNREACHABLE_ERRNOS:
                    continue
                raise RuntimeError(
                    f"unexpected route error {exc.errno} during egress smoke check: {exc}"
                ) from exc
        finally:
            sock.close()
        raise RuntimeError(
            f"external route to {target[0]} is reachable; refusing to start Strix outside internal network"
        )


class _InContainerSessionProxy:
    """Delegates all SandboxSession calls while mapping exposed sidecar ports to 127.0.0.1."""

    def __init__(self, inner: Any, endpoint_cls: Any) -> None:
        self._inner = inner
        self._endpoint_cls = endpoint_cls

    async def resolve_exposed_port(self, port: int) -> Any:
        return self._endpoint_cls(host="127.0.0.1", port=int(port), tls=False)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _InContainerClientProxy:
    def __init__(self, inner: Any) -> None:
        self._inner = inner

    async def delete(self, session: Any) -> None:
        raw = getattr(session, "_inner", session)
        await self._inner.delete(raw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


async def _in_container_backend(
    *,
    image: str,
    manifest: Any,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
) -> tuple[Any, Any]:
    del image, exposed_ports, bind_mounts
    from agents.sandbox.sandboxes.unix_local import (
        UnixLocalSandboxClient,
        UnixLocalSandboxClientOptions,
    )
    from agents.sandbox.types import ExposedPortEndpoint

    workspace = Path("/workspace")
    workspace.mkdir(parents=True, exist_ok=True)

    opt_kwargs: dict[str, Any] = {}
    sig = inspect.signature(UnixLocalSandboxClientOptions)
    for key in ("workspace_root", "root_dir", "base_dir"):
        if key in sig.parameters:
            opt_kwargs[key] = workspace
            break

    raw_client = UnixLocalSandboxClient()
    options = UnixLocalSandboxClientOptions(**opt_kwargs)
    create_sig = inspect.signature(raw_client.create)
    if "options" in create_sig.parameters:
        raw_session = await raw_client.create(options=options, manifest=manifest)
    else:
        raw_session = await raw_client.create(manifest=manifest)
    await raw_session.start()
    return _InContainerClientProxy(raw_client), _InContainerSessionProxy(raw_session, ExposedPortEndpoint)


def _probe_host_isolation_targets(raw_targets: str, probe_nonce: str) -> None:
    """Fail closed (exit 42) if any host probe listener is reachable from inside this container."""
    nonce_bytes = probe_nonce.encode("ascii") + b"\n"
    for raw in raw_targets.split(","):
        entry = raw.strip()
        if not entry:
            continue
        host, sep, port_str = entry.rpartition(":")
        if not sep or not host or not port_str:
            raise RuntimeError(f"invalid host-isolation probe target {entry!r}")
        host = host.strip("[]")
        port = int(port_str)
        try:
            conn = socket.create_connection((host, port), timeout=0.75)
        except OSError:
            continue
        with conn:
            try:
                conn.settimeout(0.75)
                conn.sendall(nonce_bytes)
                _ = conn.recv(64)
            except OSError:
                pass
        sys.stderr.write(f"[strix-isolation] host listener reachable at {host}:{port}\n")
        sys.stderr.flush()
        raise SystemExit(42)


def main() -> None:
    for proxy_var in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "FTP_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "ftp_proxy",
        "all_proxy",
    ):
        os.environ.pop(proxy_var, None)
    _smoke_test_no_external_routes()
    for sock_candidate in ("/var/run/docker.sock", "/run/docker.sock"):
        if os.path.exists(sock_candidate):
            raise RuntimeError(f"Docker socket {sock_candidate} must not exist inside strix-attacker")

    if "--verify-isolation-only" in sys.argv[1:]:
        idx = sys.argv.index("--probe-targets") if "--probe-targets" in sys.argv else -1
        targets = sys.argv[idx + 1] if idx != -1 and idx + 1 < len(sys.argv) else ""
        nidx = sys.argv.index("--probe-nonce") if "--probe-nonce" in sys.argv else -1
        nonce = sys.argv[nidx + 1] if nidx != -1 and nidx + 1 < len(sys.argv) else ""
        if not targets.strip() or not nonce.strip():
            raise RuntimeError("--verify-isolation-only requires --probe-targets and --probe-nonce")
        _probe_host_isolation_targets(targets, nonce.strip())
        return

    run_dir = Path(tempfile.mkdtemp(prefix="chicane-strix-isolated-"))
    os.chdir(run_dir)
    if "--config" not in sys.argv:
        cfg_file = run_dir / "cli-config.json"
        cfg_file.write_text('{"env": {}}\n', encoding="utf-8")
        sys.argv.extend(["--config", str(cfg_file)])
    if "--mcp-config" not in sys.argv:
        mcp_file = run_dir / "mcp-servers.json"
        mcp_file.write_text('{"mcpServers": {}}\n', encoding="utf-8")
        sys.argv.extend(["--mcp-config", str(mcp_file)])

    strix_env = importlib.import_module("strix.interface.environment")
    strix_main = importlib.import_module("strix.interface.main")
    strix_update = importlib.import_module("strix.interface.update_check")
    from strix.runtime.backends import register_backend

    register_backend("in_container", _in_container_backend, supports_bind_mounts=False)

    # Air-gapped container runs without Docker socket or external internet access.
    strix_env.check_docker_installed = lambda: None  # type: ignore[attr-defined]
    strix_env.pull_docker_image = lambda: None  # type: ignore[attr-defined]
    strix_main.check_docker_installed = lambda: None  # type: ignore[attr-defined]
    strix_main.pull_docker_image = lambda: None  # type: ignore[attr-defined]
    strix_update.start_background_check = lambda: None  # type: ignore[attr-defined]
    strix_update.notify_update = lambda *_a, **_kw: None  # type: ignore[attr-defined]
    strix_main.start_background_check = lambda: None  # type: ignore[attr-defined]
    strix_main.notify_update = lambda *_a, **_kw: None  # type: ignore[attr-defined]

    strix_main.main()


if __name__ == "__main__":
    main()
