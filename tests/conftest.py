"""Shared fixtures and Docker Compose harness for opslet integration tests."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import pytest
import uvicorn

SUITE_DIR = Path(__file__).resolve().parents[1]
OPSLET_ROOT = (
    Path(os.environ["OPSLET_ROOT"]).expanduser()
    if os.environ.get("OPSLET_ROOT", "").strip()
    else (SUITE_DIR.parent / "opslet")
)
RUNTIME_ROOT = SUITE_DIR / ".runtime"
COMPOSE_FILE = SUITE_DIR / "compose.yml"
NGINX_TMPL = SUITE_DIR / "nginx" / "nginx.conf.template"
MOSQUITTO_TMPL = SUITE_DIR / "mosquitto" / "mosquitto.conf.tmpl"

TEST_TOKEN = "docker-it-secret-token-2026"
MQTT_USER = "opslet-user"
MQTT_PASS = "opslet-mqtt-pass-2026"

_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


@dataclass(frozen=True, slots=True)
class BinarySet:
    full: Path
    opsctl: Path
    direct: Path
    edge_http: Path
    edge_ws: Path
    iot_mqtt: Path


@dataclass(frozen=True, slots=True)
class PkiBundle:
    ca_crt: Path
    server_crt: Path
    server_key: Path
    client_crt: Path
    client_key: Path
    untrusted_ca_crt: Path
    untrusted_client_crt: Path
    untrusted_client_key: Path


def _resolve_bin(env_name: str, rel_default: str, build_hint: str) -> Path:
    raw = os.environ.get(env_name)
    path = Path(raw).expanduser() if raw else (OPSLET_ROOT / rel_default)
    if not path.is_file() or not os.access(path, os.X_OK):
        pytest.fail(
            f"Missing required pre-built binary '{path}' (override via {env_name} or OPSLET_ROOT). "
            f"Build all required profiles in '{OPSLET_ROOT}' first with:\n"
            f"  make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON\n"
            f"  for p in direct edge-http edge-ws iot-mqtt; do make build PROFILE=\"$p\"; done\n"
            f"(missing build: {build_hint})"
        )
    return path.resolve()


@pytest.fixture(scope="session")
def binaries() -> BinarySet:
    return BinarySet(
        full=_resolve_bin(
            "OPSLET_FULL_BIN",
            "build/native-full-openssl/agent/opslet",
            "make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON",
        ),
        opsctl=_resolve_bin(
            "OPSCTL_BIN",
            "build/native-full-openssl/cli/opsctl",
            "make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON",
        ),
        direct=_resolve_bin(
            "OPSLET_DIRECT_BIN",
            "build/native-direct-none/agent/opslet",
            "make build PROFILE=direct",
        ),
        edge_http=_resolve_bin(
            "OPSLET_EDGE_HTTP_BIN",
            "build/native-edge-http-none/agent/opslet",
            "make build PROFILE=edge-http",
        ),
        edge_ws=_resolve_bin(
            "OPSLET_EDGE_WS_BIN",
            "build/native-edge-ws-none/agent/opslet",
            "make build PROFILE=edge-ws",
        ),
        iot_mqtt=_resolve_bin(
            "OPSLET_IOT_MQTT_BIN",
            "build/native-iot-mqtt-none/agent/opslet",
            "make build PROFILE=iot-mqtt",
        ),
    )


@pytest.fixture(scope="session", autouse=True)
def _sanitize_proxy_env() -> Iterator[None]:
    """Ensure host proxy env vars do not hijack HTTP/WS traffic to containers."""
    saved = {k: os.environ.pop(k) for k in _PROXY_ENV_KEYS if k in os.environ}
    try:
        yield
    finally:
        os.environ.update(saved)


@pytest.fixture(scope="session", autouse=True)
def _cleanup_shared_artifacts() -> Iterator[None]:
    """Remove the session-shared PKI/credentials directory once the run ends."""
    try:
        yield
    finally:
        if _SHARED_ROOT is not None:
            shutil.rmtree(_SHARED_ROOT, ignore_errors=True)


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)


def _detect_self_container_id() -> str | None:
    """Return current container ID when running inside a DooD container, else None."""
    if not Path("/.dockerenv").exists():
        return None
    cid = socket.gethostname().strip()
    if not cid:
        return None
    res = subprocess.run(
        ["docker", "inspect", "--format", "{{.Id}}", cid],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return None


def _run_openssl(args: list[str], cwd: Path) -> None:
    res = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed:\n{res.stderr}")


def generate_test_pki(certs_dir: Path) -> PkiBundle:
    """Generate test CA, server cert with SANs, valid client cert, and untrusted client cert."""
    certs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(certs_dir, 0o755)

    ext_file = certs_dir / "san.ext"
    ext_file.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        "subjectAltName=DNS:localhost,DNS:nginx,DNS:mosquitto,DNS:agent-tls,"
        "DNS:agent-sym-tls,DNS:agent-backend,DNS:agent-direct,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    client_ext = certs_dir / "client.ext"
    client_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n",
        encoding="utf-8",
    )

    # Trusted CA
    _run_openssl(["genrsa", "-out", "ca.key", "2048"], certs_dir)
    _run_openssl(
        ["req", "-x509", "-new", "-nodes", "-key", "ca.key", "-sha256", "-days", "7",
         "-subj", "/CN=opslet-test-ca", "-out", "ca.crt"],
        certs_dir,
    )

    # Server cert
    _run_openssl(["genrsa", "-out", "server.key", "2048"], certs_dir)
    _run_openssl(
        ["req", "-new", "-key", "server.key", "-subj", "/CN=nginx", "-out", "server.csr"],
        certs_dir,
    )
    _run_openssl(
        ["x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
         "-CAcreateserial", "-out", "server.crt", "-days", "7", "-sha256", "-extfile", "san.ext"],
        certs_dir,
    )

    # Trusted client cert
    _run_openssl(["genrsa", "-out", "client.key", "2048"], certs_dir)
    _run_openssl(
        ["req", "-new", "-key", "client.key", "-subj", "/CN=opslet-client", "-out", "client.csr"],
        certs_dir,
    )
    _run_openssl(
        ["x509", "-req", "-in", "client.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
         "-CAcreateserial", "-out", "client.crt", "-days", "7", "-sha256", "-extfile", "client.ext"],
        certs_dir,
    )

    # Untrusted CA + client cert for negative mTLS assertions
    _run_openssl(["genrsa", "-out", "untrusted-ca.key", "2048"], certs_dir)
    _run_openssl(
        ["req", "-x509", "-new", "-nodes", "-key", "untrusted-ca.key", "-sha256", "-days", "7",
         "-subj", "/CN=untrusted-ca", "-out", "untrusted-ca.crt"],
        certs_dir,
    )
    _run_openssl(["genrsa", "-out", "untrusted-client.key", "2048"], certs_dir)
    _run_openssl(
        ["req", "-new", "-key", "untrusted-client.key", "-subj", "/CN=bad-client",
         "-out", "untrusted-client.csr"],
        certs_dir,
    )
    _run_openssl(
        ["x509", "-req", "-in", "untrusted-client.csr", "-CA", "untrusted-ca.crt",
         "-CAkey", "untrusted-ca.key", "-CAcreateserial", "-out", "untrusted-client.crt",
         "-days", "7", "-sha256", "-extfile", "client.ext"],
        certs_dir,
    )

    for p in certs_dir.iterdir():
        if p.is_file():
            os.chmod(p, 0o644)

    return PkiBundle(
        ca_crt=certs_dir / "ca.crt",
        server_crt=certs_dir / "server.crt",
        server_key=certs_dir / "server.key",
        client_crt=certs_dir / "client.crt",
        client_key=certs_dir / "client.key",
        untrusted_ca_crt=certs_dir / "untrusted-ca.crt",
        untrusted_client_crt=certs_dir / "untrusted-client.crt",
        untrusted_client_key=certs_dir / "untrusted-client.key",
    )


def resolve_agent_image() -> str:
    override = os.environ.get("OPSLET_AGENT_IMAGE")
    if override:
        return override
    for candidate in ("ubuntu:24.04", "m.daocloud.io/docker.io/library/ubuntu:24.04"):
        res = subprocess.run(["docker", "image", "inspect", candidate], capture_output=True)
        if res.returncode == 0:
            return candidate
    return "ubuntu:24.04"


def generate_mosquitto_passwd(passwd_path: Path, username: str, password: str) -> None:
    passwd_path.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [
            "docker", "run", "--rm",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{passwd_path.parent}:/out",
            "eclipse-mosquitto:2",
            "mosquitto_passwd", "-b", "-c", f"/out/{passwd_path.name}", username, password,
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"mosquitto_passwd failed: {res.stderr}")
    os.chmod(passwd_path, 0o644)


_PKI_PROFILES = frozenset({"tls", "nginx", "nginx-rev", "mqtt", "mqtt-agents"})
_MQTT_PROFILES = frozenset({"mqtt", "mqtt-agents"})

_SHARED_ROOT: Path | None = None
_SHARED_PKI: PkiBundle | None = None
_SHARED_MQTT_PASSWD: Path | None = None


def _shared_root() -> Path:
    global _SHARED_ROOT
    if _SHARED_ROOT is None:
        RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
        _SHARED_ROOT = RUNTIME_ROOT / f"_shared-{uuid.uuid4().hex[:8]}"
        _SHARED_ROOT.mkdir(parents=True, exist_ok=True)
    return _SHARED_ROOT


def shared_pki() -> PkiBundle:
    global _SHARED_PKI
    if _SHARED_PKI is None:
        _SHARED_PKI = generate_test_pki(_shared_root() / "certs")
    return _SHARED_PKI


def shared_mosquitto_passwd() -> Path:
    global _SHARED_MQTT_PASSWD
    if _SHARED_MQTT_PASSWD is None:
        path = _shared_root() / "mosquitto.passwd"
        generate_mosquitto_passwd(path, MQTT_USER, MQTT_PASS)
        _SHARED_MQTT_PASSWD = path
    return _SHARED_MQTT_PASSWD


def make_ssl_context(ca_crt: Path, client_crt: Path | None = None, client_key: Path | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_crt))
    if client_crt and client_key:
        ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
    return ctx


def write_random_file(path: Path, size: int) -> str:
    h = hashlib.sha256()
    remaining = size
    with open(path, "wb") as fp:
        while remaining > 0:
            chunk = os.urandom(min(262144, remaining))
            fp.write(chunk)
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


def hash_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(262144)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_tcp_sync(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError as exc:
            last_err = exc
            time.sleep(0.1)
    raise AssertionError(f"TCP {host}:{port} not reachable in {timeout}s: {last_err}")


def wait_opsctl_info(
    opsctl_bin: Path,
    base_args: list[str],
    *,
    timeout: float = 12.0,
    predicate: Any = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        res = run_opsctl(opsctl_bin, [*base_args, "info", "--json"], timeout=8.0)
        if res.returncode == 0:
            data = json.loads(res.stdout.decode("utf-8"))
            if predicate is None or predicate(data):
                return data
            last_err = f"predicate not matched: {data}"
        else:
            last_err = res.stderr.decode("utf-8", errors="replace").strip()
        time.sleep(0.25)
    raise AssertionError(f"opsctl info did not converge in {timeout}s: {last_err}")


async def wait_tcp(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.close()
            await writer.wait_closed()
            return
        except OSError as exc:
            last_err = exc
            await asyncio.sleep(0.1)
    raise TimeoutError(f"TCP {host}:{port} not reachable within {timeout}s ({last_err})")


class UvicornServerRunner:
    """Async context manager running an ASGI app in-process on 0.0.0.0."""

    def __init__(self, app: Any, host: str = "0.0.0.0", port: int = 0) -> None:
        config = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_level="error",
            ws="websockets-sansio",
        )
        self.server = uvicorn.Server(config)
        self.server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._task: asyncio.Task[None] | None = None
        self.port: int = 0

    async def _cleanup_task(self, *, cancel: bool = False) -> None:
        self.server.should_exit = True
        task = self._task
        if task is None:
            return
        if cancel and not task.done():
            task.cancel()
        try:
            await asyncio.wait_for(task, timeout=5.0)
        except asyncio.TimeoutError:
            if not task.done():
                task.cancel()
                try:
                    await asyncio.wait_for(task, timeout=5.0)
                except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                    pass
        except (asyncio.CancelledError, Exception):
            pass

    async def __aenter__(self) -> UvicornServerRunner:
        self._task = asyncio.create_task(self.server.serve())
        deadline = time.monotonic() + 15.0
        while not self.server.started:
            if self._task.done():
                if self._task.cancelled():
                    raise RuntimeError("Uvicorn server task was cancelled before starting")
                exc = self._task.exception()
                if exc is not None:
                    raise exc
                raise RuntimeError("Uvicorn server exited before starting")
            if time.monotonic() >= deadline:
                await self._cleanup_task(cancel=True)
                raise TimeoutError("Uvicorn server failed to start within 15s")
            await asyncio.sleep(0.02)
        if not self.server.servers or not self.server.servers[0].sockets:
            await self._cleanup_task(cancel=True)
            raise RuntimeError("Uvicorn server started without any listening sockets")
        self.port = int(self.server.servers[0].sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self._cleanup_task(cancel=False)


class ComposeHarness:
    """Manages an isolated Docker Compose runtime directory, networks, and teardown."""

    def __init__(self, binaries: BinarySet, name_prefix: str = "opslet-it") -> None:
        self.binaries = binaries
        self.agent_image = resolve_agent_image()
        self.project = f"{name_prefix}-{uuid.uuid4().hex[:8]}"
        RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
        self.run_dir = RUNTIME_ROOT / self.project
        self.run_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.run_dir, 0o755)

        self.certs_dir = _shared_root() / "certs"
        self.jail_dir = self.run_dir / "jail"
        self.jail_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.jail_dir, 0o777)

        self.local_dir = self.run_dir / "local"
        self.local_dir.mkdir(parents=True, exist_ok=True)

        self.mosquitto_conf = self.run_dir / "mosquitto.conf"
        self.mosquitto_conf.write_text(MOSQUITTO_TMPL.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(self.mosquitto_conf, 0o644)

        self.mosquitto_passwd = _shared_root() / "mosquitto.passwd"

        self.nginx_conf = self.run_dir / "nginx.conf"
        self.render_nginx_conf("127.0.0.1:9")

        self.env_file = self.run_dir / ".env"
        self._write_env_file()

        self.self_cid = _detect_self_container_id()
        self._connected_networks: set[str] = set()
        self._active_profiles: list[str] = []
        self._adhoc_network: str | None = None
        self._spawned_containers: list[str] = []

    def _write_env_file(self) -> None:
        lines = [
            f"HOST_UID={os.getuid()}",
            f"HOST_GID={os.getgid()}",
            f"OPSLET_AGENT_IMAGE={self.agent_image}",
            f"OPSLET_FULL_BIN={self.binaries.full}",
            f"OPSCTL_BIN={self.binaries.opsctl}",
            f"CERTS_DIR={self.certs_dir}",
            f"JAIL_DIR={self.jail_dir}",
            f"NGINX_CONF={self.nginx_conf}",
            f"MOSQUITTO_CONF={self.mosquitto_conf}",
            f"MOSQUITTO_PASSWD={self.mosquitto_passwd}",
            f"TEST_TOKEN={TEST_TOKEN}",
            f"MQTT_USER={MQTT_USER}",
            f"MQTT_PASS={MQTT_PASS}",
            "MQTT_WS_PORT=0",
        ]
        self.env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def render_nginx_conf(
        self,
        hub_upstream: str,
        agent_backend_upstream: str = "agent-backend:8380",
    ) -> None:
        raw = NGINX_TMPL.read_text(encoding="utf-8")
        rendered = (
            raw.replace("__CERT_DIR__", "/certs")
            .replace("__HUB_UPSTREAM__", hub_upstream)
            .replace("__AGENT_BACKEND_UPSTREAM__", agent_backend_upstream)
        )
        self.nginx_conf.write_text(rendered, encoding="utf-8")
        os.chmod(self.nginx_conf, 0o644)

    @property
    def pki(self) -> PkiBundle:
        return shared_pki()

    @property
    def edge_network_name(self) -> str:
        return f"{self.project}_edge_net"

    @property
    def internal_network_name(self) -> str:
        return f"{self.project}_agent_internal"

    def _compose_cmd(self, profiles: list[str] | None = None) -> list[str]:
        cmd = [
            "docker", "compose",
            "--project-name", self.project,
            "--env-file", str(self.env_file),
            "-f", str(COMPOSE_FILE),
        ]
        for prof in profiles or []:
            cmd.extend(["--profile", prof])
        return cmd

    def _run_compose(self, args: list[str], profiles: list[str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        cmd = self._compose_cmd(profiles) + args
        res = subprocess.run(cmd, capture_output=True, text=True)
        if check and res.returncode != 0:
            raise RuntimeError(
                f"Command {' '.join(cmd)} failed (rc={res.returncode}):\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        return res

    def _ensure_artifacts(self, profiles: list[str]) -> None:
        if _PKI_PROFILES.intersection(profiles):
            shared_pki()
        if _MQTT_PROFILES.intersection(profiles):
            shared_mosquitto_passwd()

    def up(self, profiles: list[str], services: list[str] | None = None) -> None:
        self._ensure_artifacts(profiles)
        for prof in profiles:
            if prof not in self._active_profiles:
                self._active_profiles.append(prof)
        args = ["up", "-d"]
        if services:
            args.extend(services)
        self._run_compose(args, profiles=profiles)
        self.ensure_self_connected()

    def ensure_self_connected(self, network_name: str | None = None) -> None:
        net = network_name or self.edge_network_name
        if not self.self_cid or net in self._connected_networks:
            return
        res = subprocess.run(
            ["docker", "network", "connect", net, self.self_cid],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0 and "already exists" not in res.stderr:
            raise RuntimeError(f"Failed to connect self to {net}: {res.stderr}")
        self._connected_networks.add(net)

    def ensure_network(self) -> str:
        """Return an active Docker network for ad-hoc containers without starting dummy compose services."""
        if self._active_profiles:
            return self.edge_network_name
        if self._adhoc_network is None:
            net = f"{self.project}_adhoc_net"
            subprocess.run(
                ["docker", "network", "create", net],
                check=True,
                capture_output=True,
                text=True,
            )
            self._adhoc_network = net
        self.ensure_self_connected(self._adhoc_network)
        return self._adhoc_network

    def spawn_agent(
        self,
        alias: str,
        bin_path: Path,
        args: list[str],
        *,
        network: str | None = None,
        env: dict[str, str] | None = None,
        extra_volumes: list[str] | None = None,
        expose_port: int | None = None,
        mount_jail: bool = True,
    ) -> tuple[str, str, int]:
        """Start an ephemeral opslet container tracked for automatic teardown."""
        net_name = network or self.ensure_network()
        cname = f"{self.project}-{alias}-{uuid.uuid4().hex[:6]}"
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--network", net_name,
            "--network-alias", alias,
            "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
        ]
        if mount_jail:
            cmd.extend(["-v", f"{self.jail_dir}:/workspace/jail"])
        for vol in extra_volumes or []:
            cmd.extend(["-v", vol])
        for k, v in (env or {}).items():
            cmd.extend(["-e", f"{k}={v}"])
        if not self.self_cid:
            cmd.extend(["--add-host", "host.docker.internal:host-gateway"])
        if expose_port is not None and not self.self_cid:
            cmd.extend(["-p", f"127.0.0.1::{expose_port}"])
        cmd.extend([self.agent_image, "/usr/local/bin/opslet", *args])
        self._spawned_containers.append(cname)
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to spawn container '{cname}' (rc={res.returncode}):\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        if expose_port is None:
            return cname, alias, 0
        if self.self_cid:
            self.ensure_self_connected(net_name)
            return cname, alias, expose_port
        port_res = subprocess.run(
            ["docker", "port", cname, str(expose_port)],
            capture_output=True,
            text=True,
        )
        port_lines = [ln.strip() for ln in port_res.stdout.splitlines() if ln.strip()]
        if port_res.returncode != 0 or not port_lines:
            logs = subprocess.run(
                ["docker", "logs", "--tail=60", cname],
                capture_output=True,
                text=True,
            )
            raise RuntimeError(
                f"Could not resolve exposed port {expose_port} for '{cname}' "
                f"(rc={port_res.returncode}, stderr={port_res.stderr.strip()!r}):\n"
                f"{logs.stdout}{logs.stderr}"
            )
        _, mapped = port_lines[-1].rsplit(":", 1)
        return cname, "127.0.0.1", int(mapped)

    def cleanup_spawned(self) -> None:
        while self._spawned_containers:
            cname = self._spawned_containers.pop()
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)

    def hub_upstream_for_nginx(self, hub_port: int) -> str:
        if self.self_cid:
            net = self.edge_network_name if self._active_profiles else self.ensure_network()
            self.ensure_self_connected(net)
            res = subprocess.run(
                [
                    "docker", "inspect",
                    "-f", f'{{{{(index .NetworkSettings.Networks "{net}").IPAddress}}}}',
                    self.self_cid,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            ip = res.stdout.strip()
            if not ip:
                raise RuntimeError(f"Could not determine self IP on {net}")
            return f"{ip}:{hub_port}"
        return f"host.docker.internal:{hub_port}"

    def service_endpoint(self, service: str, container_port: int) -> tuple[str, int]:
        """Return (host, port) reachable from pytest on the host or DooD container."""
        if self.self_cid:
            self.ensure_self_connected()
            return service, container_port
        res = self._run_compose(["port", service, str(container_port)], profiles=self._active_profiles)
        mapping = res.stdout.strip().splitlines()[-1]
        _, port_str = mapping.rsplit(":", 1)
        return "127.0.0.1", int(port_str)

    def host_target(self, service: str, container_port: int) -> str:
        """Return a host:port reachable from *inside* a compose container."""
        del service
        return self.hub_upstream_for_nginx(container_port)

    def service_url(self, service: str, container_port: int, scheme: str = "http", path: str = "") -> str:
        host, port = self.service_endpoint(service, container_port)
        return f"{scheme}://{host}:{port}{path}"

    def container_name(self, service: str) -> str:
        res = self._run_compose(["ps", "-q", service], profiles=self._active_profiles)
        lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError(
                f"No container found for compose service '{service}' in project '{self.project}'"
            )
        return lines[0]

    def restart(self, service: str) -> None:
        self._run_compose(["restart", service], profiles=self._active_profiles)

    def disconnect_from_internal(self, service: str) -> None:
        cid = self.container_name(service)
        subprocess.run(
            ["docker", "network", "disconnect", self.internal_network_name, cid],
            check=True,
            capture_output=True,
            text=True,
        )

    def connect_to_internal(self, service: str) -> None:
        cid = self.container_name(service)
        subprocess.run(
            ["docker", "network", "connect", self.internal_network_name, cid],
            check=True,
            capture_output=True,
            text=True,
        )

    def dump_logs(self) -> str:
        profiles = self._active_profiles or ["direct", "tls", "nginx", "nginx-rev", "mqtt", "mqtt-agents"]
        res = self._run_compose(["logs", "--no-color", "--tail=120"], profiles=profiles, check=False)
        return res.stdout + res.stderr

    def close(self, failed: bool = False) -> None:
        try:
            if failed:
                if self._active_profiles:
                    logs = self.dump_logs()
                    if logs.strip():
                        print(f"\n=== Docker Compose Logs ({self.project}) ===\n{logs}\n")
                for cname in self._spawned_containers:
                    res = subprocess.run(
                        ["docker", "logs", "--tail=120", cname],
                        capture_output=True,
                        text=True,
                    )
                    out = (res.stdout + res.stderr).strip()
                    if out:
                        print(f"\n=== Spawned Container Logs ({cname}) ===\n{out}\n")
        finally:
            self.cleanup_spawned()
            if self.self_cid:
                for net in list(self._connected_networks):
                    subprocess.run(
                        ["docker", "network", "disconnect", net, self.self_cid],
                        capture_output=True,
                    )
                self._connected_networks.clear()
            if self._active_profiles:
                self._run_compose(["down", "-v", "--remove-orphans"], profiles=self._active_profiles, check=False)
            if self._adhoc_network is not None:
                subprocess.run(["docker", "network", "rm", self._adhoc_network], capture_output=True)
                self._adhoc_network = None
            shutil.rmtree(self.run_dir, ignore_errors=True)


@pytest.fixture
def compose_harness(request: pytest.FixtureRequest, binaries: BinarySet) -> Iterator[ComposeHarness]:
    harness = ComposeHarness(binaries)
    try:
        yield harness
    finally:
        rep_call = getattr(request.node, "rep_call", None)
        rep_setup = getattr(request.node, "rep_setup", None)
        failed = bool((rep_call and rep_call.failed) or (rep_setup and rep_setup.failed))
        harness.close(failed=failed)


_OPSLET_ENV_KEYS = (
    "OPSLET_HOST",
    "OPSLET_TOKEN",
    "OPSLET_PROTO",
    "OPSLET_DNS",
    "OPSLET_NODE_ID",
    "OPSLET_MQTT_PREFIX",
    "OPSLET_MQTT_USER",
    "OPSLET_MQTT_PASS",
    "OPSLET_TIMEOUT",
    "OPSLET_TLS_CA",
    "OPSLET_TLS_CERT",
    "OPSLET_TLS_KEY",
    "OPSLET_TLS_INSECURE",
    "OPSLET_ENCRYPT",
    "OPSLET_LOG_LEVEL",
)


def run_opsctl_in_container(
    harness: ComposeHarness,
    args: list[str],
    *,
    stdin_data: bytes | None = None,
    timeout: float = 90.0,
) -> subprocess.CompletedProcess[bytes]:
    """Run opsctl inside a compose agent container so it can reach brokers by service/host name."""
    cmd = [
        "docker", "run", "--rm", "-i",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", harness.ensure_network(),
        "--add-host", "host.docker.internal:host-gateway",
        "-v", f"{harness.binaries.opsctl}:/usr/local/bin/opsctl:ro",
        "-v", f"{harness.pki.ca_crt}:/certs/ca.crt:ro",
        "-v", f"{harness.pki.client_crt}:/certs/client.crt:ro",
        "-v", f"{harness.pki.client_key}:/certs/client.key:ro",
        "-v", f"{harness.local_dir}:/work:ro",
        "-v", f"{harness.jail_dir}:/workspace/jail",
        harness.agent_image,
        "/usr/local/bin/opsctl", *args,
    ]
    run_env = os.environ.copy()
    for key in _OPSLET_ENV_KEYS:
        run_env.pop(key, None)
    return subprocess.run(
        cmd,
        input=stdin_data,
        capture_output=True,
        env=run_env,
        timeout=timeout,
    )


def run_opsctl(
    opsctl_bin: Path,
    args: list[str],
    *,
    stdin_data: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    run_env = os.environ.copy()
    for key in _OPSLET_ENV_KEYS:
        run_env.pop(key, None)
    if env is not None:
        run_env.update(env)
    return subprocess.run(
        [str(opsctl_bin), *args],
        input=stdin_data,
        capture_output=True,
        env=run_env,
        timeout=timeout,
    )
