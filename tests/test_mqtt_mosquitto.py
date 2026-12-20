"""Integration tests against a real eclipse-mosquitto:2 broker.

Covers the c/{ctrl_id} multi-controller protocol: TCP / mTLS / WebSocket
listeners, several ``MqttBridge`` instances plus ``opsctl`` and the real
``web-console`` ``NodeConnection`` sharing one node, transparent AUTH_RESET /
restart recovery, and forged-packet resilience.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import paho.mqtt.publish as mqtt_publish
import pytest

from opslet_sdk import ConsoleHub, DirectClient, ErrorCode, MqttBridge, OpsletError
from opslet_sdk.protocol import FLAG_EOF, Frame, StreamKind
from opslet_sdk.sec import RecType, SecSession, seal_record

from conftest import (
    BinarySet,
    ComposeHarness,
    MQTT_PASS,
    MQTT_USER,
    TEST_TOKEN,
    hash_file,
    run_opsctl_in_container,
    wait_tcp,
    write_random_file,
)


def _auth() -> dict[str, str]:
    return {"username": MQTT_USER, "password": MQTT_PASS}


async def _publish(
    host: str,
    port: int,
    topic: str,
    payload: str | bytes,
    *,
    qos: int = 1,
    retain: bool = False,
) -> None:
    await asyncio.to_thread(
        mqtt_publish.single,
        topic,
        payload,
        qos=qos,
        retain=retain,
        hostname=host,
        port=port,
        auth=_auth(),
    )


async def _publish_many(
    host: str, port: int, messages: list[tuple[str, bytes]]
) -> None:
    msgs = [
        {"topic": topic, "payload": payload, "qos": 1, "retain": False}
        for topic, payload in messages
    ]
    await asyncio.to_thread(
        mqtt_publish.multiple,
        msgs,
        hostname=host,
        port=port,
        auth=_auth(),
    )


def _opsctl_mqtt_common(
    broker_url: str,
    node_id: str,
    *tls_args: str,
) -> list[str]:
    return [
        "-H",
        broker_url,
        "-n",
        node_id,
        "-t",
        TEST_TOKEN,
        "--mqtt-user",
        MQTT_USER,
        "--mqtt-pass",
        MQTT_PASS,
        *tls_args,
    ]


def _run_opsctl_json(
    harness: ComposeHarness,
    args: list[str],
    *,
    stdin_data: bytes | None = None,
    timeout: float = 90.0,
) -> dict:
    res = run_opsctl_in_container(harness, ["-j", *args], stdin_data=stdin_data, timeout=timeout)
    assert res.returncode == 0, res.stderr.decode(errors="replace")
    return json.loads(res.stdout.decode("utf-8"))


def _opsctl_in_container(
    harness: ComposeHarness,
    args: list[str],
    *,
    stdin_data: bytes | None = None,
    timeout: float = 90.0,
):
    return run_opsctl_in_container(harness, args, stdin_data=stdin_data, timeout=timeout)


async def _wait_node(hub: ConsoleHub, node_id: str, timeout: float = 20.0):
    return await hub.wait_for_node(node_id, timeout=timeout)


async def _wait_exec(
    hub: ConsoleHub,
    node_id: str,
    marker: str,
    timeout: float = 45.0,
) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    last_err: Exception | None = None
    while asyncio.get_running_loop().time() < deadline:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            break
        try:
            node = await hub.wait_for_node(node_id, timeout=min(2.0, remaining))
            res = await asyncio.wait_for(
                node.exec(f"echo {marker}", timeout_ms=10_000),
                timeout=min(12.0, max(1.0, remaining)),
            )
            if res.exit_code == 0 and marker in res.stdout:
                return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        await asyncio.sleep(0.5)
    raise AssertionError(f"node {node_id} did not recover: {last_err!r}")


_REPO_ROOT = Path(__file__).resolve().parents[2]

_WEB_CONSOLE_DRIVER = r"""
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline";
import fs from "node:fs/promises";
import crypto from "node:crypto";

const modulePath = process.env.WEB_CONSOLE_NODE_CONNECTION;
const { NodeConnection } = await import(pathToFileURL(modulePath).href);
const endpoint = process.env.WEB_CONSOLE_MQTT_ENDPOINT;
const token = process.env.WEB_CONSOLE_MQTT_TOKEN || "";
const nodeId = process.env.WEB_CONSOLE_MQTT_NODE_ID;
const prefix = process.env.WEB_CONSOLE_MQTT_PREFIX || "opslet";
const username = process.env.WEB_CONSOLE_MQTT_USERNAME || undefined;
const password = process.env.WEB_CONSOLE_MQTT_PASSWORD || undefined;

const conn = new NodeConnection(endpoint, token, "mqtt", {}, 15000, {
  nodeId,
  prefix,
  username,
  password,
});

const write = (obj) => process.stdout.write(JSON.stringify(obj) + "\n");

try {
  const info = await conn.connect();
  write({ event: "ready", node_id: info.node_id, transport: conn.activeTransport });
} catch (err) {
  write({ event: "ready_error", error: err instanceof Error ? err.message : String(err) });
  process.exit(1);
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    continue;
  }
  try {
    if (msg.op === "exec") {
      const handle = await conn.spawnExec({ cmd: msg.cmd, stdinEof: true });
      const res = await handle.wait(msg.timeoutMs ?? 60000);
      write({ id: msg.id, ok: true, result: { exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr } });
    } else if (msg.op === "put") {
      const data = await fs.readFile(msg.local);
      const blob = new Blob([data]);
      const res = await conn.putFile(blob, { remotePath: msg.remote, timeoutMs: msg.timeoutMs ?? 60000 });
      write({ id: msg.id, ok: true, result: { size: res.size, verified: res.verified, transport: res.transport } });
    } else if (msg.op === "get") {
      const res = await conn.getFile({ remotePath: msg.remote, timeoutMs: msg.timeoutMs ?? 60000 });
      const buf = Buffer.from(await res.blob.arrayBuffer());
      await fs.writeFile(msg.local, buf);
      const localSha = crypto.createHash("sha256").update(buf).digest("hex");
      write({ id: msg.id, ok: true, result: { size: buf.length, localSha256: localSha, verified: res.verified, transport: res.transport } });
    } else if (msg.op === "info") {
      const info = await conn.fetchInfo();
      write({ id: msg.id, ok: true, result: { node_id: info.node_id, transport: conn.activeTransport } });
    } else if (msg.op === "ping") {
      write({ id: msg.id, ok: true, result: await conn.ping() });
    } else if (msg.op === "quit") {
      conn.disconnect();
      write({ id: msg.id, ok: true, result: true });
      process.exit(0);
    } else {
      write({ id: msg.id, ok: false, error: "unknown op: " + msg.op });
    }
  } catch (err) {
    write({ id: msg.id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
}
"""


class _WebConsoleNodeController:
    """Drives the real web-console ``NodeConnection`` (MQTT-over-WS) over stdio."""

    def __init__(self, harness: ComposeHarness, endpoint: str) -> None:
        self.harness = harness
        self.endpoint = endpoint
        self.proc: asyncio.subprocess.Process | None = None
        self.seq = 0
        self.pending: dict[int, asyncio.Future] = {}
        self.stderr_chunks: list[str] = []
        self.ready: asyncio.Future | None = None
        self._tasks: list[asyncio.Task] = []

    async def start(self, timeout: float = 30.0) -> None:
        module_path = _REPO_ROOT / "web-console" / "src" / "client" / "nodeConnection.ts"
        if not module_path.is_file():
            raise AssertionError(f"web-console source not found: {module_path}")
        node_bin = shutil.which("node")
        if not node_bin:
            raise AssertionError("Node.js >= 22.18 is required to drive web-console NodeConnection")
        driver = self.harness.run_dir / "web_console_mqtt_driver.mjs"
        driver.write_text(_WEB_CONSOLE_DRIVER, encoding="utf-8")
        env = os.environ.copy()
        env.update(
            {
                "WEB_CONSOLE_NODE_CONNECTION": str(module_path),
                "WEB_CONSOLE_MQTT_ENDPOINT": self.endpoint,
                "WEB_CONSOLE_MQTT_TOKEN": TEST_TOKEN,
                "WEB_CONSOLE_MQTT_NODE_ID": "agent-mqtt",
                "WEB_CONSOLE_MQTT_PREFIX": "opslet",
                "WEB_CONSOLE_MQTT_USERNAME": MQTT_USER,
                "WEB_CONSOLE_MQTT_PASSWORD": MQTT_PASS,
            }
        )
        loop = asyncio.get_running_loop()
        self.ready = loop.create_future()
        self.proc = await asyncio.create_subprocess_exec(
            node_bin,
            str(driver),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        self._tasks.append(asyncio.create_task(self._read_stdout()))
        self._tasks.append(asyncio.create_task(self._drain_stderr()))
        ready = await asyncio.wait_for(self.ready, timeout=timeout)
        if ready.get("event") != "ready":
            raise AssertionError(f"web-console NodeConnection failed to connect: {ready}")
        if ready.get("node_id") != "agent-mqtt" or ready.get("transport") != "mqtt":
            raise AssertionError(f"unexpected web-console connection info: {ready}")

    async def _read_stdout(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        while True:
            raw = await self.proc.stdout.readline()
            if not raw:
                stderr_tail = "".join(self.stderr_chunks[-20:]).strip()
                if self.ready is not None and not self.ready.done():
                    self.ready.set_exception(
                        RuntimeError(stderr_tail or "driver exited before ready")
                    )
                eof_err = RuntimeError(
                    f"web-console driver exited unexpectedly: {stderr_tail}"
                    if stderr_tail
                    else "web-console driver exited unexpectedly"
                )
                for req_id, fut in list(self.pending.items()):
                    self.pending.pop(req_id, None)
                    if not fut.done():
                        fut.set_exception(eof_err)
                break
            try:
                msg = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                continue
            if "event" in msg:
                if self.ready is not None and not self.ready.done():
                    self.ready.set_result(msg)
                continue
            fut = self.pending.pop(msg.get("id"), None)  # type: ignore[arg-type]
            if fut is not None and not fut.done():
                fut.set_result(msg)

    async def _drain_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        while True:
            raw = await self.proc.stderr.readline()
            if not raw:
                break
            self.stderr_chunks.append(raw.decode("utf-8", errors="replace"))
            if len(self.stderr_chunks) > 200:
                del self.stderr_chunks[:100]

    async def request(self, op: str, timeout: float = 60.0, **kwargs) -> dict:
        if self.proc is None or self.proc.stdin is None or self.proc.returncode is not None:
            raise AssertionError("web-console driver is not running")
        self.seq += 1
        req_id = self.seq
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self.pending[req_id] = fut
        payload = {"id": req_id, "op": op, **kwargs}
        try:
            self.proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
            await self.proc.stdin.drain()
            msg = await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self.pending.pop(req_id, None)
        if not msg.get("ok"):
            raise AssertionError(f"web-console {op} failed: {msg.get('error')}")
        return msg.get("result", {})

    async def close(self) -> None:
        if self.proc is not None:
            try:
                await self.request("quit", timeout=5.0)
            except Exception:
                pass
            try:
                self.proc.terminate()
            except ProcessLookupError:
                pass
        for task in self._tasks:
            task.cancel()
        if self.proc is not None:
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                try:
                    self.proc.kill()
                except ProcessLookupError:
                    pass
        self.proc = None
        self._tasks.clear()


async def test_mosquitto_auth_prefix_mtls_ws_and_broker_restart(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    compose_harness.up(["mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    mq_tls_host, mq_tls_port = compose_harness.service_endpoint("mosquitto", 8883)
    mq_ws_host, mq_ws_port = compose_harness.service_endpoint("mosquitto", 9001)
    await wait_tcp(mq_host, mq_port)
    await wait_tcp(mq_tls_host, mq_tls_port)
    # The dedicated WebSocket listener must be reachable on the host mapping.
    await wait_tcp(mq_ws_host, mq_ws_port)

    broker_url = f"mqtt://{mq_host}:{mq_port}"
    ws_url = f"ws://{mq_ws_host}:{mq_ws_port}/mqtt"
    hub_default = ConsoleHub(token=TEST_TOKEN)
    hub_custom = ConsoleHub(token=TEST_TOKEN)
    hub_ws = ConsoleHub(token=TEST_TOKEN)
    bridge_default = MqttBridge(
        hub_default,
        broker_url,
        prefix="opslet",
        username=MQTT_USER,
        password=MQTT_PASS,
        controller_id="c-it-tcp",
    )
    bridge_custom = MqttBridge(
        hub_custom,
        broker_url,
        prefix="custom-ns",
        username=MQTT_USER,
        password=MQTT_PASS,
    )
    bridge_ws = MqttBridge(
        hub_ws,
        ws_url,
        prefix="opslet",
        username=MQTT_USER,
        password=MQTT_PASS,
        controller_id="c-it-ws",
    )

    bad_auth_cname = f"{compose_harness.project}-bad-auth"
    try:
        await bridge_default.start()
        await bridge_custom.start()
        await bridge_ws.start()

        # Controllers are online before the agents: late agents must be discovered.
        compose_harness.up(["mqtt", "mqtt-agents"])

        node_plain = await _wait_node(hub_default, "agent-mqtt")
        node_ws = await _wait_node(hub_ws, "agent-mqtt")
        node_tls = await _wait_node(hub_default, "agent-mqtt-tls")
        node_prefix = await _wait_node(hub_custom, "agent-mqtt-prefix")

        assert node_plain.transport_type == "mqtt"
        assert node_ws.transport_type == "mqtt"
        assert node_tls.transport_type == "mqtt"
        assert node_prefix.transport_type == "mqtt"

        # Prefix isolation
        assert "agent-mqtt-prefix" not in {n.node_id for n in hub_default.list_nodes()}
        custom_ids = {n.node_id for n in hub_custom.list_nodes()}
        assert "agent-mqtt" not in custom_ids
        assert "agent-mqtt-tls" not in custom_ids

        # Two independent controllers see and drive the same node.
        assert (await node_plain.exec("echo tcp_ctrl_ok")).stdout.find("tcp_ctrl_ok") >= 0
        assert (await node_ws.exec("echo ws_ctrl_ok")).stdout.find("ws_ctrl_ok") >= 0

        # Exec & >1 MiB bidirectional transfer over real mqtts:// (mTLS + user/pass)
        res_tls = await node_tls.exec("echo mqtts_mtls_ok")
        assert res_tls.exit_code == 0
        assert "mqtts_mtls_ok" in res_tls.stdout

        res_prefix = await node_prefix.exec("echo mqtt_prefix_ok")
        assert res_prefix.exit_code == 0
        assert "mqtt_prefix_ok" in res_prefix.stdout

        big_size = 1024 * 1024 + 444
        big_src = compose_harness.local_dir / "mqtt_tls_src.bin"
        expected_sha = write_random_file(big_src, big_size)
        remote = "/workspace/jail/mqtt_tls_remote.bin"
        put_res = await node_tls.put_file(big_src, remote)
        assert put_res.size == big_size
        assert hash_file(compose_harness.jail_dir / "mqtt_tls_remote.bin") == (big_size, expected_sha)

        dst = compose_harness.local_dir / "mqtt_tls_dst.bin"
        get_res = await node_tls.get_file(remote, dst)
        assert get_res.size == big_size
        assert hash_file(dst) == (big_size, expected_sha)

        # Negative auth: wrong MQTT password must never come online
        subprocess.run(
            [
                "docker", "run", "-d", "--name", bad_auth_cname,
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--network", compose_harness.edge_network_name,
                "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
                compose_harness.agent_image,
                "/usr/local/bin/opslet",
                "--mqtt", "mqtt://mosquitto:1883",
                "--mqtt-user", MQTT_USER,
                "--mqtt-pass", "definitely-wrong-password",
                "--mqtt-prefix", "opslet",
                "--token", TEST_TOKEN,
                "--id", "bad-auth-node",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        await asyncio.sleep(2.5)
        assert "bad-auth-node" not in {n.node_id for n in hub_default.list_nodes()}

        # Broker restart recovery for TCP / mTLS / WebSocket controllers.
        compose_harness.restart("mosquitto")
        await wait_tcp(mq_host, mq_port)
        await wait_tcp(mq_tls_host, mq_tls_port)
        await wait_tcp(mq_ws_host, mq_ws_port)

        await _wait_exec(hub_default, "agent-mqtt-tls", "after_mosquitto_restart", timeout=45.0)
        await _wait_exec(hub_ws, "agent-mqtt", "after_ws_restart", timeout=45.0)
    finally:
        subprocess.run(["docker", "rm", "-f", bad_auth_cname], capture_output=True)
        await bridge_default.stop()
        await bridge_custom.stop()
        await bridge_ws.stop()
        await hub_default.close()
        await hub_custom.close()
        await hub_ws.close()


async def test_multi_controller_concurrency_opsctl_and_agent_restart(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    compose_harness.up(["mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    mq_tls_host, mq_tls_port = compose_harness.service_endpoint("mosquitto", 8883)
    mq_ws_host, mq_ws_port = compose_harness.service_endpoint("mosquitto", 9001)
    await wait_tcp(mq_host, mq_port)
    await wait_tcp(mq_tls_host, mq_tls_port)
    await wait_tcp(mq_ws_host, mq_ws_port)

    broker_url = f"mqtt://{mq_host}:{mq_port}"
    ws_url = f"ws://{mq_ws_host}:{mq_ws_port}/mqtt"
    hub_a = ConsoleHub(token=TEST_TOKEN)
    hub_b = ConsoleHub(token=TEST_TOKEN)
    bridge_a = MqttBridge(
        hub_a,
        broker_url,
        username=MQTT_USER,
        password=MQTT_PASS,
        controller_id="c-conc-a",
    )
    bridge_b = MqttBridge(
        hub_b,
        ws_url,
        username=MQTT_USER,
        password=MQTT_PASS,
        controller_id="c-conc-b",
    )
    common = _opsctl_mqtt_common("mqtt://mosquitto:1883", "agent-mqtt")
    pki = compose_harness.pki
    common_tls = _opsctl_mqtt_common(
        "mqtts://mosquitto:8883",
        "agent-mqtt-tls",
        "--tls-ca", "/certs/ca.crt",
        "--tls-cert", "/certs/client.crt",
        "--tls-key", "/certs/client.key",
    )
    web_console: _WebConsoleNodeController | None = None

    try:
        await bridge_a.start()
        await bridge_b.start()
        compose_harness.up(["mqtt", "mqtt-agents"])

        node_a = await _wait_node(hub_a, "agent-mqtt")
        node_b = await _wait_node(hub_b, "agent-mqtt")
        assert bridge_a.controller_id != bridge_b.controller_id

        # 4th controller: the real web-console NodeConnection over MQTT-over-WS.
        web_console = _WebConsoleNodeController(compose_harness, ws_url)
        await web_console.start()
        assert web_console.proc is not None

        # opsctl over mqtt:// and mqtts:// (mTLS) against fully online agents.
        info = _run_opsctl_json(compose_harness, [*common, "info"])
        assert info["node_id"] == "agent-mqtt"
        ping = _run_opsctl_json(compose_harness, [*common, "ping"])
        assert "uptime_sec" in ping
        info_tls = _run_opsctl_json(compose_harness, [*common_tls, "info"])
        assert info_tls["node_id"] == "agent-mqtt-tls"

        # --- concurrent streaming exec on the same node from 4 controllers ---
        res_a, res_b, res_cli, res_web = await asyncio.gather(
            node_a.exec("for i in $(seq 1 200); do echo AAA-$i; done"),
            node_b.exec("for i in $(seq 1 200); do echo BBB-$i; done"),
            asyncio.to_thread(
                _opsctl_in_container,
                compose_harness,
                [*common, "exec", "--", "sh", "-c", "for i in $(seq 1 100); do echo CCC-$i; done"],
            ),
            web_console.request(
                "exec",
                cmd="for i in $(seq 1 120); do echo DDD-$i; done",
                timeout=90.0,
            ),
        )
        assert res_a.exit_code == 0 and res_b.exit_code == 0
        assert res_cli.returncode == 0, res_cli.stderr.decode(errors="replace")
        assert res_web["exitCode"] == 0
        assert "AAA-200" in res_a.stdout and "BBB-" not in res_a.stdout and "DDD-" not in res_a.stdout
        assert "BBB-200" in res_b.stdout and "AAA-" not in res_b.stdout and "DDD-" not in res_b.stdout
        assert "CCC-100" in res_cli.stdout.decode() and "DDD-" not in res_cli.stdout.decode()
        assert "DDD-120" in res_web["stdout"] and "AAA-" not in res_web["stdout"] and "BBB-" not in res_web["stdout"]

        # --- concurrent >1 MiB bidirectional transfers, SHA-256 must match ---
        size_a = 1024 * 1024 + 111
        size_b = 1024 * 1024 + 222
        src_a = compose_harness.local_dir / "conc_a.bin"
        src_b = compose_harness.local_dir / "conc_b.bin"
        sha_a = write_random_file(src_a, size_a)
        sha_b = write_random_file(src_b, size_b)
        remote_a = "/workspace/jail/conc_a_remote.bin"
        remote_b = "/workspace/jail/conc_b_remote.bin"
        put_cli_src = compose_harness.local_dir / "conc_cli.bin"
        sha_cli = write_random_file(put_cli_src, 1024 * 1024 + 333)

        # agent default max_xfers=2: two concurrent bridge transfers plus a
        # separate opsctl upload afterwards keep the server within its limit
        # while still proving concurrent multi-controller transfer isolation.
        await asyncio.gather(
            node_a.put_file(src_a, remote_a),
            node_b.put_file(src_b, remote_b),
        )
        put_cli_res = await asyncio.to_thread(
            _opsctl_in_container,
            compose_harness,
            [*common, "put", "/work/conc_cli.bin", "/workspace/jail/conc_cli_remote.bin"],
            timeout=90.0,
        )
        assert put_cli_res.returncode == 0, put_cli_res.stderr.decode(errors="replace")
        assert hash_file(compose_harness.jail_dir / "conc_a_remote.bin") == (size_a, sha_a)
        assert hash_file(compose_harness.jail_dir / "conc_b_remote.bin") == (size_b, sha_b)
        assert hash_file(compose_harness.jail_dir / "conc_cli_remote.bin") == (
            1024 * 1024 + 333,
            sha_cli,
        )

        dst_a = compose_harness.local_dir / "conc_a_dst.bin"
        dst_b = compose_harness.local_dir / "conc_b_dst.bin"
        dst_cli = compose_harness.jail_dir / "conc_cli_dst.bin"
        await asyncio.gather(
            node_a.get_file(remote_a, dst_a),
            node_b.get_file(remote_b, dst_b),
        )
        get_cli_res = await asyncio.to_thread(
            _opsctl_in_container,
            compose_harness,
            [*common, "get", "/workspace/jail/conc_cli_remote.bin", "/workspace/jail/conc_cli_dst.bin"],
            timeout=90.0,
        )
        assert get_cli_res.returncode == 0, get_cli_res.stderr.decode(errors="replace")
        assert hash_file(dst_a) == (size_a, sha_a)
        assert hash_file(dst_b) == (size_b, sha_b)
        assert hash_file(dst_cli) == (1024 * 1024 + 333, sha_cli)

        # --- web-console NodeConnection >1 MiB put/get over MQTT frame channel ---
        web_size = 1024 * 1024 + 444
        web_src = compose_harness.local_dir / "conc_web.bin"
        web_sha = write_random_file(web_src, web_size)
        web_remote = "/workspace/jail/conc_web_remote.bin"
        web_put = await web_console.request(
            "put", local=str(web_src), remote=web_remote, timeout=90.0
        )
        assert web_put["transport"] == "mqtt"
        assert web_put["verified"] is True
        assert web_put["size"] == web_size
        assert hash_file(compose_harness.jail_dir / "conc_web_remote.bin") == (web_size, web_sha)

        web_dst = compose_harness.local_dir / "conc_web_dst.bin"
        web_get = await web_console.request(
            "get", remote=web_remote, local=str(web_dst), timeout=90.0
        )
        assert web_get["transport"] == "mqtt"
        assert web_get["verified"] is True
        assert web_get["size"] == web_size
        assert web_get["localSha256"] == web_sha
        assert hash_file(web_dst) == (web_size, web_sha)

        # --- binary stdin forwarding (-i), sync exec (--no-stream) ---
        stdin_blob = os.urandom(256 * 1024)
        stdin_res = await asyncio.to_thread(
            _opsctl_in_container,
            compose_harness,
            [*common, "exec", "-i", "--", "cat"],
            stdin_data=stdin_blob,
            timeout=90.0,
        )
        assert stdin_res.returncode == 0, stdin_res.stderr.decode(errors="replace")
        assert stdin_res.stdout == stdin_blob

        sync_res = _run_opsctl_json(
            compose_harness, [*common, "exec", "--no-stream", "--", "echo", "sync_mqtt_ok"]
        )
        assert "sync_mqtt_ok" in sync_res.get("stdout", "")

        # --- status / log / kill from a separate opsctl controller session ---
        task = await node_a.spawn("sleep 60", stdin_eof=True)
        try:
            status = _run_opsctl_json(compose_harness, [*common, "status", task.task_id])
            assert status["task_id"] == task.task_id
            log_res = _opsctl_in_container(
                compose_harness, [*common, "log", task.task_id], timeout=60.0
            )
            assert log_res.returncode == 0, log_res.stderr.decode(errors="replace")
            kill_res = _opsctl_in_container(
                compose_harness, [*common, "kill", task.task_id], timeout=60.0
            )
            assert kill_res.returncode == 0, kill_res.stderr.decode(errors="replace")
            wait_res = await task.wait(timeout=15.0)
            assert wait_res.reason == "killed"
        finally:
            try:
                await task.kill()
            except Exception:
                pass

        # --- simulated interactive shell: cwd tracking + env persistence ---
        shell_res = await asyncio.to_thread(
            _opsctl_in_container,
            compose_harness,
            [*common, "shell", "--cwd", "/workspace/jail"],
            stdin_data=b"pwd\nexport FOO=bar\necho FOO=$FOO\nmkdir -p /workspace/jail/sub\ncd sub\npwd\nexit\n",
            timeout=60.0,
        )
        assert shell_res.returncode == 0, shell_res.stderr.decode(errors="replace")
        shell_out = shell_res.stdout.decode(errors="replace")
        assert "/workspace/jail" in shell_out
        assert "FOO=bar" in shell_out
        assert "/workspace/jail/sub" in shell_out

        # --- agent container restart: bridges self-heal via AUTH_RESET / probe ---
        compose_harness.restart("agent-mqtt")

        await _wait_exec(hub_a, "agent-mqtt", "after_agent_restart_a")
        await _wait_exec(hub_b, "agent-mqtt", "after_agent_restart_b")

        async def _wait_web_exec(marker: str, timeout: float = 45.0) -> None:
            deadline = asyncio.get_running_loop().time() + timeout
            last_err: Exception | None = None
            while asyncio.get_running_loop().time() < deadline:
                try:
                    res = await web_console.request(
                        "exec", cmd=f"echo {marker}", timeout=20.0
                    )
                    if marker in res.get("stdout", "") and res.get("exitCode") == 0:
                        return
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
                await asyncio.sleep(1.0)
            raise AssertionError(f"web-console did not recover: {last_err!r}")

        # The same long-lived NodeConnection must re-handshake via AUTH_RESET.
        await _wait_web_exec("after_agent_restart_web")
        info_after = _run_opsctl_json(compose_harness, [*common, "info"])
        assert info_after["node_id"] == "agent-mqtt"
    finally:
        if web_console is not None:
            await web_console.close()
        await bridge_a.stop()
        await bridge_b.stop()
        await hub_a.close()
        await hub_b.close()


async def test_spoof_resilience_replay_and_slot_exhaustion(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    compose_harness.up(["mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    await wait_tcp(mq_host, mq_port)

    broker_url = f"mqtt://{mq_host}:{mq_port}"
    hub = ConsoleHub(token=TEST_TOKEN)
    bridge = MqttBridge(
        hub,
        broker_url,
        username=MQTT_USER,
        password=MQTT_PASS,
        controller_id="c-spoof-victim",
    )
    bomb_hub = ConsoleHub(token=TEST_TOKEN)
    bomb_bridge = MqttBridge(
        bomb_hub,
        broker_url,
        username=MQTT_USER,
        password=MQTT_PASS,
        controller_id="c-spoof-late",
    )
    try:
        await bridge.start()
        compose_harness.up(["mqtt", "mqtt-agents"], services=["mosquitto", "agent-mqtt"])
        node = await _wait_node(hub, "agent-mqtt")

        # Long streaming task whose output must survive every forged packet.
        stream_task = await node.spawn(
            "sh -c 'i=1; while [ $i -le 80 ]; do echo tick-$i; i=$((i+1)); sleep 0.05; done'",
            stdin_eof=True,
        )
        await asyncio.sleep(0.5)

        active_ctrl = bridge.controller_id
        ctrl_up = f"opslet/agent-mqtt/c/{active_ctrl}/ctrl/up"
        forged_down = f"opslet/agent-mqtt/c/{active_ctrl}/ctrl/down"

        # 1. Unsigned plaintext hello on a forged ctrl/up topic.
        spoof_hello = json.dumps(
            {
                "v": 1,
                "id": "spoof-1",
                "type": "event",
                "op": "sys.hello",
                "ts": 1700000000000,
                "data": {"node_id": "spoof-node"},
            }
        ).encode("utf-8")
        await _publish(mq_host, mq_port, "opslet/spoof-node/c/c-forged/ctrl/up", spoof_hello)

        # 2. Wrong-SK encrypted DATA_CTRL targeting the live controller topic.
        forged_ctrl = seal_record(
            RecType.DATA_CTRL,
            0x123456789ABCDEF0,
            1,
            b"wrong-session-key-32-bytes-00000",
            f"mqtt:a2c:{ctrl_up}",
            b'{"v":1,"id":"x","type":"event","op":"sys.hello","ts":1,"data":{}}',
        )
        await _publish(mq_host, mq_port, ctrl_up, forged_ctrl)

        # 3. Forged LWT/online status broadcasts must not interrupt the task.
        for _ in range(3):
            await _publish(
                mq_host,
                mq_port,
                "opslet/agent-mqtt/status",
                b'{"node_id":"agent-mqtt","online":false}',
            )
        await _publish(
            mq_host,
            mq_port,
            "opslet/agent-mqtt/status",
            b'{"node_id":"agent-mqtt","online":true}',
        )

        # 4. Inject and replay a structurally valid AUTH_INIT directly on the
        # active controller's ctrl/down topic: the 1st stages a pending slot
        # without clobbering the active session, and the 2nd (duplicate nonce)
        # is ignored; the live controller's session and stream must survive.
        replay_sec = SecSession(is_agent=False)
        replay_init = replay_sec.build_init(
            TEST_TOKEN,
            f"mqtt:c2a:{forged_down}",
            "agent-mqtt",
        )
        await _publish_many(
            mq_host, mq_port, [(forged_down, replay_init), (forged_down, replay_init)]
        )

        # 5. 40 forged AUTH_INIT packets with a wrong SK and unique ctrl_ids.
        forged_inits: list[tuple[str, bytes]] = []
        for idx in range(40):
            ctrl = f"c-badsk-{idx:02d}"
            sender = SecSession(is_agent=False)
            pkt = sender.build_init(
                "definitely-wrong-ak-sk-token",
                f"mqtt:c2a:opslet/agent-mqtt/c/{ctrl}/ctrl/down",
                "agent-mqtt",
            )
            forged_inits.append((f"opslet/agent-mqtt/c/{ctrl}/ctrl/down", pkt))
        await _publish_many(mq_host, mq_port, forged_inits)

        # The live stream keeps delivering and finishes cleanly.
        result = await stream_task.wait(timeout=30.0)
        assert result.exit_code == 0
        assert "tick-80" in result.stdout
        assert node.online

        # Unauthorized handshakes must not consume the 16 slots: a brand-new
        # legitimate controller still connects and executes.
        await bomb_bridge.start()
        bomb_node = await _wait_node(bomb_hub, "agent-mqtt", timeout=20.0)
        assert "survivor_ok" in (await bomb_node.exec("echo survivor_ok")).stdout
        assert "victim_ok" in (await node.exec("echo victim_ok")).stdout
        assert node.online
    finally:
        await bridge.stop()
        await bomb_bridge.stop()
        await hub.close()
        await bomb_hub.close()


async def test_symmetric_tls_coexistence(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify one-way HTTPS server + CA-verified mTLS MQTTS client coexist on one agent."""
    compose_harness.up(["mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    mq_tls_host, mq_tls_port = compose_harness.service_endpoint("mosquitto", 8883)
    await wait_tcp(mq_host, mq_port)
    await wait_tcp(mq_tls_host, mq_tls_port)

    pki = compose_harness.pki
    hub = ConsoleHub(token=TEST_TOKEN)
    bridge = MqttBridge(
        hub,
        f"mqtt://{mq_host}:{mq_port}",
        prefix="symtls",
        username=MQTT_USER,
        password=MQTT_PASS,
    )
    cname = f"{compose_harness.project}-sym-tls-{uuid.uuid4().hex[:6]}"
    try:
        await bridge.start()

        docker_cmd = [
            "docker", "run", "-d", "--name", cname,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--network", compose_harness.edge_network_name,
            "--network-alias", "agent-sym-tls",
            "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
            "-v", f"{compose_harness.certs_dir}:/certs:ro",
        ]
        if not compose_harness.self_cid:
            docker_cmd.extend(["-p", "127.0.0.1::8443"])
        docker_cmd.extend([
            compose_harness.agent_image,
            "/usr/local/bin/opslet",
            "--listen", "https://0.0.0.0:8443",
            "--tls-server-cert", "/certs/server.crt",
            "--tls-server-key", "/certs/server.key",
            "--mqtt", "mqtts://mosquitto:8883",
            "--mqtt-user", MQTT_USER,
            "--mqtt-pass", MQTT_PASS,
            "--mqtt-prefix", "symtls",
            "--tls-client-ca", "/certs/ca.crt",
            "--tls-client-cert", "/certs/client.crt",
            "--tls-client-key", "/certs/client.key",
            "--token", TEST_TOKEN,
            "--id", "agent-sym-tls",
        ])
        subprocess.run(docker_cmd, check=True, capture_output=True, text=True)

        if compose_harness.self_cid:
            https_host, https_port = "agent-sym-tls", 8443
        else:
            port_out = subprocess.check_output(
                ["docker", "port", cname, "8443"],
                text=True,
            ).strip().splitlines()[-1]
            _, mapped = port_out.rsplit(":", 1)
            https_host, https_port = "127.0.0.1", int(mapped)

        await wait_tcp(https_host, https_port)
        node_mqtt = await _wait_node(hub, "agent-sym-tls", timeout=20.0)

        # Direct HTTPS client connects without any client cert (one-way HTTPS server)
        async with DirectClient(
            f"https://{https_host}:{https_port}",
            TEST_TOKEN,
            transport="http",
            tls_ca=pki.ca_crt,
        ) as direct:
            info_dir = await direct.info()
            assert info_dir["node_id"] == "agent-sym-tls"
            assert {"http_srv", "ws_srv", "mqtt"}.issubset(set(info_dir["caps"]))
            res_dir = await direct.exec("echo sym_tls_https_ok")
            assert res_dir.exit_code == 0
            assert "sym_tls_https_ok" in res_dir.stdout

        # MQTT client verified Mosquitto broker cert and completed mTLS handshake
        info_mq = await node_mqtt.info()
        assert info_mq["node_id"] == "agent-sym-tls"
        assert {"http_srv", "ws_srv", "mqtt"}.issubset(set(info_mq["caps"]))
        res_mq = await node_mqtt.exec("echo sym_tls_mqtts_ok")
        assert res_mq.exit_code == 0
        assert "sym_tls_mqtts_ok" in res_mq.stdout
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        await bridge.stop()
        await hub.close()


async def test_mqtts_mtls_negative(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify mosquitto:8883 (require_certificate true) rejects missing/untrusted client certs and wrong CA."""
    compose_harness.up(["mqtt"], services=["mosquitto"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    mq_tls_host, mq_tls_port = compose_harness.service_endpoint("mosquitto", 8883)
    await wait_tcp(mq_host, mq_port)
    await wait_tcp(mq_tls_host, mq_tls_port)

    hub = ConsoleHub(token=TEST_TOKEN)
    bridge = MqttBridge(
        hub,
        f"mqtt://{mq_host}:{mq_port}",
        prefix="opslet",
        username=MQTT_USER,
        password=MQTT_PASS,
    )
    spawned: list[str] = []
    try:
        await bridge.start()

        def _spawn(node_id: str, tls_args: list[str]) -> None:
            cname = f"{compose_harness.project}-{node_id}-{uuid.uuid4().hex[:6]}"
            subprocess.run(
                [
                    "docker", "run", "-d", "--name", cname,
                    "--user", f"{os.getuid()}:{os.getgid()}",
                    "--network", compose_harness.edge_network_name,
                    "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
                    "-v", f"{compose_harness.certs_dir}:/certs:ro",
                    compose_harness.agent_image,
                    "/usr/local/bin/opslet",
                    "--mqtt", "mqtts://mosquitto:8883",
                    "--mqtt-user", MQTT_USER,
                    "--mqtt-pass", MQTT_PASS,
                    "--mqtt-prefix", "opslet",
                    "--token", TEST_TOKEN,
                    "--id", node_id,
                    *tls_args,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            spawned.append(cname)

        _spawn(
            "mqtts-ok",
            ["--tls-client-ca", "/certs/ca.crt", "--tls-client-cert", "/certs/client.crt", "--tls-client-key", "/certs/client.key"],
        )
        _spawn("mqtts-nocert", ["--tls-client-ca", "/certs/ca.crt"])
        _spawn(
            "mqtts-badcert",
            ["--tls-client-ca", "/certs/ca.crt", "--tls-client-cert", "/certs/untrusted-client.crt", "--tls-client-key", "/certs/untrusted-client.key"],
        )
        _spawn(
            "mqtts-badca",
            ["--tls-client-ca", "/certs/untrusted-ca.crt", "--tls-client-cert", "/certs/client.crt", "--tls-client-key", "/certs/client.key"],
        )

        ok_node = await _wait_node(hub, "mqtts-ok", timeout=20.0)
        assert "mqtts_neg_ctrl_ok" in (await ok_node.exec("echo mqtts_neg_ctrl_ok")).stdout
        await asyncio.sleep(2.5)
        online_ids = {n.node_id for n in hub.list_nodes()}
        for bad_id in ("mqtts-nocert", "mqtts-badcert", "mqtts-badca"):
            assert bad_id not in online_ids, f"unexpectedly registered without valid mTLS cert: {bad_id}"
    finally:
        for cname in spawned:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        await bridge.stop()
        await hub.close()


async def test_mqtt_file_resume_and_max_size(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify MQTT --max-file-size rejection, upload resume_id after controller disconnect, and download offset resume."""
    compose_harness.up(["mqtt"], services=["mosquitto"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    await wait_tcp(mq_host, mq_port)
    broker_url = f"mqtt://{mq_host}:{mq_port}"

    cname = f"{compose_harness.project}-mq-res-{uuid.uuid4().hex[:6]}"
    hub1 = ConsoleHub(token=TEST_TOKEN)
    bridge1 = MqttBridge(
        hub1, broker_url, prefix="mqres", username=MQTT_USER, password=MQTT_PASS, controller_id="c-mq-res-1"
    )
    hub2 = ConsoleHub(token=TEST_TOKEN)
    bridge2 = MqttBridge(
        hub2, broker_url, prefix="mqres", username=MQTT_USER, password=MQTT_PASS, controller_id="c-mq-res-2"
    )
    try:
        subprocess.run(
            [
                "docker", "run", "-d", "--name", cname,
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--network", compose_harness.edge_network_name,
                "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
                "-v", f"{compose_harness.jail_dir}:/workspace/jail",
                compose_harness.agent_image,
                "/usr/local/bin/opslet",
                "--mqtt", "mqtt://mosquitto:1883",
                "--mqtt-user", MQTT_USER,
                "--mqtt-pass", MQTT_PASS,
                "--mqtt-prefix", "mqres",
                "--token", TEST_TOKEN,
                "--id", "mq-res-node",
                "--root-dir", "/workspace/jail",
                "--max-file-size", str(1024 * 1024),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        await bridge1.start()
        node1 = await _wait_node(hub1, "mq-res-node", timeout=20.0)

        # 1. --max-file-size enforcement
        big = compose_harness.local_dir / "mq_too_big.bin"
        write_random_file(big, 1024 * 1024 + 64)
        with pytest.raises(OpsletError) as exc_big:
            await node1.put_file(big, "/workspace/jail/mq_too_big.bin")
        assert exc_big.value.code == ErrorCode.BAD_REQUEST

        # 2. MQTT upload resume: send seg 0 (256 KiB) + seg.hash, wait seg.ack, stop bridge1 (no abort), resume via bridge2
        seg_sz = 256 * 1024
        total_sz = seg_sz + 100 * 1024 + 19
        src = compose_harness.local_dir / "mq_resume.bin"
        src_sha = write_random_file(src, total_sz)
        src_bytes = src.read_bytes()
        src_mtime_ms = int(os.stat(src).st_mtime_ns // 1_000_000)
        remote = "/workspace/jail/mq_resume.bin"

        init_resp = await node1.rpc(
            "file.put.init",
            {
                "path": remote,
                "size": total_sz,
                "mtime_ms": src_mtime_ms,
                "chunk_size": 32768,
                "segment_size": seg_sz,
                "window": 8,
                "overwrite": True,
            },
        )
        xfer_id = init_resp["xfer_id"]
        resume_id = init_resp["resume_id"]
        sid = int(init_resp["stream_id"])
        seg0 = src_bytes[:seg_sz]
        ack_ev = asyncio.Event()
        ack_info: dict[str, int] = {}

        class _AckSink:
            def on_ack(self, frame: Frame) -> None:
                pass

            def on_seg_ack(self, data: dict) -> None:
                if data.get("xfer_id") == xfer_id:
                    ack_info["confirmed_offset"] = int(data.get("confirmed_offset", 0))
                    ack_ev.set()

            def on_done(self, data: dict) -> None:
                pass

            def on_abort(self, data: dict) -> None:
                pass

            def on_disconnect(self, reason: str) -> None:
                pass

        sess1 = node1._session
        sess1.mux.stream_senders[sid] = _AckSink()  # type: ignore[assignment]
        assert sess1.send_frame_fn is not None
        seq = 0
        for pos in range(0, seg_sz, 32768):
            await sess1.send_frame_fn(
                Frame(kind=StreamKind.FILE_CHUNK, stream_id=sid, seq=seq, payload=seg0[pos : pos + 32768])
            )
            seq += 1
        await hub1._send_event(
            sess1,
            "file.seg.hash",
            {
                "xfer_id": xfer_id,
                "stream_id": sid,
                "seg_idx": 0,
                "offset": 0,
                "len": seg_sz,
                "sha256": hashlib.sha256(seg0).hexdigest(),
                "eof": False,
            },
        )
        await asyncio.wait_for(ack_ev.wait(), timeout=20.0)
        assert ack_info["confirmed_offset"] == seg_sz

        # Restart mosquitto so the agent's broker disconnect suspends the upload slot immediately
        await bridge1.stop()
        await hub1.close()
        compose_harness.restart("mosquitto")
        await wait_tcp(mq_host, mq_port)

        # Resume from controller 2 using resume_id
        await bridge2.start()
        node2 = await _wait_node(hub2, "mq-res-node", timeout=30.0)
        res_up = await node2.put_file(
            src, remote, chunk_size=32768, segment_size=seg_sz, resume_id=resume_id
        )
        assert res_up.size == total_sz
        assert hash_file(compose_harness.jail_dir / "mq_resume.bin") == (total_sz, src_sha)

        # 3. MQTT download resume via file.get.init offset
        remote_mq_mtime_ms = int(os.stat(compose_harness.jail_dir / "mq_resume.bin").st_mtime_ns // 1_000_000)
        get_init = await node2.rpc(
            "file.get.init",
            {
                "path": remote,
                "offset": seg_sz,
                "expected_size": total_sz,
                "expected_mtime_ms": remote_mq_mtime_ms,
                "chunk_size": 32768,
                "segment_size": seg_sz,
                "window": 8,
            },
        )
        assert int(get_init["offset"]) == seg_sz
        g_sid = int(get_init["stream_id"])
        got = bytearray()
        done_get = asyncio.Event()
        sess2 = node2._session

        class _GetSink:
            async def on_chunk(self, frame: Frame) -> None:
                if frame.kind == StreamKind.FILE_CHUNK:
                    got.extend(frame.payload)
                    assert sess2.send_frame_fn is not None
                    await sess2.send_frame_fn(
                        Frame(kind=StreamKind.FILE_ACK, stream_id=g_sid, seq=frame.seq)
                    )
                    if frame.flags & FLAG_EOF:
                        done_get.set()

            async def on_seg_hash(self, data: dict) -> None:
                pass

            async def on_done(self, data: dict) -> None:
                done_get.set()

            def on_abort(self, data: dict) -> None:
                done_get.set()

            def on_disconnect(self, reason: str) -> None:
                done_get.set()

        sess2.mux.stream_receivers[g_sid] = _GetSink()  # type: ignore[assignment]
        await sess2.mux.flush_early(g_sid)
        await asyncio.wait_for(done_get.wait(), timeout=20.0)
        assert bytes(got) == src_bytes[seg_sz:]
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        await bridge1.stop()
        await bridge2.stop()
        await hub1.close()
        await hub2.close()