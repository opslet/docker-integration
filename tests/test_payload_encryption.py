"""Integration tests for optional end-to-end payload encryption across all transports.

Covers RFC 8439 ChaCha20-Poly1305 / ChaCha20 payload encryption end-to-end across:
1. Direct HTTP & WS (opsctl, Python DirectClient, Web Console NodeConnection),
   wire confidentiality verification, and anti-downgrade rejection.
2. Reverse HTTP & WS through Nginx + isolated internal network with per-node
   ``encrypt_provider`` (encrypted and plaintext nodes coexisting on one ConsoleHub,
   >1 MiB streaming file transfers, and mismatched reverse agent rejection).
3. Real Mosquitto broker: encrypted ``status`` & LWT (``OS\\x12\\x06``), broker-side
   wire confidentiality sniffing, multi-controller interoperability (ConsoleHub
   MqttBridge + opsctl + Web Console NodeConnection over WS 9001), spoofed plaintext
   status resilience, and graceful/abrupt offline encrypted status transitions.
4. Configuration, environment variable (``OPSLET_ENCRYPT``), and CLI flag validation.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import httpx
import paho.mqtt.client as mqtt_client
import paho.mqtt.publish as mqtt_publish
import pytest

from opslet_sdk import ConsoleHub, DirectClient, ErrorCode, MqttBridge, OpsletError
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.sec import (
    SEC_HDR_SIZE,
    SEC_MAGIC,
    SEC_STATUS_MAX_SIZE,
    SEC_STATUS_MIN_SIZE,
    SEC_VER_ALG_AEAD,
    RecType,
    build_http_req_headers,
    chacha20_xor,
    derive_http_req_key,
    derive_http_resp_key,
    gen_nonce_hex,
    open_mqtt_status,
    sha256_hex,
    verify_http_resp,
    wall_ms,
)

from conftest import (
    BinarySet,
    ComposeHarness,
    MQTT_PASS,
    MQTT_USER,
    TEST_TOKEN,
    UvicornServerRunner,
    hash_file,
    run_opsctl,
    run_opsctl_in_container,
    wait_tcp,
    write_random_file,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _spawn_agent(
    harness: ComposeHarness,
    spawned: list[str],
    alias: str,
    bin_path: Path,
    args: list[str],
    *,
    network: str | None = None,
    env: dict[str, str] | None = None,
    extra_volumes: list[str] | None = None,
    expose_port: int | None = None,
) -> tuple[str, str, int]:
    """Start an ephemeral opslet container on the requested Compose network."""
    cname = f"{harness.project}-{alias}-{uuid.uuid4().hex[:6]}"
    net_name = network or harness.edge_network_name
    cmd = [
        "docker", "run", "-d", "--name", cname,
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", net_name,
        "--network-alias", alias,
        "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
        "-v", f"{harness.jail_dir}:/workspace/jail",
    ]
    for vol in extra_volumes or []:
        cmd.extend(["-v", vol])
    for k, v in (env or {}).items():
        cmd.extend(["-e", f"{k}={v}"])
    if expose_port is not None and not harness.self_cid:
        cmd.extend(["-p", f"127.0.0.1::{expose_port}"])
    cmd.extend([harness.agent_image, "/usr/local/bin/opslet", *args])
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    spawned.append(cname)
    if expose_port is None:
        return cname, alias, 0
    if harness.self_cid:
        harness.ensure_self_connected()
        return cname, alias, expose_port
    port_out = subprocess.check_output(
        ["docker", "port", cname, str(expose_port)],
        text=True,
    ).strip().splitlines()[-1]
    _, mapped = port_out.rsplit(":", 1)
    return cname, "127.0.0.1", int(mapped)


def _cleanup_containers(spawned: list[str]) -> None:
    for cname in spawned:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


_WEB_CONSOLE_ENC_DRIVER = r"""
import { pathToFileURL } from "node:url";
import fs from "node:fs/promises";
import crypto from "node:crypto";

const modulePath = process.env.WEB_CONSOLE_NODE_CONNECTION;
const { NodeConnection } = await import(pathToFileURL(modulePath).href);
const endpoint = process.env.WC_ENDPOINT;
const token = process.env.WC_TOKEN || "";
const transport = process.env.WC_TRANSPORT || "auto";
const encrypt = process.env.WC_ENCRYPT === "1";
const expectFail = process.env.WC_EXPECT_FAIL === "1";
const mqttOpts = transport === "mqtt"
  ? {
      nodeId: process.env.WC_MQTT_NODE_ID,
      prefix: process.env.WC_MQTT_PREFIX || "opslet",
      username: process.env.WC_MQTT_USERNAME || undefined,
      password: process.env.WC_MQTT_PASSWORD || undefined,
    }
  : undefined;

const conn = new NodeConnection(endpoint, token, transport, {}, 15000, mqttOpts, encrypt);

try {
  const info = await conn.connect();
  if (expectFail) {
    process.stdout.write(JSON.stringify({ ok: false, error: "unexpectedly connected" }) + "\n");
    conn.disconnect();
    process.exit(2);
  }
  const handle = await conn.spawnExec({ cmd: `echo ${process.env.WC_MARKER}`, stdinEof: true });
  const execRes = await handle.wait(30000);
  const srcBytes = await fs.readFile(process.env.WC_PUT_LOCAL);
  const putRes = await conn.putFile(new Blob([srcBytes]), {
    remotePath: process.env.WC_PUT_REMOTE,
    timeoutMs: 60000,
  });
  const getRes = await conn.getFile({
    remotePath: process.env.WC_PUT_REMOTE,
    timeoutMs: 60000,
  });
  const gotBuf = Buffer.from(await getRes.blob.arrayBuffer());
  const gotSha = crypto.createHash("sha256").update(gotBuf).digest("hex");
  const activeTransport = conn.activeTransport;
  conn.disconnect();
  process.stdout.write(JSON.stringify({
    ok: true,
    node_id: info.node_id,
    activeTransport,
    exitCode: execRes.exitCode,
    stdout: execRes.stdout,
    putSize: putRes.size,
    putVerified: putRes.verified,
    getSize: gotBuf.length,
    getSha256: gotSha,
    getVerified: getRes.verified,
  }) + "\n");
  process.exit(0);
} catch (err) {
  conn.disconnect();
  if (expectFail) {
    process.stdout.write(JSON.stringify({
      ok: true,
      rejected: true,
      code: err?.code ?? null,
      message: err instanceof Error ? err.message : String(err),
    }) + "\n");
    process.exit(0);
  }
  process.stdout.write(JSON.stringify({
    ok: false,
    code: err?.code ?? null,
    error: err instanceof Error ? err.message : String(err),
  }) + "\n");
  process.exit(1);
}
"""


async def _run_web_console_smoke(
    harness: ComposeHarness,
    *,
    endpoint: str,
    transport: str,
    encrypt: bool,
    marker: str = "wc_enc_ok",
    put_local: Path | None = None,
    put_remote: str = "",
    mqtt_node_id: str = "",
    expect_fail: bool = False,
) -> dict[str, Any]:
    module_path = _REPO_ROOT / "web-console" / "src" / "client" / "nodeConnection.ts"
    if not module_path.is_file():
        raise AssertionError(f"web-console source not found: {module_path}")
    node_bin = shutil.which("node")
    if not node_bin:
        raise AssertionError("Node.js >= 22.18 is required to drive web-console NodeConnection")
    driver = harness.run_dir / f"wc_enc_driver_{uuid.uuid4().hex[:6]}.mjs"
    driver.write_text(_WEB_CONSOLE_ENC_DRIVER, encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "WEB_CONSOLE_NODE_CONNECTION": str(module_path),
            "WC_ENDPOINT": endpoint,
            "WC_TOKEN": TEST_TOKEN,
            "WC_TRANSPORT": transport,
            "WC_ENCRYPT": "1" if encrypt else "0",
            "WC_EXPECT_FAIL": "1" if expect_fail else "0",
            "WC_MARKER": marker,
            "WC_PUT_LOCAL": str(put_local) if put_local else "",
            "WC_PUT_REMOTE": put_remote,
            "WC_MQTT_NODE_ID": mqtt_node_id,
            "WC_MQTT_PREFIX": "opslet",
            "WC_MQTT_USERNAME": MQTT_USER,
            "WC_MQTT_PASSWORD": MQTT_PASS,
        }
    )
    proc = await asyncio.create_subprocess_exec(
        node_bin,
        str(driver),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=60.0)
    out_text = stdout_b.decode("utf-8", errors="replace").strip()
    err_text = stderr_b.decode("utf-8", errors="replace").strip()
    assert proc.returncode == 0, (
        f"web-console driver failed (rc={proc.returncode}): stdout={out_text!r} stderr={err_text!r}"
    )
    return json.loads(out_text.splitlines()[-1])


async def test_direct_http_ws_encrypted_e2e_and_anti_downgrade(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify direct HTTP/WS payload encryption across opsctl, Python SDK, and Web Console."""
    compose_harness.up(["direct"])
    plain_host, plain_port = compose_harness.service_endpoint("agent-direct", 8380)
    await wait_tcp(plain_host, plain_port)
    plain_url = f"http://{plain_host}:{plain_port}"

    spawned: list[str] = []
    try:
        _, enc_host, enc_port = _spawn_agent(
            compose_harness,
            spawned,
            "agent-direct-enc",
            binaries.full,
            [
                "--listen", "http://0.0.0.0:8380",
                "--token", TEST_TOKEN,
                "--id", "agent-direct-enc",
                "--root-dir", "/workspace/jail",
                "--encrypt",
            ],
            expose_port=8380,
        )
        await wait_tcp(enc_host, enc_port)
        enc_url = f"http://{enc_host}:{enc_port}"

        big_size = 1536 * 1024 + 123  # > 1 MiB to exercise streaming HTTP encrypt/decrypt
        big_src = compose_harness.local_dir / "direct_enc_big.bin"
        big_sha = write_random_file(big_src, big_size)

        # 1. opsctl --encrypt over HTTP and WS
        for proto in ("http", "ws"):
            common = ["-H", enc_url, "-t", TEST_TOKEN, "--proto", proto, "--encrypt"]
            ping_res = run_opsctl(binaries.opsctl, [*common, "ping"])
            assert ping_res.returncode == 0, ping_res.stderr.decode(errors="replace")

            exec_res = run_opsctl(
                binaries.opsctl, [*common, "exec", "--", "echo", f"opsctl_enc_{proto}_ok"]
            )
            assert exec_res.returncode == 0, exec_res.stderr.decode(errors="replace")
            assert f"opsctl_enc_{proto}_ok" in exec_res.stdout.decode()

            remote = f"/workspace/jail/opsctl_enc_{proto}.bin"
            put_res = run_opsctl(binaries.opsctl, [*common, "put", str(big_src), remote], timeout=60.0)
            assert put_res.returncode == 0, put_res.stderr.decode(errors="replace")
            assert hash_file(compose_harness.jail_dir / f"opsctl_enc_{proto}.bin") == (big_size, big_sha)

            dst = compose_harness.local_dir / f"opsctl_enc_back_{proto}.bin"
            get_res = run_opsctl(binaries.opsctl, [*common, "get", remote, str(dst)], timeout=60.0)
            assert get_res.returncode == 0, get_res.stderr.decode(errors="replace")
            assert hash_file(dst) == (big_size, big_sha)

        # 2. Python DirectClient(encrypt=True) over HTTP and WS
        for proto in ("http", "ws"):
            async with DirectClient(enc_url, TEST_TOKEN, transport=proto, encrypt=True, timeout=60.0) as cli:  # type: ignore[arg-type]
                assert cli.active_transport == proto
                info = await cli.info()
                assert info["node_id"] == "agent-direct-enc"
                ex = await cli.exec(f"echo py_enc_{proto}_ok")
                assert ex.exit_code == 0 and f"py_enc_{proto}_ok" in ex.stdout

                remote = f"/workspace/jail/py_enc_{proto}.bin"
                put_r = await cli.put_file(big_src, remote)
                assert put_r.size == big_size
                assert hash_file(compose_harness.jail_dir / f"py_enc_{proto}.bin") == (big_size, big_sha)

                dst = compose_harness.local_dir / f"py_enc_back_{proto}.bin"
                get_r = await cli.get_file(remote, dst)
                assert get_r.size == big_size
                assert hash_file(dst) == (big_size, big_sha)

        # 3. Web Console NodeConnection(encrypt=True) over direct HTTP and WS
        small_src = compose_harness.local_dir / "wc_direct_enc.bin"
        small_size = 192 * 1024 + 37
        small_sha = write_random_file(small_src, small_size)
        for proto in ("http", "ws"):
            wc_res = await _run_web_console_smoke(
                compose_harness,
                endpoint=enc_url,
                transport=proto,
                encrypt=True,
                marker=f"wc_dir_enc_{proto}_ok",
                put_local=small_src,
                put_remote=f"/workspace/jail/wc_dir_enc_{proto}.bin",
            )
            assert wc_res["ok"] is True
            assert wc_res["node_id"] == "agent-direct-enc"
            assert wc_res["activeTransport"] == proto
            assert wc_res["exitCode"] == 0
            assert f"wc_dir_enc_{proto}_ok" in wc_res["stdout"]
            assert wc_res["putSize"] == small_size and wc_res["putVerified"] is True
            assert wc_res["getSize"] == small_size and wc_res["getSha256"] == small_sha

        # 4. Raw HTTP wire confidentiality check + unsigned 401 anti-downgrade check
        async with httpx.AsyncClient(timeout=15.0) as raw_http:
            plain_req = json.dumps(
                {"v": 1, "id": "enc-wire-1", "type": "req", "op": "sys.info", "ts": wall_ms(), "data": {}}
            ).encode("utf-8")
            req_nonce = gen_nonce_hex()
            rk, rn = derive_http_req_key(TEST_TOKEN, "", req_nonce)
            wire_ct = chacha20_xor(rk, rn, plain_req, 0)
            assert b"sys.info" not in wire_ct
            hdrs, _ = build_http_req_headers(
                TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(wire_ct), wall_ms(),
                req_nonce_hex=req_nonce, encrypt=True,
            )
            hdrs["Content-Type"] = "application/octet-stream"
            resp = await raw_http.post(f"{enc_url}/v1/rpc", content=wire_ct, headers=hdrs)
            assert resp.status_code == 200
            assert resp.headers.get("X-Opslet-Sig", "").startswith("OPSLET-HMAC-SHA256-ENC ")
            assert b"agent-direct-enc" not in resp.content
            assert b"sys.info" not in resp.content
            resp_nonce = resp.headers.get("X-Opslet-Nonce", "")
            ok, _, _, verified_nonce = verify_http_resp(
                TEST_TOKEN, 200, "POST", "/v1/rpc", "", "", req_nonce,
                resp.headers.get("X-Opslet-Sig"),
                resp.headers.get("X-Opslet-Ts"),
                resp_nonce,
                resp.headers.get("X-Opslet-Content-Sha256"),
                expected_encrypt=True,
                actual_body_sha256_hex=sha256_hex(resp.content),
            )
            assert ok and verified_nonce == resp_nonce
            dk, dn = derive_http_resp_key(TEST_TOKEN, "", req_nonce, resp_nonce)
            dec_resp = json.loads(chacha20_xor(dk, dn, resp.content, 0).decode("utf-8"))
            assert dec_resp["data"]["node_id"] == "agent-direct-enc"

            # Plaintext signed HTTP request to encrypted agent -> unsigned 401 without X-Opslet-Server-Ts
            p_hdrs, _ = build_http_req_headers(
                TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(plain_req), wall_ms(),
                encrypt=False,
            )
            p_hdrs["Content-Type"] = "application/json"
            bad_resp = await raw_http.post(f"{enc_url}/v1/rpc", content=plain_req, headers=p_hdrs)
            assert bad_resp.status_code == 401
            assert "X-Opslet-Sig" not in bad_resp.headers
            assert "X-Opslet-Server-Ts" not in bad_resp.headers

            # Encrypted HTTP request to plaintext agent -> unsigned 401 without X-Opslet-Server-Ts
            bad_resp2 = await raw_http.post(f"{plain_url}/v1/rpc", content=wire_ct, headers=hdrs)
            assert bad_resp2.status_code == 401
            assert "X-Opslet-Sig" not in bad_resp2.headers
            assert "X-Opslet-Server-Ts" not in bad_resp2.headers

        # 5. Anti-downgrade across opsctl, DirectClient, and Web Console (both directions)
        for proto in ("http", "ws"):
            r_plain_to_enc = run_opsctl(
                binaries.opsctl, ["-H", enc_url, "-t", TEST_TOKEN, "--proto", proto, "ping"]
            )
            assert r_plain_to_enc.returncode != 0
            assert "4001" in r_plain_to_enc.stderr.decode(errors="replace"), r_plain_to_enc.stderr
            r_enc_to_plain = run_opsctl(
                binaries.opsctl,
                ["-H", plain_url, "-t", TEST_TOKEN, "--proto", proto, "--encrypt", "ping"],
            )
            assert r_enc_to_plain.returncode != 0
            assert "4001" in r_enc_to_plain.stderr.decode(errors="replace"), r_enc_to_plain.stderr

            with pytest.raises(OpsletError) as ei:
                async with DirectClient(enc_url, TEST_TOKEN, transport=proto, encrypt=False) as cli_bad:  # type: ignore[arg-type]
                    await cli_bad.ping()
            assert ei.value.code == ErrorCode.UNAUTHORIZED

            with pytest.raises(OpsletError) as ei2:
                async with DirectClient(plain_url, TEST_TOKEN, transport=proto, encrypt=True) as cli_bad2:  # type: ignore[arg-type]
                    await cli_bad2.ping()
            assert ei2.value.code == ErrorCode.UNAUTHORIZED

            wc_rej = await _run_web_console_smoke(
                compose_harness,
                endpoint=enc_url,
                transport=proto,
                encrypt=False,
                expect_fail=True,
            )
            assert wc_rej["rejected"] is True
            assert wc_rej["code"] == int(ErrorCode.UNAUTHORIZED)
    finally:
        _cleanup_containers(spawned)


async def test_reverse_http_ws_encrypted_through_nginx_and_mixed_nodes(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify encrypted + plaintext reverse HTTP/WS nodes coexisting behind Nginx via encrypt_provider."""
    compose_harness.up(["nginx"], services=["agent-backend"])

    def encrypt_policy(node_id: str) -> bool:
        return node_id.endswith("-enc")

    hub = ConsoleHub(
        token=TEST_TOKEN,
        encrypt_provider=encrypt_policy,
        poll_interval_ms=2000,
        long_poll_ms=3000,
    )
    app = create_asgi_app(hub)
    spawned: list[str] = []

    async with UvicornServerRunner(app) as srv:
        hub_upstream = compose_harness.hub_upstream_for_nginx(srv.port)
        compose_harness.render_nginx_conf(
            hub_upstream=hub_upstream,
            agent_backend_upstream="agent-backend:8380",
        )
        # Start nginx + existing plaintext reverse agents (agent-rev-http, agent-rev-ws)
        compose_harness.up(["nginx", "nginx-rev"])
        ng_host, ng_port = compose_harness.service_endpoint("nginx", 8080)
        await wait_tcp(ng_host, ng_port)

        cert_vol = f"{compose_harness.pki.ca_crt.parent}:/certs:ro"
        try:
            # Spawn encrypted reverse HTTP and reverse WS agents inside agent_internal
            _spawn_agent(
                compose_harness,
                spawned,
                "agent-rev-http-enc",
                binaries.full,
                [
                    "--console", "https://nginx:8444",
                    "--poll-sec", "2",
                    "--token", TEST_TOKEN,
                    "--id", "agent-rev-http-enc",
                    "--root-dir", "/workspace/jail",
                    "--encrypt",
                    "--tls-client-ca", "/certs/ca.crt",
                    "--tls-client-cert", "/certs/client.crt",
                    "--tls-client-key", "/certs/client.key",
                ],
                network=compose_harness.internal_network_name,
                extra_volumes=[cert_vol],
            )
            _spawn_agent(
                compose_harness,
                spawned,
                "agent-rev-ws-enc",
                binaries.full,
                [
                    "--console", "wss://nginx:8444/v1/agent/ws",
                    "--token", TEST_TOKEN,
                    "--id", "agent-rev-ws-enc",
                    "--root-dir", "/workspace/jail",
                    "--encrypt",
                    "--tls-client-ca", "/certs/ca.crt",
                    "--tls-client-cert", "/certs/client.crt",
                    "--tls-client-key", "/certs/client.key",
                ],
                network=compose_harness.internal_network_name,
                extra_volumes=[cert_vol],
            )
            # Also spawn a mismatched plaintext agent claiming an *-enc node_id (must be rejected)
            _spawn_agent(
                compose_harness,
                spawned,
                "agent-rev-mismatch-enc",
                binaries.full,
                [
                    "--console", "wss://nginx:8444/v1/agent/ws",
                    "--token", TEST_TOKEN,
                    "--id", "agent-rev-mismatch-enc",
                    "--root-dir", "/workspace/jail",
                    "--tls-client-ca", "/certs/ca.crt",
                    "--tls-client-cert", "/certs/client.crt",
                    "--tls-client-key", "/certs/client.key",
                ],
                network=compose_harness.internal_network_name,
                extra_volumes=[cert_vol],
            )

            node_http_enc = await hub.wait_for_node("agent-rev-http-enc", timeout=20.0)
            node_ws_enc = await hub.wait_for_node("agent-rev-ws-enc", timeout=20.0)
            node_http_plain = await hub.wait_for_node("agent-rev-http", timeout=20.0)
            node_ws_plain = await hub.wait_for_node("agent-rev-ws", timeout=20.0)

            assert node_http_enc.transport_type == "http"
            assert node_ws_enc.transport_type == "ws"
            assert not any(n.node_id == "agent-rev-mismatch-enc" for n in hub.list_nodes())

            # Verify plaintext & encrypted nodes coexist cleanly on the same ConsoleHub
            r1 = await node_http_enc.exec("echo rev_http_enc_ok")
            r2 = await node_ws_enc.exec("echo rev_ws_enc_ok")
            r3 = await node_http_plain.exec("echo rev_http_plain_ok")
            r4 = await node_ws_plain.exec("echo rev_ws_plain_ok")
            assert r1.exit_code == 0 and "rev_http_enc_ok" in r1.stdout
            assert r2.exit_code == 0 and "rev_ws_enc_ok" in r2.stdout
            assert r3.exit_code == 0 and "rev_http_plain_ok" in r3.stdout
            assert r4.exit_code == 0 and "rev_ws_plain_ok" in r4.stdout

            # > 1 MiB bidirectional file transfer over encrypted Reverse HTTP (2-pass streaming) & Reverse WS
            big_size = 1536 * 1024 + 77
            big_src = compose_harness.local_dir / "rev_enc_big.bin"
            big_sha = write_random_file(big_src, big_size)

            for label, node in (("http", node_http_enc), ("ws", node_ws_enc)):
                remote = f"/workspace/jail/rev_enc_{label}.bin"
                put_r = await node.put_file(big_src, remote)
                assert put_r.size == big_size
                assert hash_file(compose_harness.jail_dir / f"rev_enc_{label}.bin") == (big_size, big_sha)

                dst = compose_harness.local_dir / f"rev_enc_back_{label}.bin"
                get_r = await node.get_file(remote, dst)
                assert get_r.size == big_size
                assert hash_file(dst) == (big_size, big_sha)

            # Confirm mismatched reverse agent still never came online
            assert not any(n.node_id == "agent-rev-mismatch-enc" for n in hub.list_nodes())
        finally:
            _cleanup_containers(spawned)
            await hub.close()


async def test_mqtt_mosquitto_encrypted_status_lwt_multictrl_and_downgrade(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify MQTT payload encryption, encrypted status/LWT, wire confidentiality & multi-controller."""
    compose_harness.up(["mqtt", "mqtt-agents"], services=["mosquitto", "agent-mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    ws_host, ws_port = compose_harness.service_endpoint("mosquitto", 9001)
    await wait_tcp(mq_host, mq_port)
    await wait_tcp(ws_host, ws_port)

    spawned: list[str] = []
    sniffed_status: list[bytes] = []
    sniffed_ctrl: list[tuple[str, bytes]] = []
    loop = asyncio.get_running_loop()
    sniff_ready = asyncio.Event()

    sniffer = mqtt_client.Client(
        callback_api_version=mqtt_client.CallbackAPIVersion.VERSION2,
        client_id=f"sniff-enc-{uuid.uuid4().hex[:8]}",
    )
    sniffer.username_pw_set(MQTT_USER, MQTT_PASS)

    def _on_connect(client: Any, _ud: Any, _flags: Any, rc: Any, _props: Any = None) -> None:
        if rc == 0:
            client.subscribe("opslet/agent-mqtt-enc/#", qos=1)
            client.subscribe("opslet/agent-mqtt-lwt-enc/status", qos=1)

    def _on_subscribe(_client: Any, _ud: Any, _mid: Any, _reasons: Any, _props: Any = None) -> None:
        loop.call_soon_threadsafe(sniff_ready.set)

    def _on_message(_client: Any, _ud: Any, msg: Any) -> None:
        topic = str(msg.topic)
        raw = bytes(msg.payload)
        if topic == "opslet/agent-mqtt-enc/status":
            sniffed_status.append(raw)
        elif topic == "opslet/agent-mqtt-lwt-enc/status":
            sniffed_ctrl.append((topic, raw))
        elif topic.startswith("opslet/agent-mqtt-enc/c/"):
            sniffed_ctrl.append((topic, raw))

    sniffer.on_connect = _on_connect
    sniffer.on_subscribe = _on_subscribe
    sniffer.on_message = _on_message
    sniffer.connect(mq_host, mq_port, keepalive=30)
    sniffer.loop_start()
    await asyncio.wait_for(sniff_ready.wait(), timeout=10.0)

    def encrypt_policy(node_id: str) -> bool:
        return node_id.endswith("-enc")

    hub = ConsoleHub(token=TEST_TOKEN, encrypt_provider=encrypt_policy)
    bridge = MqttBridge(
        hub,
        f"mqtt://{mq_host}:{mq_port}",
        prefix="opslet",
        username=MQTT_USER,
        password=MQTT_PASS,
    )

    try:
        enc_cname, _, _ = _spawn_agent(
            compose_harness,
            spawned,
            "agent-mqtt-enc",
            binaries.full,
            [
                "--mqtt", "mqtt://mosquitto:1883",
                "--mqtt-user", MQTT_USER,
                "--mqtt-pass", MQTT_PASS,
                "--mqtt-prefix", "opslet",
                "--token", TEST_TOKEN,
                "--id", "agent-mqtt-enc",
                "--root-dir", "/workspace/jail",
                "--encrypt",
            ],
        )

        await bridge.start()

        # Both encrypted agent-mqtt-enc and plaintext agent-mqtt come online on the same MqttBridge
        node_enc = await hub.wait_for_node("agent-mqtt-enc", timeout=20.0)
        node_plain = await hub.wait_for_node("agent-mqtt", timeout=20.0)

        secret_marker = f"SUPER_SECRET_MQTT_MARKER_{uuid.uuid4().hex}"
        ex_enc = await node_enc.exec(f"echo {secret_marker}")
        assert ex_enc.exit_code == 0 and secret_marker in ex_enc.stdout
        ex_plain = await node_plain.exec("echo mqtt_plain_coexist_ok")
        assert ex_plain.exit_code == 0 and "mqtt_plain_coexist_ok" in ex_plain.stdout

        # Encrypted file transfer via Python MqttBridge
        file_size = 256 * 1024 + 55
        file_src = compose_harness.local_dir / "mqtt_enc_src.bin"
        file_sha = write_random_file(file_src, file_size)
        await node_enc.put_file(file_src, "/workspace/jail/mqtt_enc_py.bin")
        assert hash_file(compose_harness.jail_dir / "mqtt_enc_py.bin") == (file_size, file_sha)
        dst_py = compose_harness.local_dir / "mqtt_enc_py_back.bin"
        await node_enc.get_file("/workspace/jail/mqtt_enc_py.bin", dst_py)
        assert hash_file(dst_py) == (file_size, file_sha)

        # opsctl --encrypt over MQTT
        opsctl_args = [
            "-H", "mqtt://mosquitto:1883",
            "--proto", "mqtt",
            "--node-id", "agent-mqtt-enc",
            "--mqtt-prefix", "opslet",
            "--mqtt-user", MQTT_USER,
            "--mqtt-pass", MQTT_PASS,
            "-t", TEST_TOKEN,
            "--encrypt",
        ]
        r_ctl = run_opsctl_in_container(
            compose_harness, [*opsctl_args, "exec", "--", "echo", "opsctl_mqtt_enc_ok"]
        )
        assert r_ctl.returncode == 0, r_ctl.stderr.decode(errors="replace")
        assert "opsctl_mqtt_enc_ok" in r_ctl.stdout.decode()

        # Plaintext opsctl against encrypted MQTT agent must fail (agent drops 0x11 without AUTH_RESET)
        r_ctl_plain = run_opsctl_in_container(
            compose_harness,
            [
                "-H", "mqtt://mosquitto:1883",
                "--proto", "mqtt",
                "--node-id", "agent-mqtt-enc",
                "--mqtt-prefix", "opslet",
                "--mqtt-user", MQTT_USER,
                "--mqtt-pass", MQTT_PASS,
                "-t", TEST_TOKEN,
                "--timeout", "4",
                "ping",
            ],
            timeout=15.0,
        )
        assert r_ctl_plain.returncode != 0

        # Web Console NodeConnection(encrypt=True) over Mosquitto WebSocket port 9001
        wc_res = await _run_web_console_smoke(
            compose_harness,
            endpoint=f"ws://{ws_host}:{ws_port}/mqtt",
            transport="mqtt",
            encrypt=True,
            marker="wc_mqtt_enc_ok",
            put_local=file_src,
            put_remote="/workspace/jail/wc_mqtt_enc.bin",
            mqtt_node_id="agent-mqtt-enc",
        )
        assert wc_res["ok"] is True
        assert wc_res["node_id"] == "agent-mqtt-enc"
        assert wc_res["activeTransport"] == "mqtt"
        assert "wc_mqtt_enc_ok" in wc_res["stdout"]
        assert wc_res["putSize"] == file_size and wc_res["getSha256"] == file_sha

        # Spoofed plaintext offline status must be ignored for encrypted node
        await asyncio.to_thread(
            mqtt_publish.single,
            "opslet/agent-mqtt-enc/status",
            json.dumps({"node_id": "agent-mqtt-enc", "online": False}),
            qos=1,
            retain=False,
            hostname=mq_host,
            port=mq_port,
            auth={"username": MQTT_USER, "password": MQTT_PASS},
        )
        await asyncio.sleep(1.0)
        assert any(n.node_id == "agent-mqtt-enc" for n in hub.list_nodes())
        assert "still_online_ok" in (await node_enc.exec("echo still_online_ok")).stdout

        # Verify captured broker traffic for agent-mqtt-enc:
        # 1) Online status is encrypted OS\x12\x06, contains no cleartext JSON, decrypts cleanly
        valid_online_statuses = [
            pkt for pkt in sniffed_status
            if len(pkt) >= SEC_STATUS_MIN_SIZE and pkt[:2] == SEC_MAGIC
        ]
        assert len(valid_online_statuses) >= 1, "expected encrypted status packet on broker"
        online_pkt = valid_online_statuses[0]
        assert SEC_STATUS_MIN_SIZE <= len(online_pkt) <= SEC_STATUS_MAX_SIZE
        assert online_pkt[2] == SEC_VER_ALG_AEAD and online_pkt[3] == RecType.STATUS
        assert b"agent-mqtt-enc" not in online_pkt and b"online" not in online_pkt
        dec_status = open_mqtt_status(TEST_TOKEN, "opslet/agent-mqtt-enc/status", online_pkt)
        assert dec_status is not None
        status_obj = json.loads(dec_status.decode("utf-8"))
        assert status_obj["node_id"] == "agent-mqtt-enc" and status_obj["online"] is True

        # 2) Captured c/{ctrl_id} encrypted traffic never leaks the secret marker in plaintext
        enc_ctrl_pkts = [
            raw for topic, raw in sniffed_ctrl
            if "/c/" in topic and len(raw) >= 36 and raw[:2] == SEC_MAGIC and raw[2] == SEC_VER_ALG_AEAD
        ]
        assert len(enc_ctrl_pkts) >= 4
        marker_bytes = secret_marker.encode("utf-8")
        for _, raw in sniffed_ctrl:
            assert marker_bytes not in raw, "plaintext marker leaked on encrypted MQTT broker!"

        # 3) Graceful SIGTERM publishes a distinct-salt encrypted offline status
        status_count_before = len(sniffed_status)
        subprocess.run(["docker", "stop", "-t", "5", enc_cname], check=True, capture_output=True)
        deadline = asyncio.get_running_loop().time() + 10.0
        offline_pkt: bytes | None = None
        while asyncio.get_running_loop().time() < deadline:
            for pkt in sniffed_status[status_count_before:]:
                if len(pkt) >= SEC_STATUS_MIN_SIZE and pkt[:2] == SEC_MAGIC:
                    pt = open_mqtt_status(TEST_TOKEN, "opslet/agent-mqtt-enc/status", pkt)
                    if pt is not None and json.loads(pt.decode("utf-8")).get("online") is False:
                        offline_pkt = pkt
                        break
            if offline_pkt is not None:
                break
            await asyncio.sleep(0.2)
        assert offline_pkt is not None, "expected encrypted graceful offline status"
        assert offline_pkt[4:SEC_HDR_SIZE] != online_pkt[4:SEC_HDR_SIZE], "salt must be fresh"

        # 4) Abrupt SIGKILL triggers Mosquitto's encrypted LWT (online=false)
        lwt_cname, _, _ = _spawn_agent(
            compose_harness,
            spawned,
            "agent-mqtt-lwt-enc",
            binaries.full,
            [
                "--mqtt", "mqtt://mosquitto:1883",
                "--mqtt-user", MQTT_USER,
                "--mqtt-pass", MQTT_PASS,
                "--mqtt-prefix", "opslet",
                "--token", TEST_TOKEN,
                "--id", "agent-mqtt-lwt-enc",
                "--root-dir", "/workspace/jail",
                "--encrypt",
            ],
        )
        await hub.wait_for_node("agent-mqtt-lwt-enc", timeout=20.0)
        lwt_before = len(sniffed_ctrl)
        subprocess.run(["docker", "kill", "-s", "SIGKILL", lwt_cname], check=True, capture_output=True)
        deadline = asyncio.get_running_loop().time() + 10.0
        lwt_pkt: bytes | None = None
        while asyncio.get_running_loop().time() < deadline:
            for topic, pkt in sniffed_ctrl[lwt_before:]:
                if topic == "opslet/agent-mqtt-lwt-enc/status" and len(pkt) >= SEC_STATUS_MIN_SIZE:
                    pt = open_mqtt_status(TEST_TOKEN, topic, pkt)
                    if pt is not None and json.loads(pt.decode("utf-8")).get("online") is False:
                        lwt_pkt = pkt
                        break
            if lwt_pkt is not None:
                break
            await asyncio.sleep(0.2)
        assert lwt_pkt is not None, "expected Mosquitto to publish encrypted LWT on SIGKILL"
        assert b"online" not in lwt_pkt
    finally:
        try:
            sniffer.loop_stop()
            sniffer.disconnect()
        except Exception:
            pass
        await bridge.stop()
        await hub.close()
        _cleanup_containers(spawned)


async def test_encrypt_config_file_env_and_cli_validation(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify encrypt=true config files, OPSLET_ENCRYPT env precedence, and strict CLI rejection."""
    compose_harness.up(["direct"], services=["agent-direct"])
    cfg_dir = compose_harness.local_dir / "enc_cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    # 1. opslet started with JSON config encrypt:true + OPSLET_ENCRYPT=false override -> plaintext
    #    then restarted with kv config encrypt=true -> encrypted
    agent_cfg = cfg_dir / "agent_enc.conf"
    agent_cfg.write_text(
        f"listen=http://0.0.0.0:8380\n"
        f"token={TEST_TOKEN}\n"
        f"node_id=agent-cfg-enc\n"
        f"root_dir=/workspace/jail\n"
        f"encrypt=true\n",
        encoding="utf-8",
    )

    spawned: list[str] = []
    try:
        _, host, port = _spawn_agent(
            compose_harness,
            spawned,
            "agent-cfg-enc",
            binaries.full,
            ["-c", "/cfg/agent_enc.conf"],
            extra_volumes=[f"{cfg_dir}:/cfg:ro"],
            expose_port=8380,
        )
        await wait_tcp(host, port)
        url = f"http://{host}:{port}"

        # opsctl via JSON config file (encrypt: true) succeeds
        ctl_json = cfg_dir / "opsctl_enc.json"
        ctl_json.write_text(
            json.dumps({"host": url, "token": TEST_TOKEN, "proto": "http", "encrypt": True}),
            encoding="utf-8",
        )
        r_ok = run_opsctl(binaries.opsctl, ["-c", str(ctl_json), "ping"])
        assert r_ok.returncode == 0, r_ok.stderr.decode(errors="replace")

        # OPSLET_ENCRYPT=false overrides config encrypt:true -> rejected by encrypted agent (4001)
        r_env_off = run_opsctl(
            binaries.opsctl,
            ["-c", str(ctl_json), "ping"],
            env={"OPSLET_ENCRYPT": "false"},
        )
        assert r_env_off.returncode != 0
        assert "4001" in r_env_off.stderr.decode(errors="replace"), r_env_off.stderr

        # CLI --encrypt overrides OPSLET_ENCRYPT=false -> succeeds
        r_cli_on = run_opsctl(
            binaries.opsctl,
            ["-c", str(ctl_json), "--encrypt", "ping"],
            env={"OPSLET_ENCRYPT": "false"},
        )
        assert r_cli_on.returncode == 0, r_cli_on.stderr.decode(errors="replace")

        # Strict CLI & env rejection on both opsctl and opslet
        for bad_args in (["--no-encrypt", "ping"], ["--encrypt=true", "ping"]):
            r_bad = run_opsctl(binaries.opsctl, ["-H", url, "-t", TEST_TOKEN, *bad_args])
            assert r_bad.returncode != 0, f"expected failure for {bad_args}, got 0"
            assert "4000" in r_bad.stderr.decode(errors="replace"), r_bad.stderr

        r_bad_env = run_opsctl(
            binaries.opsctl,
            ["-H", url, "-t", TEST_TOKEN, "ping"],
            env={"OPSLET_ENCRYPT": "maybe"},
        )
        assert r_bad_env.returncode != 0
        assert "4000" in r_bad_env.stderr.decode(errors="replace"), r_bad_env.stderr

        for bad_agent_cmd, bad_env in (
            (["--token", TEST_TOKEN, "--no-encrypt"], None),
            (["--token", TEST_TOKEN, "--encrypt=true"], None),
            (["--token", TEST_TOKEN], {"OPSLET_ENCRYPT": "invalid_bool"}),
        ):
            cmd = [
                "docker", "run", "--rm",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
            ]
            for k, v in (bad_env or {}).items():
                cmd.extend(["-e", f"{k}={v}"])
            cmd.extend([compose_harness.agent_image, "/usr/local/bin/opslet", *bad_agent_cmd])
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0)
            assert res.returncode == 2, (
                f"expected exit 2 for opslet {bad_agent_cmd} env={bad_env}, got {res.returncode}: {res.stderr!r}"
            )
    finally:
        _cleanup_containers(spawned)
