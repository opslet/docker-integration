"""Integration tests for Nginx HTTPS/WSS forward proxy and isolated-network reverse console."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import uuid

import httpx
import pytest
import websockets

from opslet_sdk import ConsoleHub, DirectClient, ErrorCode, OpsletError
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.sec import build_http_req_headers, sha256_hex, wall_ms

from conftest import (
    BinarySet,
    ComposeHarness,
    TEST_TOKEN,
    UvicornServerRunner,
    hash_file,
    make_ssl_context,
    run_opsctl,
    wait_tcp,
    write_random_file,
)


async def test_nginx_forward_https_and_wss_proxy(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose_harness.render_nginx_conf(
        hub_upstream="127.0.0.1:9",
        agent_backend_upstream="agent-backend:8380",
    )
    compose_harness.up(["nginx"])
    host, port = compose_harness.service_endpoint("nginx", 8443)
    await wait_tcp(host, port)

    https_url = f"https://{host}:{port}"
    pki = compose_harness.pki

    big_size = 5 * 1024 * 1024 + 777
    big_src = compose_harness.local_dir / "nginx_fwd_src.bin"
    expected_sha = write_random_file(big_src, big_size)

    for proto in ("http", "ws"):
        common = [
            "-H", https_url,
            "-t", TEST_TOKEN,
            "--proto", proto,
            "--tls-ca", str(pki.ca_crt),
        ]
        ping_res = run_opsctl(binaries.opsctl, [*common, "ping"])
        assert ping_res.returncode == 0, ping_res.stderr.decode(errors="replace")

        exec_res = run_opsctl(binaries.opsctl, [*common, "exec", "--", "echo", f"nginx_fwd_{proto}_ok"])
        assert exec_res.returncode == 0, exec_res.stderr.decode(errors="replace")
        assert f"nginx_fwd_{proto}_ok" in exec_res.stdout.decode()

        remote_path = f"/workspace/jail/nginx_fwd_{proto}.bin"
        put_res = run_opsctl(binaries.opsctl, [*common, "put", str(big_src), remote_path], timeout=60.0)
        assert put_res.returncode == 0, put_res.stderr.decode(errors="replace")
        assert hash_file(compose_harness.jail_dir / f"nginx_fwd_{proto}.bin") == (big_size, expected_sha)

        dst = compose_harness.local_dir / f"nginx_fwd_back_{proto}.bin"
        get_res = run_opsctl(binaries.opsctl, [*common, "get", remote_path, str(dst)], timeout=60.0)
        assert get_res.returncode == 0, get_res.stderr.decode(errors="replace")
        assert hash_file(dst) == (big_size, expected_sha)

    # Verify DirectClient through Nginx HTTPS/WSS proxy with self-signed CA via SSL_CERT_FILE
    monkeypatch.setenv("SSL_CERT_FILE", str(pki.ca_crt))
    for proto in ("http", "ws"):
        async with DirectClient(https_url, TEST_TOKEN, transport=proto, timeout=60.0) as client:  # type: ignore[arg-type]
            assert client.active_transport == proto
            info = await client.info()
            assert info["node_id"] == "agent-backend"

            exec_res = await client.exec(f"echo direct_nginx_{proto}_ok")
            assert exec_res.exit_code == 0
            assert f"direct_nginx_{proto}_ok" in exec_res.stdout

            remote_path = f"/workspace/jail/direct_nginx_fwd_{proto}.bin"
            put_res = await client.put_file(big_src, remote_path)
            assert put_res.size == big_size
            assert hash_file(compose_harness.jail_dir / f"direct_nginx_fwd_{proto}.bin") == (
                big_size,
                expected_sha,
            )

            dst = compose_harness.local_dir / f"direct_nginx_fwd_back_{proto}.bin"
            get_res = await client.get_file(remote_path, dst)
            assert get_res.size == big_size
            assert hash_file(dst) == (big_size, expected_sha)


async def test_nginx_reverse_isolated_network_and_recovery(
    compose_harness: ComposeHarness,
) -> None:
    # Step 1: create Compose networks and agent-backend so edge_net exists for hub IP discovery
    compose_harness.up(["nginx"], services=["agent-backend"])

    hub = ConsoleHub(token=TEST_TOKEN, poll_interval_ms=2000, long_poll_ms=3000)
    app = create_asgi_app(hub)

    async with UvicornServerRunner(app) as srv:
        hub_upstream = compose_harness.hub_upstream_for_nginx(srv.port)
        compose_harness.render_nginx_conf(
            hub_upstream=hub_upstream,
            agent_backend_upstream="agent-backend:8380",
        )
        # Step 2: start nginx and isolated reverse agents (agent_internal has internal: true)
        compose_harness.up(["nginx", "nginx-rev"])
        ng_host, ng_port = compose_harness.service_endpoint("nginx", 8080)
        await wait_tcp(ng_host, ng_port)

        try:
            node_http = await hub.wait_for_node("agent-rev-http", timeout=15.0)
            node_ws = await hub.wait_for_node("agent-rev-ws", timeout=15.0)
            assert node_http.transport_type == "http"
            assert node_ws.transport_type == "ws"

            # Verify reverse HTTP long-poll survives idle cycles (> --poll-sec 2s)
            await asyncio.sleep(3.5)
            res_http = await node_http.exec("echo rev_http_nginx_ok")
            assert res_http.exit_code == 0
            assert "rev_http_nginx_ok" in res_http.stdout

            res_ws = await node_ws.exec("echo rev_ws_nginx_ok")
            assert res_ws.exit_code == 0
            assert "rev_ws_nginx_ok" in res_ws.stdout

            # 5MB bidirectional transfer over isolated reverse proxy
            big_size = 5 * 1024 * 1024 + 111
            big_src = compose_harness.local_dir / "nginx_rev_src.bin"
            expected_sha = write_random_file(big_src, big_size)

            for label, node in (("http", node_http), ("ws", node_ws)):
                remote = f"/workspace/jail/nginx_rev_{label}.bin"
                put_res = await node.put_file(big_src, remote)
                assert put_res.size == big_size
                assert hash_file(compose_harness.jail_dir / f"nginx_rev_{label}.bin") == (
                    big_size,
                    expected_sha,
                )

                dst = compose_harness.local_dir / f"nginx_rev_back_{label}.bin"
                get_res = await node.get_file(remote, dst)
                assert get_res.size == big_size
                assert hash_file(dst) == (big_size, expected_sha)

            # Network disconnect -> reconnect recovery for both reverse WS and reverse HTTP
            compose_harness.disconnect_from_internal("agent-rev-ws")
            await asyncio.sleep(1.0)
            compose_harness.connect_to_internal("agent-rev-ws")
            node_ws_again = await hub.wait_for_node("agent-rev-ws", timeout=15.0)
            re_ws = await node_ws_again.exec("echo reconnected_ws_ok")
            assert re_ws.exit_code == 0
            assert "reconnected_ws_ok" in re_ws.stdout

            compose_harness.disconnect_from_internal("agent-rev-http")
            await asyncio.sleep(1.0)
            compose_harness.connect_to_internal("agent-rev-http")
            node_http_again = await hub.wait_for_node("agent-rev-http", timeout=15.0)
            re_http = await node_http_again.exec("echo reconnected_http_ok")
            assert re_http.exit_code == 0
            assert "reconnected_http_ok" in re_http.stdout

            # Nginx restart recovery for both reverse agents
            compose_harness.restart("nginx")
            await wait_tcp(ng_host, ng_port)
            node_http_2 = await hub.wait_for_node("agent-rev-http", timeout=15.0)
            node_ws_2 = await hub.wait_for_node("agent-rev-ws", timeout=15.0)
            assert "nginx_restart_http_ok" in (await node_http_2.exec("echo nginx_restart_http_ok")).stdout
            assert "nginx_restart_ws_ok" in (await node_ws_2.exec("echo nginx_restart_ws_ok")).stdout
        finally:
            await hub.close()


async def test_nginx_forward_ak_sk_negative(
    compose_harness: ComposeHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify AK/SK negative checks (Bearer, tamper, replay, wrong SK, WS text) through Nginx HTTPS/WSS."""
    compose_harness.render_nginx_conf(
        hub_upstream="127.0.0.1:9",
        agent_backend_upstream="agent-backend:8380",
    )
    compose_harness.up(["nginx"])
    host, port = compose_harness.service_endpoint("nginx", 8443)
    await wait_tcp(host, port)

    https_url = f"https://{host}:{port}"
    wss_url = f"wss://{host}:{port}/v1/ws?token={TEST_TOKEN}"
    ssl_ctx = make_ssl_context(compose_harness.pki.ca_crt)

    ping_body = json.dumps(
        {"v": 1, "id": "ng-neg-1", "type": "req", "op": "sys.ping", "ts": wall_ms(), "data": {}}
    ).encode("utf-8")

    async with httpx.AsyncClient(base_url=https_url, verify=ssl_ctx, timeout=10.0) as http_cli:
        # 1. Legacy Bearer token rejected through Nginx
        bearer_resp = await http_cli.post(
            "/v1/rpc",
            content=ping_body,
            headers={
                "Authorization": f"Bearer {TEST_TOKEN}",
                "Content-Type": "application/json",
            },
        )
        assert bearer_resp.status_code == 401
        assert "x-opslet-sig" not in bearer_resp.headers

        # 2. Tampered body rejected through Nginx
        tamper_hdrs, _ = build_http_req_headers(
            TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(ping_body), wall_ms()
        )
        tamper_hdrs["Content-Type"] = "application/json"
        tamper_resp = await http_cli.post(
            "/v1/rpc",
            content=ping_body.replace(b"ng-neg-1", b"ng-neg-x"),
            headers=tamper_hdrs,
        )
        assert tamper_resp.status_code == 401

        # 3. Signed request succeeds once and replay fails with 401 through Nginx
        ok_hdrs, _ = build_http_req_headers(
            TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(ping_body), wall_ms()
        )
        ok_hdrs["Content-Type"] = "application/json"
        first = await http_cli.post("/v1/rpc", content=ping_body, headers=ok_hdrs)
        assert first.status_code == 200
        assert first.headers.get("x-opslet-sig", "").startswith("OPSLET-HMAC-SHA256 ")

        replay = await http_cli.post("/v1/rpc", content=ping_body, headers=ok_hdrs)
        assert replay.status_code == 401

    # 4. Wrong SK rejected over HTTPS and WSS via DirectClient
    monkeypatch.setenv("SSL_CERT_FILE", str(compose_harness.pki.ca_crt))
    async with DirectClient(https_url, "wrong-nginx-sk", transport="http") as bad_http:
        with pytest.raises(OpsletError) as exc_http:
            await bad_http.ping()
        assert exc_http.value.code == ErrorCode.UNAUTHORIZED

    with pytest.raises(OpsletError) as exc_ws:
        async with DirectClient(https_url, "wrong-nginx-sk", transport="ws"):
            pass
    assert exc_ws.value.code == ErrorCode.UNAUTHORIZED

    # 5. Plaintext WS text frame over WSS rejected with close code 4401
    async with websockets.connect(wss_url, ssl=ssl_ctx, open_timeout=5.0) as ws:
        await ws.send(ping_body.decode("utf-8"))
        with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_closed:
            await asyncio.wait_for(ws.recv(), timeout=5.0)
        rcvd = getattr(exc_closed.value, "rcvd", None)
        code = getattr(rcvd, "code", None) if rcvd is not None else getattr(exc_closed.value, "code", None)
        assert code == 4401


async def test_nginx_reverse_mtls_negative(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify nginx:8444 (ssl_verify_client on) rejects reverse agents with missing or untrusted client certs."""
    compose_harness.up(["nginx"], services=["agent-backend"])
    hub = ConsoleHub(token=TEST_TOKEN, poll_interval_ms=2000, long_poll_ms=3000)
    app = create_asgi_app(hub)
    spawned: list[str] = []

    async with UvicornServerRunner(app) as srv:
        hub_upstream = compose_harness.hub_upstream_for_nginx(srv.port)
        compose_harness.render_nginx_conf(
            hub_upstream=hub_upstream,
            agent_backend_upstream="agent-backend:8380",
        )
        compose_harness.up(["nginx"], services=["nginx"])
        ng_host, ng_port = compose_harness.service_endpoint("nginx", 8080)
        await wait_tcp(ng_host, ng_port)

        def _spawn_rev(node_id: str, url: str, extra_tls: list[str]) -> None:
            cname = f"{compose_harness.project}-{node_id}-{uuid.uuid4().hex[:6]}"
            subprocess.run(
                [
                    "docker", "run", "-d", "--name", cname,
                    "--user", f"{os.getuid()}:{os.getgid()}",
                    "--network", compose_harness.internal_network_name,
                    "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
                    "-v", f"{compose_harness.certs_dir}:/certs:ro",
                    compose_harness.agent_image,
                    "/usr/local/bin/opslet",
                    "--console", url,
                    "--poll-sec", "1",
                    "--token", TEST_TOKEN,
                    "--id", node_id,
                    *extra_tls,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            spawned.append(cname)

        try:
            # Valid mTLS agent proves nginx:8444 + hub path is healthy
            _spawn_rev(
                "rev-mtls-ok",
                "wss://nginx:8444/v1/agent/ws",
                ["--tls-client-ca", "/certs/ca.crt", "--tls-client-cert", "/certs/client.crt", "--tls-client-key", "/certs/client.key"],
            )
            # Negative agents: missing client cert / untrusted client cert on both HTTP & WS
            _spawn_rev("rev-http-nocert", "https://nginx:8444", ["--tls-client-ca", "/certs/ca.crt"])
            _spawn_rev("rev-ws-nocert", "wss://nginx:8444/v1/agent/ws", ["--tls-client-ca", "/certs/ca.crt"])
            _spawn_rev(
                "rev-http-badcert",
                "https://nginx:8444",
                ["--tls-client-ca", "/certs/ca.crt", "--tls-client-cert", "/certs/untrusted-client.crt", "--tls-client-key", "/certs/untrusted-client.key"],
            )
            _spawn_rev(
                "rev-ws-badcert",
                "wss://nginx:8444/v1/agent/ws",
                ["--tls-client-ca", "/certs/ca.crt", "--tls-client-cert", "/certs/untrusted-client.crt", "--tls-client-key", "/certs/untrusted-client.key"],
            )

            ok_node = await hub.wait_for_node("rev-mtls-ok", timeout=15.0)
            assert "rev_mtls_ok" in (await ok_node.exec("echo rev_mtls_ok")).stdout
            await asyncio.sleep(2.5)
            online_ids = {n.node_id for n in hub.list_nodes()}
            for bad_id in ("rev-http-nocert", "rev-ws-nocert", "rev-http-badcert", "rev-ws-badcert"):
                assert bad_id not in online_ids, f"unexpectedly registered without valid mTLS cert: {bad_id}"
        finally:
            for cname in spawned:
                subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
            await hub.close()
