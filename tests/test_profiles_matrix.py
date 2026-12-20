"""Multi-profile build pruning matrix smoke tests inside ubuntu:24.04 containers."""

from __future__ import annotations

import asyncio
import os
import subprocess
import uuid
from pathlib import Path

import pytest

from opslet_sdk import ConsoleHub, DirectClient, MqttBridge
from opslet_sdk.adapters.asgi import create_asgi_app

from conftest import (
    BinarySet,
    ComposeHarness,
    MQTT_PASS,
    MQTT_USER,
    TEST_TOKEN,
    UvicornServerRunner,
    hash_file,
    resolve_agent_image,
    run_opsctl,
    wait_tcp,
    write_random_file,
)


def _run_oneshot(bin_path: Path, args: list[str], agent_image: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "docker", "run", "--rm",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
            agent_image,
            "/usr/local/bin/opslet",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )


def _assert_pruned_transport_rejected(
    bin_path: Path,
    transport_args: list[str],
    agent_image: str,
    *,
    expected_substr: str | None = None,
) -> None:
    res = _run_oneshot(
        bin_path,
        ["--token", TEST_TOKEN, *transport_args],
        agent_image,
    )
    assert res.returncode != 0, (
        f"Expected pruned/invalid transport args {transport_args!r} to fail for {bin_path}, "
        f"but got rc=0 (stdout={res.stdout!r}, stderr={res.stderr!r})"
    )
    if expected_substr is not None:
        assert expected_substr in res.stderr, (
            f"Expected {expected_substr!r} in stderr for {bin_path} {transport_args!r}, "
            f"got stderr={res.stderr!r}"
        )


def _start_agent_container(
    compose_harness: ComposeHarness,
    spawned: list[str],
    alias: str,
    bin_path: Path,
    cmd_args: list[str],
    *,
    expose_port: int | None = None,
    add_host_gateway: bool = False,
) -> tuple[str, int]:
    cname = f"{compose_harness.project}-{alias}-{uuid.uuid4().hex[:6]}"
    docker_cmd = [
        "docker", "run", "-d", "--name", cname,
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", compose_harness.edge_network_name,
        "--network-alias", alias,
        "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
    ]
    if add_host_gateway:
        docker_cmd.extend(["--add-host", "host.docker.internal:host-gateway"])
    if expose_port is not None and not compose_harness.self_cid:
        docker_cmd.extend(["-p", f"127.0.0.1::{expose_port}"])
    docker_cmd.extend([compose_harness.agent_image, "/usr/local/bin/opslet", *cmd_args])
    subprocess.run(docker_cmd, check=True, capture_output=True, text=True)
    spawned.append(cname)
    if expose_port is None:
        return alias, 0
    if compose_harness.self_cid:
        return alias, expose_port
    port_out = subprocess.check_output(
        ["docker", "port", cname, str(expose_port)],
        text=True,
    ).strip().splitlines()[-1]
    _, mapped = port_out.rsplit(":", 1)
    return "127.0.0.1", int(mapped)


def test_profiles_version_and_pruned_transport_rejection(binaries: BinarySet) -> None:
    agent_image = resolve_agent_image()
    # 1. All 5 profile binaries run -V cleanly inside ubuntu:24.04
    ver_outputs: dict[Path, str] = {}
    for path in (
        binaries.direct,
        binaries.edge_http,
        binaries.edge_ws,
        binaries.iot_mqtt,
        binaries.full,
    ):
        ver = _run_oneshot(path, ["-V"], agent_image)
        assert ver.returncode == 0, f"{path} -V failed: {ver.stderr}"
        ver_outputs[path] = ver.stdout

    full_ver_out = ver_outputs[binaries.full]
    assert "tls=OPENSSL" in full_ver_out or "tls=MBEDTLS" in full_ver_out, (
        f"full profile -V missing external TLS backend (OPENSSL or MBEDTLS):\n{full_ver_out}"
    )
    for expected_cap in (
        "mtls=1",
        "http_srv=1",
        "ws_srv=1",
        "http_cli=1",
        "ws_cli=1",
        "mqtt=1",
        "cors=1",
        "exec=1",
        "file_xfer=1",
    ):
        assert expected_cap in full_ver_out, (
            f"full profile -V missing '{expected_cap}':\n{full_ver_out}"
        )

    assert "cors=1" in ver_outputs[binaries.direct], (
        f"direct profile -V expected cors=1:\n{ver_outputs[binaries.direct]}"
    )
    for pruned_path in (binaries.edge_http, binaries.edge_ws, binaries.iot_mqtt):
        assert "cors=0" in ver_outputs[pruned_path], (
            f"{pruned_path} -V expected cors=0 when http_srv=0:\n{ver_outputs[pruned_path]}"
        )

    cli_ver = run_opsctl(binaries.opsctl, ["-V"])
    assert cli_ver.returncode == 0, cli_ver.stderr.decode(errors="replace")

    # 2. Verify pruned transports and removed --mode fail at startup
    _assert_pruned_transport_rejected(binaries.full, ["--mode", "http+ws", "--listen", "http://0.0.0.0:8380"], agent_image)

    _assert_pruned_transport_rejected(binaries.direct, ["--mqtt", "mqtt://127.0.0.1:1883"], agent_image)
    _assert_pruned_transport_rejected(binaries.direct, ["--console", "http://127.0.0.1:8080"], agent_image)
    _assert_pruned_transport_rejected(binaries.direct, ["--console", "ws://127.0.0.1:8080/v1/agent/ws"], agent_image)

    _assert_pruned_transport_rejected(binaries.edge_http, [], agent_image, expected_substr="--console")
    _assert_pruned_transport_rejected(binaries.edge_http, ["--listen", "http://0.0.0.0:8380"], agent_image)
    _assert_pruned_transport_rejected(binaries.edge_http, ["--listen", "ws://0.0.0.0:8380"], agent_image)
    _assert_pruned_transport_rejected(binaries.edge_http, ["--console", "ws://127.0.0.1:8080/v1/agent/ws"], agent_image)
    _assert_pruned_transport_rejected(binaries.edge_http, ["--mqtt", "mqtt://127.0.0.1:1883"], agent_image)

    _assert_pruned_transport_rejected(binaries.edge_ws, [], agent_image, expected_substr="--console")
    _assert_pruned_transport_rejected(binaries.edge_ws, ["--listen", "http://0.0.0.0:8380"], agent_image)
    _assert_pruned_transport_rejected(binaries.edge_ws, ["--listen", "ws://0.0.0.0:8380"], agent_image)
    _assert_pruned_transport_rejected(binaries.edge_ws, ["--console", "http://127.0.0.1:8080"], agent_image)
    _assert_pruned_transport_rejected(binaries.edge_ws, ["--mqtt", "mqtt://127.0.0.1:1883"], agent_image)

    _assert_pruned_transport_rejected(binaries.iot_mqtt, [], agent_image, expected_substr="--mqtt")
    _assert_pruned_transport_rejected(binaries.iot_mqtt, ["--listen", "http://0.0.0.0:8380"], agent_image)
    _assert_pruned_transport_rejected(binaries.iot_mqtt, ["--listen", "ws://0.0.0.0:8380"], agent_image)
    _assert_pruned_transport_rejected(binaries.iot_mqtt, ["--console", "http://127.0.0.1:8080"], agent_image)
    _assert_pruned_transport_rejected(binaries.iot_mqtt, ["--console", "ws://127.0.0.1:8080/v1/agent/ws"], agent_image)


async def test_profiles_runtime_smoke_matrix(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    # Bring up nginx + mosquitto infrastructure so all profile modes can smoke-test against real endpoints
    compose_harness.up(["nginx", "mqtt"], services=["agent-backend", "mosquitto"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    await wait_tcp(mq_host, mq_port)

    hub = ConsoleHub(token=TEST_TOKEN, poll_interval_ms=2000, long_poll_ms=3000)
    app = create_asgi_app(hub)
    bridge = MqttBridge(
        hub,
        f"mqtt://{mq_host}:{mq_port}",
        prefix="matrix",
        username=MQTT_USER,
        password=MQTT_PASS,
    )

    spawned: list[str] = []
    try:
        await bridge.start()
        async with UvicornServerRunner(app) as srv:
            hub_upstream = compose_harness.hub_upstream_for_nginx(srv.port)
            compose_harness.render_nginx_conf(hub_upstream=hub_upstream)
            compose_harness.up(["nginx"], services=["nginx"])
            ng_host, ng_port = compose_harness.service_endpoint("nginx", 8080)
            await wait_tcp(ng_host, ng_port)

            # 1. PROFILE=direct
            td_host, td_port = _start_agent_container(
                compose_harness,
                spawned,
                "matrix-direct",
                binaries.direct,
                ["--listen", "http://0.0.0.0:8380", "--token", TEST_TOKEN, "--id", "matrix-direct"],
                expose_port=8380,
            )
            await wait_tcp(td_host, td_port)
            async with DirectClient(f"http://{td_host}:{td_port}", TEST_TOKEN) as client:
                res = await client.exec("echo matrix_direct_ok")
                assert res.exit_code == 0 and "matrix_direct_ok" in res.stdout

            # 2. PROFILE=edge-http (via nginx:8080 -> ConsoleHub)
            _start_agent_container(
                compose_harness,
                spawned,
                "matrix-edge-http",
                binaries.edge_http,
                ["--console", "http://nginx:8080", "--poll-sec", "2", "--token", TEST_TOKEN, "--id", "matrix-edge-http"],
            )
            n_eh = await hub.wait_for_node("matrix-edge-http", timeout=15.0)
            assert "matrix_edge_http_ok" in (await n_eh.exec("echo matrix_edge_http_ok")).stdout

            # 3. PROFILE=edge-ws (via nginx:8080 -> ConsoleHub)
            _start_agent_container(
                compose_harness,
                spawned,
                "matrix-edge-ws",
                binaries.edge_ws,
                ["--console", "ws://nginx:8080/v1/agent/ws", "--token", TEST_TOKEN, "--id", "matrix-edge-ws"],
            )
            n_ew = await hub.wait_for_node("matrix-edge-ws", timeout=15.0)
            assert "matrix_edge_ws_ok" in (await n_ew.exec("echo matrix_edge_ws_ok")).stdout

            # 4. PROFILE=iot-mqtt (via mosquitto:1883 -> MqttBridge -> ConsoleHub)
            _start_agent_container(
                compose_harness,
                spawned,
                "matrix-iot-mqtt",
                binaries.iot_mqtt,
                [
                    "--mqtt", "mqtt://mosquitto:1883",
                    "--mqtt-user", MQTT_USER,
                    "--mqtt-pass", MQTT_PASS,
                    "--mqtt-prefix", "matrix",
                    "--token", TEST_TOKEN,
                    "--id", "matrix-iot-mqtt",
                ],
            )
            n_mq = await hub.wait_for_node("matrix-iot-mqtt", timeout=15.0)
            assert "matrix_iot_mqtt_ok" in (await n_mq.exec("echo matrix_iot_mqtt_ok")).stdout
    finally:
        for cname in spawned:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        await bridge.stop()
        await hub.close()


async def test_multi_transport_coexistence(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify a single opslet agent serves --listen, --console, and --mqtt simultaneously."""
    compose_harness.up(["mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    await wait_tcp(mq_host, mq_port)

    hub_ws = ConsoleHub(token=TEST_TOKEN, poll_interval_ms=2000, long_poll_ms=3000)
    app_ws = create_asgi_app(hub_ws)
    hub_mqtt = ConsoleHub(token=TEST_TOKEN)
    bridge = MqttBridge(
        hub_mqtt,
        f"mqtt://{mq_host}:{mq_port}",
        prefix="coexist",
        username=MQTT_USER,
        password=MQTT_PASS,
    )

    spawned: list[str] = []
    try:
        await bridge.start()
        async with UvicornServerRunner(app_ws) as srv:
            hub_target = compose_harness.host_target("hub", srv.port)
            td_host, td_port = _start_agent_container(
                compose_harness,
                spawned,
                "agent-coexist",
                binaries.full,
                [
                    "--listen", "http://0.0.0.0:8380",
                    "--console", f"ws://{hub_target}/v1/agent/ws",
                    "--mqtt", "mqtt://mosquitto:1883",
                    "--mqtt-user", MQTT_USER,
                    "--mqtt-pass", MQTT_PASS,
                    "--mqtt-prefix", "coexist",
                    "--token", TEST_TOKEN,
                    "--id", "agent-coexist",
                    "--max-xfers", "4",
                ],
                expose_port=8380,
                add_host_gateway=True,
            )
            await wait_tcp(td_host, td_port)
            node_ws = await hub_ws.wait_for_node("agent-coexist", timeout=15.0)
            node_mqtt = await hub_mqtt.wait_for_node("agent-coexist", timeout=15.0)

            expected_caps = {"http_srv", "ws_srv", "ws_cli", "mqtt"}
            async with DirectClient(f"http://{td_host}:{td_port}", TEST_TOKEN) as direct:
                info_dir, info_ws, info_mq = await asyncio.gather(
                    direct.info(),
                    node_ws.info(),
                    node_mqtt.info(),
                )
                for info in (info_dir, info_ws, info_mq):
                    assert info["node_id"] == "agent-coexist"
                    assert expected_caps.issubset(set(info["caps"]))

                res_dir, res_ws, res_mq = await asyncio.gather(
                    direct.exec("echo coexist_direct_ok"),
                    node_ws.exec("echo coexist_ws_ok"),
                    node_mqtt.exec("echo coexist_mqtt_ok"),
                )
                assert res_dir.exit_code == 0 and "coexist_direct_ok" in res_dir.stdout
                assert res_ws.exit_code == 0 and "coexist_ws_ok" in res_ws.stdout
                assert res_mq.exit_code == 0 and "coexist_mqtt_ok" in res_mq.stdout

                # Concurrent file transfers across all 3 transports with SHA-256 verification
                xfer_size = 512 * 1024 + 55
                src_d = compose_harness.local_dir / "coexist_d.bin"
                src_w = compose_harness.local_dir / "coexist_w.bin"
                src_m = compose_harness.local_dir / "coexist_m.bin"
                sha_d = write_random_file(src_d, xfer_size)
                sha_w = write_random_file(src_w, xfer_size)
                sha_m = write_random_file(src_m, xfer_size)
                await asyncio.gather(
                    direct.put_file(src_d, "/tmp/coexist_d.bin"),
                    node_ws.put_file(src_w, "/tmp/coexist_w.bin"),
                    node_mqtt.put_file(src_m, "/tmp/coexist_m.bin"),
                )
                dst_d = compose_harness.local_dir / "coexist_d_out.bin"
                dst_w = compose_harness.local_dir / "coexist_w_out.bin"
                dst_m = compose_harness.local_dir / "coexist_m_out.bin"
                await asyncio.gather(
                    direct.get_file("/tmp/coexist_d.bin", dst_d),
                    node_ws.get_file("/tmp/coexist_w.bin", dst_w),
                    node_mqtt.get_file("/tmp/coexist_m.bin", dst_m),
                )
                assert hash_file(dst_d) == (xfer_size, sha_d)
                assert hash_file(dst_w) == (xfer_size, sha_w)
                assert hash_file(dst_m) == (xfer_size, sha_m)

                # Single-link fault isolation: restart mosquitto while direct stream & WS remain active
                direct_task = await direct.spawn(
                    "sh -c 'i=1; while [ $i -le 60 ]; do echo d-$i; i=$((i+1)); sleep 0.08; done'",
                    stdin_eof=True,
                )
                await asyncio.sleep(0.4)
                compose_harness.restart("mosquitto")
                ws_during = await node_ws.exec("echo ws_alive_during_mqtt_restart")
                assert ws_during.exit_code == 0 and "ws_alive_during_mqtt_restart" in ws_during.stdout
                stream_res = await direct_task.wait(timeout=20.0)
                assert stream_res.exit_code == 0 and "d-60" in stream_res.stdout

                # MQTT link recovers cleanly afterward
                await wait_tcp(mq_host, mq_port)
                deadline = asyncio.get_running_loop().time() + 30.0
                recovered = False
                while asyncio.get_running_loop().time() < deadline:
                    try:
                        n_mq_after = await hub_mqtt.wait_for_node("agent-coexist", timeout=2.0)
                        r_after = await asyncio.wait_for(n_mq_after.exec("echo mqtt_recovered"), timeout=8.0)
                        if r_after.exit_code == 0 and "mqtt_recovered" in r_after.stdout:
                            recovered = True
                            break
                    except Exception:
                        await asyncio.sleep(0.5)
                assert recovered, "agent-coexist MQTT link did not recover after mosquitto restart"
    finally:
        for cname in spawned:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        await bridge.stop()
        await hub_ws.close()
        await hub_mqtt.close()
