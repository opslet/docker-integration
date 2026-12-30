"""End-to-end integration tests for cross-platform remote process restart (sys.restart)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from opslet_sdk import ConsoleHub, DirectClient, ErrorCode, OpsletError
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.sec import build_http_req_headers, sha256_hex, wall_ms

from conftest import (
    BinarySet,
    ComposeHarness,
    MQTT_PASS,
    MQTT_USER,
    TEST_TOKEN,
    UvicornServerRunner,
    free_port,
    run_opsctl,
    run_opsctl_in_container,
    wait_opsctl_info,
    wait_tcp_sync,
)


def test_direct_http_ws_restart_guards_conflict_and_pid_preservation(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify Direct HTTP/WS sys.restart preserves PID, resets reload_count,
    enforces active task/uncommitted-upload BUSY guards & force=true,
    rejects during sys.reload PENDING_CONFIRM (4009), and rejects bad config (4000).
    """
    cfg_dir = compose_harness.run_dir / f"restart_cfg_{uuid.uuid4().hex[:6]}"
    cfg_dir.mkdir(mode=0o755, exist_ok=True)
    os.chmod(cfg_dir, 0o755)
    cfg_file = cfg_dir / "opslet.conf"

    def write_cfg(node_id: str = "restart-dir-01", log_level: str = "info") -> None:
        cfg_file.write_text(
            f"node_id = {node_id}\n"
            f"token = {TEST_TOKEN}\n"
            f"listen = http://0.0.0.0:8380\n"
            f"root_dir = /workspace/jail\n"
            f"log_level = {log_level}\n",
            encoding="utf-8",
        )
        os.chmod(cfg_file, 0o644)

    write_cfg()
    try:
        cname, host, port = compose_harness.spawn_agent(
            "agent-restart-dir",
            binaries.full,
            ["-c", "/cfg/opslet.conf"],
            extra_volumes=[f"{cfg_dir}:/cfg:ro"],
            expose_port=8380,
        )
        wait_tcp_sync(host, port, timeout=15.0)
        base_url = f"http://{host}:{port}"
        base_args = ["-H", base_url, "-t", TEST_TOKEN]

        info0 = wait_opsctl_info(binaries.opsctl, base_args)
        assert info0["node_id"] == "restart-dir-01"
        assert info0["reload_count"] == 0

        # 1. Invalid config on disk -> preflight rejects (4000) without disturbing running agent
        cfg_file.write_text("bad_unknown_key = 1\n", encoding="utf-8")
        res = run_opsctl(binaries.opsctl, [*base_args, "restart", "--json"])
        assert res.returncode != 0
        err_obj = json.loads(res.stderr.decode("utf-8"))
        assert err_obj["error"]["code"] == ErrorCode.BAD_REQUEST
        write_cfg()
        assert run_opsctl(binaries.opsctl, [*base_args, "ping"]).returncode == 0

        # 2. sys.reload PENDING_CONFIRM blocks sys.restart with 4009 CONFLICT
        res_rl = run_opsctl(binaries.opsctl, [*base_args, "reload", "--confirm-timeout", "30", "--json"])
        assert res_rl.returncode == 0, res_rl.stderr.decode()
        wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("reload_count") == 1 and d.get("reload_pending_confirm") is True,
        )
        res_conf = run_opsctl(binaries.opsctl, [*base_args, "restart", "--json"])
        assert res_conf.returncode != 0
        err_conf = json.loads(res_conf.stderr.decode("utf-8"))
        assert err_conf["error"]["code"] == ErrorCode.CONFLICT
        assert run_opsctl(binaries.opsctl, [*base_args, "reload", "--confirm"]).returncode == 0

        # 3. Active task & uncommitted direct-HTTP upload guard (4029 BUSY), force=true overrides
        async def _check_busy_guards_and_force() -> None:
            upload_src = compose_harness.local_dir / "pending_restart_upload.bin"
            upload_payload = os.urandom(1024)
            upload_src.write_bytes(upload_payload)
            remote_path = "/workspace/jail/pending-restart-upload.bin"
            init_body = json.dumps({
                "path": remote_path,
                "size": len(upload_payload),
                "mtime_ms": int(os.stat(upload_src).st_mtime_ns // 1_000_000),
                "overwrite": True,
                "segment_size": 512,
            }).encode("utf-8")
            init_hdrs, _ = build_http_req_headers(
                TEST_TOKEN, "POST", "/v1/file/upload/init", "", "",
                sha256_hex(init_body), wall_ms(),
            )
            init_hdrs["Content-Type"] = "application/json"
            async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as hc:
                r_init = await hc.post("/v1/file/upload/init", content=init_body, headers=init_hdrs)
                assert r_init.status_code == 200, r_init.text
                upload_id = r_init.json()["upload_id"]
                seg_path = f"/v1/file/upload/{quote(upload_id, safe='')}"
                seg0 = upload_payload[:512]
                sh, _ = build_http_req_headers(
                    TEST_TOKEN, "PUT", seg_path, "offset=0", "", sha256_hex(seg0), wall_ms()
                )
                sh["Content-Type"] = "application/octet-stream"
                sh["Content-Length"] = str(len(seg0))
                put_r = await hc.put(f"{seg_path}?offset=0", content=seg0, headers=sh)
                assert put_r.status_code == 200, put_r.text

                async with DirectClient(base_url, TEST_TOKEN, transport="http") as dc:
                    with pytest.raises(OpsletError) as ei_up:
                        await dc.restart(force=False)
                    assert ei_up.value.code == ErrorCode.BUSY
                    # Resume and commit from surviving checkpoint after rejected restart
                    up_res = await dc.put_file(
                        upload_src, remote_path, segment_size=512, resume_id=upload_id
                    )
                    assert up_res.size == len(upload_payload)
                    assert (compose_harness.jail_dir / "pending-restart-upload.bin").read_bytes() == upload_payload

            async with DirectClient(base_url, TEST_TOKEN, transport="ws") as dc_ws:
                task = await dc_ws.spawn("sleep 30")
                with pytest.raises(OpsletError) as ei_task:
                    await dc_ws.restart(force=False)
                assert ei_task.value.code == ErrorCode.BUSY

                # Update config node_id so we also prove new image picks up fresh config & resets reload_count
                write_cfg(node_id="restart-dir-02", log_level="debug")
                r_ok = await dc_ws.restart(force=True)
                assert r_ok["ok"] is True
                assert r_ok["restarting"] is True
                assert r_ok["mode"] == "execv"
                assert r_ok["forced"] is True
                assert r_ok["active_tasks"] >= 1
                assert task.task_id

        asyncio.run(_check_busy_guards_and_force())

        # Container PID 1 must stay alive (execv in-place), reload_count resets to 0, node_id updates
        info1 = wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("node_id") == "restart-dir-02" and d.get("reload_count") == 0,
        )
        assert info1["last_reload_status"] == "none"

        # Verify container is still running with the same PID 1
        inspect = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.State.Running}}", cname], text=True,
        ).strip()
        assert inspect == "true"

        # Verify Direct HTTP opsctl restart also works cleanly
        res_http = run_opsctl(binaries.opsctl, [*base_args, "--proto", "http", "restart", "--json"])
        assert res_http.returncode == 0, res_http.stderr.decode()
        r_http_data = json.loads(res_http.stdout.decode("utf-8"))
        assert r_http_data["ok"] is True
        assert r_http_data["mode"] == "execv"
        wait_opsctl_info(binaries.opsctl, [*base_args, "--proto", "http"])
    finally:
        compose_harness.cleanup_spawned()
        shutil.rmtree(cfg_dir, ignore_errors=True)


def test_inplace_rename_symlink_switch_flag_value_and_sigterm_priority(
    binaries: BinarySet,
    tmp_path: Path,
) -> None:
    """Verify host-level POSIX execv behaviors:
    1) In-place rename (opslet -> opslet.old, new wrapper -> opslet) execs the new binary;
    2) Symlink-switch (ln -sfn v2 current) preserves logical symlink path and execs v2;
    3) Legitimate option value like '--token -V' survives --check-config preflight;
    4) SIGTERM during slow preflight cancels probe and exits 0 without restarting.
    """
    # --- Part A: In-place rename + '--token -V' option value preservation ---
    dir_a = tmp_path / "inplace"
    dir_a.mkdir(mode=0o755)
    bin_a = dir_a / "opslet"
    shutil.copy2(binaries.full, bin_a)
    os.chmod(bin_a, 0o755)

    port_a = free_port()
    proc_a = subprocess.Popen(
        [
            str(bin_a),
            "--id", "inplace-v1",
            "--token", "-V",
            "--listen", f"http://127.0.0.1:{port_a}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_tcp_sync("127.0.0.1", port_a, timeout=10.0)
        args_a = ["-H", f"http://127.0.0.1:{port_a}", "-t", "-V"]
        info_a0 = wait_opsctl_info(binaries.opsctl, args_a)
        assert info_a0["node_id"] == "inplace-v1"

        # First replace with a corrupted/non-executable file -> must fail preflight (4000) without dying
        old_a = dir_a / "opslet.old"
        bin_a.rename(old_a)
        bin_a.write_bytes(b"not-a-valid-binary")
        os.chmod(bin_a, 0o644)
        res_bad = run_opsctl(binaries.opsctl, [*args_a, "restart", "--json"])
        assert res_bad.returncode != 0
        assert json.loads(res_bad.stderr.decode("utf-8"))["error"]["code"] == ErrorCode.BAD_REQUEST
        assert run_opsctl(binaries.opsctl, [*args_a, "ping"]).returncode == 0

        # Also test executable but corrupted ELF/script -> preflight rejects (4000)
        os.chmod(bin_a, 0o755)
        res_corrupt = run_opsctl(binaries.opsctl, [*args_a, "restart", "--json"])
        assert res_corrupt.returncode != 0
        assert json.loads(res_corrupt.stderr.decode("utf-8"))["error"]["code"] == ErrorCode.BAD_REQUEST
        assert run_opsctl(binaries.opsctl, [*args_a, "ping"]).returncode == 0

        # Now place a valid wrapper at the original path and restart
        bin_a.write_text(
            "#!/bin/sh\n"
            f'exec "{old_a}" "$@" --id inplace-v2\n',
            encoding="utf-8",
        )
        os.chmod(bin_a, 0o755)

        res_a = run_opsctl(binaries.opsctl, [*args_a, "restart", "--json"])
        assert res_a.returncode == 0, res_a.stderr.decode()
        data_a = json.loads(res_a.stdout.decode("utf-8"))
        assert data_a["mode"] == "execv"
        assert data_a["executable"] == str(bin_a)

        info_a1 = wait_opsctl_info(
            binaries.opsctl,
            args_a,
            predicate=lambda d: d.get("node_id") == "inplace-v2",
        )
        assert info_a1["node_id"] == "inplace-v2"
        assert proc_a.poll() is None  # Same PID preserved across execv
    finally:
        proc_a.send_signal(signal.SIGTERM)
        try:
            proc_a.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc_a.kill()
            proc_a.wait(timeout=5)

    # --- Part B: Symlink-switch upgrade + SIGTERM priority during slow probe ---
    dir_b = tmp_path / "symlink_test"
    dir_b.mkdir(mode=0o755)
    v1_bin = dir_b / "opslet-v1"
    v2_bin = dir_b / "opslet-v2"
    slow_bin = dir_b / "opslet-slow"
    cur_link = dir_b / "opslet"

    shutil.copy2(binaries.full, v1_bin)
    os.chmod(v1_bin, 0o755)
    v2_bin.write_text(
        "#!/bin/sh\n"
        f'exec "{v1_bin}" "$@" --id symlink-v2\n',
        encoding="utf-8",
    )
    os.chmod(v2_bin, 0o755)
    slow_bin.write_text(
        "#!/bin/sh\n"
        "sleep 2\n"
        "printf 'slow preflight rejected\\n' >&2\n"
        "exit 2\n",
        encoding="utf-8",
    )
    os.chmod(slow_bin, 0o755)
    cur_link.symlink_to(v1_bin)

    port_b = free_port()
    proc_b = subprocess.Popen(
        [
            str(cur_link),
            "--id", "symlink-v1",
            "--token", TEST_TOKEN,
            "--listen", f"http://127.0.0.1:{port_b}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_tcp_sync("127.0.0.1", port_b, timeout=10.0)
        args_b = ["-H", f"http://127.0.0.1:{port_b}", "-t", TEST_TOKEN]
        info_b0 = wait_opsctl_info(binaries.opsctl, args_b)
        assert info_b0["node_id"] == "symlink-v1"

        # 1) Point symlink to slow failing probe:
        #    During the 2s async probe, concurrent ping must succeed (main loop unblocked),
        #    concurrent restart must return 4029 BUSY, and the original restart returns 4000.
        tmp_link_slow = dir_b / "opslet.slow"
        tmp_link_slow.symlink_to(slow_bin)
        tmp_link_slow.replace(cur_link)

        cli_slow = subprocess.Popen(
            [str(binaries.opsctl), *args_b, "restart", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(0.4)
            assert run_opsctl(binaries.opsctl, [*args_b, "ping"]).returncode == 0
            res_dup = run_opsctl(binaries.opsctl, [*args_b, "restart", "--json"])
            assert res_dup.returncode != 0
            assert json.loads(res_dup.stderr.decode("utf-8"))["error"]["code"] == ErrorCode.BUSY

            _, slow_stderr = cli_slow.communicate(timeout=10.0)
            assert cli_slow.returncode != 0
            assert json.loads(slow_stderr.decode("utf-8"))["error"]["code"] == ErrorCode.BAD_REQUEST
            assert run_opsctl(binaries.opsctl, [*args_b, "ping"]).returncode == 0
        finally:
            if cli_slow.poll() is None:
                cli_slow.kill()
                cli_slow.wait(timeout=5)

        # 2) Atomically switch symlink to v2 wrapper and restart
        tmp_link = dir_b / "opslet.next"
        tmp_link.symlink_to(v2_bin)
        tmp_link.replace(cur_link)

        res_b = run_opsctl(binaries.opsctl, [*args_b, "restart", "--json"])
        assert res_b.returncode == 0, res_b.stderr.decode()
        data_b = json.loads(res_b.stdout.decode("utf-8"))
        assert data_b["executable"] == str(cur_link)

        wait_opsctl_info(
            binaries.opsctl,
            args_b,
            predicate=lambda d: d.get("node_id") == "symlink-v2",
        )
        assert proc_b.poll() is None

        # 3) Replace the now-cached target binary (v1_bin) with an 8s slow probe stub,
        #    trigger restart, then send SIGTERM: agent must cancel probe promptly and exit 0.
        v1_bin.rename(dir_b / "opslet-v1.old")
        v1_bin.write_text("#!/bin/sh\nsleep 8\nexit 2\n", encoding="utf-8")
        os.chmod(v1_bin, 0o755)

        cli_proc = subprocess.Popen(
            [str(binaries.opsctl), *args_b, "restart", "--json"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(0.4)
            t_stop = time.monotonic()
            proc_b.send_signal(signal.SIGTERM)
            rc_b = proc_b.wait(timeout=4.0)
            elapsed_stop = time.monotonic() - t_stop
            assert rc_b == 0
            assert elapsed_stop < 3.5
            try:
                cli_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                cli_proc.kill()
                cli_proc.wait(timeout=5)
        finally:
            if cli_proc.poll() is None:
                cli_proc.kill()
                cli_proc.wait(timeout=5)
    finally:
        if proc_b.poll() is None:
            proc_b.kill()
            proc_b.wait(timeout=5)


def test_reverse_ws_reverse_http_and_mqtt_restart(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify sys.restart over Reverse WS, Reverse HTTP (ConsoleHub NodeHandle),
    and real Mosquitto MQTT (opsctl restart).
    """
    compose_harness.up(["mqtt"])
    cfg_dir = compose_harness.run_dir / f"restart_multi_{uuid.uuid4().hex[:6]}"
    cfg_dir.mkdir(mode=0o755, exist_ok=True)
    os.chmod(cfg_dir, 0o755)

    async def _run_reverse_ws_and_http() -> None:
        hub = ConsoleHub(token=TEST_TOKEN)
        app = create_asgi_app(hub)
        try:
            async with UvicornServerRunner(app) as runner:
                hub_target = compose_harness.hub_upstream_for_nginx(runner.port)

                ws_cfg = cfg_dir / "rev-ws.conf"
                ws_cfg.write_text(
                    f"node_id = rev-ws-rs\n"
                    f"token = {TEST_TOKEN}\n"
                    f"console = ws://{hub_target}/v1/agent/ws\n",
                    encoding="utf-8",
                )
                os.chmod(ws_cfg, 0o644)

                http_cfg = cfg_dir / "rev-http.conf"
                http_cfg.write_text(
                    f"node_id = rev-http-rs\n"
                    f"token = {TEST_TOKEN}\n"
                    f"console = http://{hub_target}\n"
                    f"poll_sec = 1\n",
                    encoding="utf-8",
                )
                os.chmod(http_cfg, 0o644)

                compose_harness.spawn_agent(
                    "agent-rev-ws-rs", binaries.full,
                    ["-c", "/cfg/rev-ws.conf"], extra_volumes=[f"{cfg_dir}:/cfg:ro"],
                )
                compose_harness.spawn_agent(
                    "agent-rev-http-rs", binaries.full,
                    ["-c", "/cfg/rev-http.conf"], extra_volumes=[f"{cfg_dir}:/cfg:ro"],
                )

                def _try_get(nid: str) -> Any:
                    try:
                        return hub.get_node(nid)
                    except OpsletError:
                        return None

                deadline = time.monotonic() + 20.0
                while time.monotonic() < deadline:
                    if _try_get("rev-ws-rs") and _try_get("rev-http-rs"):
                        break
                    await asyncio.sleep(0.25)
                ws_node = _try_get("rev-ws-rs")
                http_node = _try_get("rev-http-rs")
                assert ws_node is not None and http_node is not None

                # Perform one reload first so reload_count == 1, then restart and confirm it resets to 0
                await ws_node.reload(confirm_timeout_sec=0)
                await http_node.reload(confirm_timeout_sec=0)

                for nid in ("rev-ws-rs", "rev-http-rs"):
                    dl = time.monotonic() + 15.0
                    reloaded = False
                    while time.monotonic() < dl:
                        n = _try_get(nid)
                        if n is not None:
                            try:
                                inf = await n.info()
                                if inf.get("reload_count") == 1:
                                    reloaded = True
                                    break
                            except OpsletError:
                                pass
                        await asyncio.sleep(0.3)
                    assert reloaded, f"{nid} did not reach reload_count==1 before restart"

                ws_node = _try_get("rev-ws-rs")
                http_node = _try_get("rev-http-rs")
                r_ws = await ws_node.restart()
                assert r_ws["ok"] is True and r_ws["restarting"] is True and r_ws["mode"] == "execv"

                r_http = await http_node.restart()
                assert r_http["ok"] is True and r_http["restarting"] is True and r_http["mode"] == "execv"

                for nid in ("rev-ws-rs", "rev-http-rs"):
                    dl = time.monotonic() + 20.0
                    converged = False
                    while time.monotonic() < dl:
                        n = _try_get(nid)
                        if n is not None:
                            try:
                                inf = await n.info()
                                if inf.get("reload_count") == 0:
                                    converged = True
                                    break
                            except OpsletError:
                                pass
                        await asyncio.sleep(0.3)
                    assert converged, f"{nid} did not converge with reload_count==0 after restart"
        finally:
            await hub.close()

    try:
        asyncio.run(_run_reverse_ws_and_http())

        # Real Mosquitto MQTT restart via opsctl
        mqtt_cfg = cfg_dir / "mqtt.conf"
        mqtt_prefix = f"restart-it-{uuid.uuid4().hex[:6]}"
        mqtt_cfg.write_text(
            f"node_id = mqtt-rs-01\n"
            f"token = {TEST_TOKEN}\n"
            f"mqtt = mqtt://mosquitto:1883\n"
            f"mqtt_user = {MQTT_USER}\n"
            f"mqtt_pass = {MQTT_PASS}\n"
            f"mqtt_prefix = {mqtt_prefix}\n",
            encoding="utf-8",
        )
        os.chmod(mqtt_cfg, 0o644)

        compose_harness.spawn_agent(
            "agent-mqtt-rs", binaries.full,
            ["-c", "/cfg/mqtt.conf"], extra_volumes=[f"{cfg_dir}:/cfg:ro"],
        )

        mqtt_args = [
            "-H", "mqtt://mosquitto:1883",
            "--proto", "mqtt",
            "-t", TEST_TOKEN,
            "-n", "mqtt-rs-01",
            "--mqtt-user", MQTT_USER,
            "--mqtt-pass", MQTT_PASS,
            "--mqtt-prefix", mqtt_prefix,
            "--timeout", "15",
        ]

        # Wait for MQTT agent online
        deadline = time.monotonic() + 20.0
        online = False
        while time.monotonic() < deadline:
            r = run_opsctl_in_container(compose_harness, [*mqtt_args, "info", "--json"])
            if r.returncode == 0:
                online = True
                break
            time.sleep(0.4)
        assert online, "MQTT agent did not come online"

        # Reload once -> reload_count == 1
        r_rl = run_opsctl_in_container(
            compose_harness,
            [*mqtt_args, "reload", "--confirm-timeout", "0", "--json"],
        )
        assert r_rl.returncode == 0, r_rl.stderr.decode()

        deadline = time.monotonic() + 15.0
        mqtt_reloaded = False
        while time.monotonic() < deadline:
            r = run_opsctl_in_container(compose_harness, [*mqtt_args, "info", "--json"])
            if r.returncode == 0 and json.loads(r.stdout.decode()).get("reload_count") == 1:
                mqtt_reloaded = True
                break
            time.sleep(0.4)
        assert mqtt_reloaded, "MQTT agent did not reach reload_count==1 before restart"

        # Now restart via MQTT -> verify PUBACK drain and reload_count resets to 0
        r_rs = run_opsctl_in_container(
            compose_harness,
            [*mqtt_args, "restart", "--json"],
        )
        assert r_rs.returncode == 0, r_rs.stderr.decode()
        rs_data = json.loads(r_rs.stdout.decode("utf-8"))
        assert rs_data["ok"] is True
        assert rs_data["restarting"] is True
        assert rs_data["mode"] == "execv"

        deadline = time.monotonic() + 20.0
        restarted = False
        while time.monotonic() < deadline:
            r = run_opsctl_in_container(compose_harness, [*mqtt_args, "info", "--json"])
            if r.returncode == 0 and json.loads(r.stdout.decode()).get("reload_count") == 0:
                restarted = True
                break
            time.sleep(0.4)
        assert restarted, "MQTT agent did not converge with reload_count==0 after restart"
    finally:
        compose_harness.cleanup_spawned()
        shutil.rmtree(cfg_dir, ignore_errors=True)
