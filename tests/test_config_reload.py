"""End-to-end integration tests for in-process config reload, --check-config,
explicit sys.reload.confirm, timeout auto-rollback, and POSIX SIGHUP.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import socket
import ssl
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
    run_opsctl,
    run_opsctl_in_container,
)


def _wait_tcp_sync(host: str, port: int, timeout: float = 10.0) -> None:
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


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _gen_self_signed_cert(out_dir: Path, prefix: str, cn: str) -> tuple[Path, Path]:
    cert = out_dir / f"{prefix}.crt"
    key = out_dir / f"{prefix}.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert),
            "-days", "7", "-sha256",
            "-subj", f"/CN={cn}",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    os.chmod(cert, 0o644)
    os.chmod(key, 0o644)
    return cert, key


def _spawn_agent(
    harness: ComposeHarness,
    spawned: list[str],
    alias: str,
    bin_path: Path,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    extra_volumes: list[str] | None = None,
    expose_port: int | None = None,
) -> tuple[str, str, int]:
    cname = f"{harness.project}-{alias}-{uuid.uuid4().hex[:6]}"
    cmd = [
        "docker", "run", "-d", "--name", cname,
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", harness.edge_network_name,
        "--network-alias", alias,
        "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
        "-v", f"{harness.jail_dir}:/workspace/jail",
    ]
    for vol in extra_volumes or []:
        cmd.extend(["-v", vol])
    for k, v in (env or {}).items():
        cmd.extend(["-e", f"{k}={v}"])
    if not harness.self_cid:
        cmd.extend(["--add-host", "host.docker.internal:host-gateway"])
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


def _wait_opsctl_info(
    opsctl_bin: Path,
    base_args: list[str],
    *,
    timeout: float = 10.0,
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


def test_check_config_offline_validation(binaries: BinarySet, tmp_path: Path) -> None:
    """Verify --check-config validates config syntax, semantics, and TLS PEM pairs."""
    cert1, key1 = _gen_self_signed_cert(tmp_path, "srv1", "srv1.local")
    cert2, key2 = _gen_self_signed_cert(tmp_path, "srv2", "srv2.local")

    good_cfg = tmp_path / "good.conf"
    good_cfg.write_text(
        f"node_id = chk-node\n"
        f"token = {TEST_TOKEN}\n"
        f"listen = https://127.0.0.1:18443\n"
        f"tls_server_cert = {cert1}\n"
        f"tls_server_key = {key1}\n",
        encoding="utf-8",
    )

    # Both --check-config before -c and after -c must work (Pass 1 must not swallow -c)
    for argv in (["--check-config", "-c", str(good_cfg)], ["-c", str(good_cfg), "--check-config"]):
        res = subprocess.run([str(binaries.full), *argv], capture_output=True, text=True, timeout=10)
        assert res.returncode == 0, res.stderr
        assert "config ok" in res.stdout

    # Missing token -> exit 2
    no_tok = tmp_path / "notok.conf"
    no_tok.write_text("listen = http://127.0.0.1:18380\n", encoding="utf-8")
    res = subprocess.run(
        [str(binaries.full), "--check-config", "-c", str(no_tok)],
        capture_output=True, text=True, timeout=10,
    )
    assert res.returncode == 2
    assert "token" in res.stderr.lower()

    # Corrupted PEM -> exit 2 (OpenSSL dry-run must reject even if leading '-' exists)
    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_text("---not-a-valid-pem---\n", encoding="utf-8")
    bad_pem_cfg = tmp_path / "bad_pem.conf"
    bad_pem_cfg.write_text(
        f"token = {TEST_TOKEN}\n"
        f"listen = https://127.0.0.1:18443\n"
        f"tls_server_cert = {bad_pem}\n"
        f"tls_server_key = {key1}\n",
        encoding="utf-8",
    )
    res = subprocess.run(
        [str(binaries.full), "--check-config", "-c", str(bad_pem_cfg)],
        capture_output=True, text=True, timeout=10,
    )
    assert res.returncode == 2

    # Mismatched cert/key pair -> exit 2 under OpenSSL dry-run
    mismatch_cfg = tmp_path / "mismatch.conf"
    mismatch_cfg.write_text(
        f"token = {TEST_TOKEN}\n"
        f"listen = https://127.0.0.1:18443\n"
        f"tls_server_cert = {cert1}\n"
        f"tls_server_key = {key2}\n",
        encoding="utf-8",
    )
    res = subprocess.run(
        [str(binaries.full), "--check-config", "-c", str(mismatch_cfg)],
        capture_output=True, text=True, timeout=10,
    )
    assert res.returncode == 2
    assert "match" in res.stderr.lower()

    # Valid leaf cert followed by corrupted 2nd PEM block in chain -> exit 2 under OpenSSL dry-run
    corrupt_chain = tmp_path / "corrupt_chain.crt"
    corrupt_chain.write_text(
        cert1.read_text(encoding="utf-8")
        + "\n-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    corrupt_chain_cfg = tmp_path / "corrupt_chain.conf"
    corrupt_chain_cfg.write_text(
        f"token = {TEST_TOKEN}\n"
        f"listen = https://127.0.0.1:18443\n"
        f"tls_server_cert = {corrupt_chain}\n"
        f"tls_server_key = {key1}\n",
        encoding="utf-8",
    )
    res = subprocess.run(
        [str(binaries.full), "--check-config", "-c", str(corrupt_chain_cfg)],
        capture_output=True, text=True, timeout=10,
    )
    assert res.returncode == 2
    assert "chain" in res.stderr.lower() or "cert" in res.stderr.lower()

    # BUILTIN TLS binary rejects RSA key under --check-config
    builtin_bin = binaries.full.parents[2] / "native-full-builtin" / "agent" / "opslet"
    if builtin_bin.is_file():
        res = subprocess.run(
            [str(builtin_bin), "--check-config", "-c", str(good_cfg)],
            capture_output=True, text=True, timeout=10,
        )
        assert res.returncode == 2
        err_lower = res.stderr.lower()
        assert any(k in err_lower for k in ("secp256r1", "p-256", "pkcs#8", "rsa"))


def test_direct_http_ws_reload_confirm_rollback_replay_and_guards(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify Direct HTTP/WS reload, active task & upload guards, explicit confirm,
    timeout rollback (in-memory only), conflict guard, HTTP anti-replay preservation,
    and POSIX SIGHUP in a real container.
    """
    compose_harness.up(["direct"])
    cfg_dir = compose_harness.run_dir / f"reload_cfg_{uuid.uuid4().hex[:6]}"
    cfg_dir.mkdir(mode=0o755, exist_ok=True)
    os.chmod(cfg_dir, 0o755)
    cfg_file = cfg_dir / "opslet.conf"

    def write_cfg(token: str = TEST_TOKEN, encrypt: bool = False, log_level: str = "info") -> None:
        cfg_file.write_text(
            f"node_id = reload-direct-01\n"
            f"token = {token}\n"
            f"listen = http://0.0.0.0:8380\n"
            f"root_dir = /workspace/jail\n"
            f"encrypt = {'true' if encrypt else 'false'}\n"
            f"log_level = {log_level}\n",
            encoding="utf-8",
        )
        os.chmod(cfg_file, 0o644)

    write_cfg()
    spawned: list[str] = []
    try:
        cname, host, port = _spawn_agent(
            compose_harness,
            spawned,
            "agent-reload-dir",
            binaries.full,
            ["-c", "/cfg/opslet.conf"],
            extra_volumes=[f"{cfg_dir}:/cfg:ro"],
            expose_port=8380,
        )
        _wait_tcp_sync(host, port, timeout=15.0)
        base_url = f"http://{host}:{port}"
        base_args = ["-H", base_url, "-t", TEST_TOKEN]

        info0 = _wait_opsctl_info(binaries.opsctl, base_args)
        assert info0["reload_count"] == 0
        assert info0["last_reload_status"] == "none"
        assert info0["reload_pending_confirm"] is False

        # 1. Pre-flight syntax error rejected (4000) without disturbing running agent
        cfg_file.write_text("unknown_bad_key = 123\n", encoding="utf-8")
        res = run_opsctl(binaries.opsctl, [*base_args, "reload", "--json"])
        assert res.returncode != 0
        err_obj = json.loads(res.stderr.decode("utf-8"))
        assert err_obj["error"]["code"] == ErrorCode.BAD_REQUEST
        write_cfg()
        assert run_opsctl(binaries.opsctl, [*base_args, "ping"]).returncode == 0

        # 2. Active exec task guard (4029 BUSY when force=false), SIGHUP skipped while busy,
        # force=true interrupts active task, and uncommitted direct-HTTP upload survives rejected reload
        async def _check_active_task_and_upload_guards() -> None:
            # 2a. Uncommitted direct-HTTP segmented upload session blocks force=false,
            # and its .tmp checkpoint survives the rejected reload to complete resume + commit.
            upload_src = compose_harness.local_dir / "pending_reload_upload.bin"
            upload_payload = os.urandom(1024)
            upload_src.write_bytes(upload_payload)
            remote_path = "/workspace/jail/pending-reload-upload.bin"
            body = json.dumps({
                "path": remote_path,
                "size": len(upload_payload),
                "mtime_ms": int(os.stat(upload_src).st_mtime_ns // 1_000_000),
                "overwrite": True,
                "segment_size": 512,
            }).encode("utf-8")
            hdrs, _ = build_http_req_headers(
                TEST_TOKEN, "POST", "/v1/file/upload/init", "", "",
                sha256_hex(body), wall_ms(),
            )
            hdrs["Content-Type"] = "application/json"
            async with httpx.AsyncClient(base_url=base_url) as hc:
                init_r = await hc.post("/v1/file/upload/init", content=body, headers=hdrs)
                assert init_r.status_code == 200, init_r.text
                upload_id = init_r.json()["upload_id"]
                seg_path = f"/v1/file/upload/{quote(upload_id, safe='')}"
                seg0 = upload_payload[:512]
                sh, _ = build_http_req_headers(
                    TEST_TOKEN, "PUT", seg_path, "offset=0", "", sha256_hex(seg0), wall_ms()
                )
                sh["Content-Type"] = "application/octet-stream"
                sh["Content-Length"] = str(len(seg0))
                put_r = await hc.put(f"{seg_path}?offset=0", content=seg0, headers=sh)
                assert put_r.status_code == 200, put_r.text

                c2 = DirectClient(base_url, TEST_TOKEN, transport="http")
                try:
                    with pytest.raises(OpsletError) as ei2:
                        await c2.reload(force=False, confirm_timeout_sec=0)
                    assert ei2.value.code == ErrorCode.BUSY
                    # Resume and commit from surviving checkpoint
                    up_res = await c2.put_file(
                        upload_src, remote_path, segment_size=512, resume_id=upload_id
                    )
                    assert up_res.size == len(upload_payload)
                    assert (compose_harness.jail_dir / "pending-reload-upload.bin").read_bytes() == upload_payload
                finally:
                    await c2.close()

            # 2b. Active exec task blocks force=false and skips SIGHUP, while force=true interrupts it
            client = DirectClient(base_url, TEST_TOKEN, transport="ws")
            await client.connect()
            try:
                task = await client.spawn("sleep 20")
                with pytest.raises(OpsletError) as ei:
                    await client.reload(force=False, confirm_timeout_sec=0)
                assert ei.value.code == ErrorCode.BUSY

                # SIGHUP while active task is running must be skipped (reload_count remains 0)
                subprocess.run(["docker", "kill", "-s", "HUP", cname], check=True, capture_output=True)
                await asyncio.sleep(0.8)
                inf_busy = await client.info()
                assert inf_busy["reload_count"] == 0
                assert inf_busy["active_tasks"] >= 1

                # force=True interrupts the active task and completes reload cleanly
                rl_forced = await client.reload(force=True, confirm_timeout_sec=0)
                assert rl_forced["ok"] is True
                assert rl_forced["forced"] is True
                assert rl_forced["active_tasks"] >= 1
            finally:
                await client.close()

        asyncio.run(_check_active_task_and_upload_guards())
        info_after_forced = _wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("reload_count") == 1 and d.get("active_tasks") == 0,
        )
        assert info_after_forced["last_reload_status"] == "ok"

        # 3. Direct HTTP reload enabling encrypt=true with confirm_timeout_sec=5,
        # verify sys.info does NOT auto-confirm, 4009 conflict on re-entry, then explicit confirm
        write_cfg(encrypt=True, log_level="debug")
        res = run_opsctl(
            binaries.opsctl,
            [*base_args, "--proto", "http", "reload", "--confirm-timeout", "5", "--json"],
        )
        assert res.returncode == 0, res.stderr.decode()
        rl_data = json.loads(res.stdout.decode("utf-8"))
        assert rl_data["ok"] is True
        assert rl_data["reloading"] is True
        assert rl_data["config_path"] == "/cfg/opslet.conf"
        assert rl_data["confirm_timeout_sec"] == 5

        enc_args = ["-H", base_url, "-t", TEST_TOKEN, "--encrypt"]
        info_pending = _wait_opsctl_info(
            binaries.opsctl,
            [*enc_args, "--proto", "ws"],
            predicate=lambda d: d.get("reload_count") == 2,
        )
        assert info_pending["reload_pending_confirm"] is True
        assert info_pending["reload_rollback_in_sec"] > 0
        assert info_pending["last_reload_status"] == "pending_confirm"

        # Re-entrant reload during pending_confirm must return 4009 CONFLICT
        res_conf = run_opsctl(binaries.opsctl, [*enc_args, "--proto", "http", "reload", "--json"])
        assert res_conf.returncode != 0
        assert json.loads(res_conf.stderr.decode("utf-8"))["error"]["code"] == ErrorCode.CONFLICT

        # Explicit confirm via WS cancels rollback
        res_ok = run_opsctl(binaries.opsctl, [*enc_args, "--proto", "ws", "reload", "--confirm", "--json"])
        assert res_ok.returncode == 0, res_ok.stderr.decode()
        conf_data = json.loads(res_ok.stdout.decode("utf-8"))
        assert conf_data["ok"] is True
        assert conf_data["confirmed"] is True
        assert conf_data["reload_count"] == 2

        # Wait past original 5s timeout and verify config stayed encrypted
        time.sleep(5.5)
        info_confirmed = _wait_opsctl_info(binaries.opsctl, enc_args)
        assert info_confirmed["reload_pending_confirm"] is False
        assert info_confirmed["last_reload_status"] == "ok"
        assert info_confirmed["reload_count"] == 2

        # 4. Timeout auto-rollback: switch token & encrypt=false, do NOT confirm
        broken_tok = "unconfirmed-new-token-999"
        write_cfg(token=broken_tok, encrypt=False)
        res_rb = run_opsctl(
            binaries.opsctl,
            [*enc_args, "reload", "--confirm-timeout", "3", "--json"],
        )
        assert res_rb.returncode == 0, res_rb.stderr.decode()

        # Wait for 3s confirm window to expire and roll back to old in-memory config
        time.sleep(4.2)
        info_rb = _wait_opsctl_info(
            binaries.opsctl,
            enc_args,
            predicate=lambda d: d.get("last_reload_status") == "rolled_back",
        )
        assert info_rb["reload_pending_confirm"] is False
        assert info_rb["reload_count"] == 3
        # Disk config file must remain untouched (still holds broken_tok)
        assert broken_tok in cfg_file.read_text(encoding="utf-8")

        # 5. HTTP anti-replay nonce cache preserved across same-token reload
        write_cfg(token=TEST_TOKEN, encrypt=False)
        assert run_opsctl(
            binaries.opsctl, [*enc_args, "reload", "--confirm-timeout", "0", "--json"]
        ).returncode == 0
        _wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("reload_count") == 4,
        )

        ping_body = json.dumps(
            {"v": 1, "id": "rep-1", "type": "req", "op": "sys.ping", "ts": wall_ms(), "data": {}}
        ).encode("utf-8")
        captured_hdrs, _ = build_http_req_headers(
            TEST_TOKEN, "POST", "/v1/rpc", "", "",
            sha256_hex(ping_body), wall_ms(),
        )
        captured_hdrs["Content-Type"] = "application/json"
        with httpx.Client(base_url=base_url) as hc:
            r1 = hc.post("/v1/rpc", content=ping_body, headers=captured_hdrs)
            assert r1.status_code == 200
            # Same-token reload
            assert run_opsctl(
                binaries.opsctl, [*base_args, "reload", "--confirm-timeout", "0", "--json"]
            ).returncode == 0
            _wait_opsctl_info(
                binaries.opsctl,
                base_args,
                predicate=lambda d: d.get("reload_count") == 5,
            )
            r_replay = hc.post("/v1/rpc", content=ping_body, headers=captured_hdrs)
            assert r_replay.status_code == 401

        # 6. POSIX SIGHUP reload twice (verifies sigaction does not reset to SIG_DFL)
        write_cfg(token=TEST_TOKEN, encrypt=False, log_level="warn")
        subprocess.run(["docker", "kill", "-s", "HUP", cname], check=True, capture_output=True)
        _wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("reload_count") == 6 and d.get("last_reload_status") == "ok",
        )
        subprocess.run(["docker", "kill", "-s", "HUP", cname], check=True, capture_output=True)
        _wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("reload_count") == 7 and d.get("last_reload_status") == "ok",
        )
    finally:
        _cleanup_containers(spawned)


def test_immediate_rollback_on_port_conflict_and_no_config_cert_refresh(
    binaries: BinarySet,
    tmp_path: Path,
) -> None:
    """Verify immediate rollback when new listen port is already occupied (reload_count unchanged),
    and hot TLS certificate reload when started without -c.
    """
    port1 = _free_port()
    port2 = _free_port()
    cfg_file = tmp_path / "agent.conf"
    cfg_file.write_text(
        f"node_id = host-rb\n"
        f"token = {TEST_TOKEN}\n"
        f"listen = http://127.0.0.1:{port1}\n",
        encoding="utf-8",
    )

    # Occupy port2 so reloading onto port2 fails at bind time
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", port2))
    blocker.listen(1)

    proc = subprocess.Popen(
        [str(binaries.full), "-c", str(cfg_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_tcp_sync("127.0.0.1", port1, timeout=10.0)
        base_args = ["-H", f"http://127.0.0.1:{port1}", "-t", TEST_TOKEN]
        info0 = _wait_opsctl_info(binaries.opsctl, base_args)
        assert info0["reload_count"] == 0

        # Change config to occupied port2 and reload with confirm_timeout=0
        cfg_file.write_text(
            f"node_id = host-rb\n"
            f"token = {TEST_TOKEN}\n"
            f"listen = http://127.0.0.1:{port2}\n",
            encoding="utf-8",
        )
        res = run_opsctl(binaries.opsctl, [*base_args, "reload", "--confirm-timeout", "0", "--json"])
        assert res.returncode == 0, res.stderr.decode()

        # Agent must immediately roll back to port1 without incrementing reload_count
        info_after = _wait_opsctl_info(
            binaries.opsctl,
            base_args,
            predicate=lambda d: d.get("last_reload_status") == "rolled_back",
        )
        assert info_after["reload_count"] == 0
        assert proc.poll() is None
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        blocker.close()

    # No -c startup with HTTPS cert: reload returns config_path="" and refreshes rotated cert on disk
    tls_port = _free_port()
    cert1, key1 = _gen_self_signed_cert(tmp_path, "rot1", "cert-v1.local")
    cert2, key2 = _gen_self_signed_cert(tmp_path, "rot2", "cert-v2.local")
    live_cert = tmp_path / "live.crt"
    live_key = tmp_path / "live.key"
    shutil.copyfile(cert1, live_cert)
    shutil.copyfile(key1, live_key)

    def _fetch_peer_cn(p: int) -> str:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", p), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as ssock:
                der = ssock.getpeercert(binary_form=True)
                pem = ssl.DER_cert_to_PEM_cert(der)
                out = subprocess.check_output(
                    ["openssl", "x509", "-noout", "-subject"],
                    input=pem, text=True,
                )
                return out.strip()

    tls_proc = subprocess.Popen(
        [
            str(binaries.full),
            "--id", "nocfg-tls",
            "--token", TEST_TOKEN,
            "--listen", f"https://127.0.0.1:{tls_port}",
            "--tls-server-cert", str(live_cert),
            "--tls-server-key", str(live_key),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_tcp_sync("127.0.0.1", tls_port, timeout=10.0)
        assert "cert-v1.local" in _fetch_peer_cn(tls_port)

        shutil.copyfile(cert2, live_cert)
        shutil.copyfile(key2, live_key)
        tls_args = ["-H", f"https://127.0.0.1:{tls_port}", "-t", TEST_TOKEN, "--tls-insecure"]

        # First reload with confirm_timeout=3 and do NOT confirm -> must roll back in-memory
        # to cert-v1.local even though live_cert on disk holds cert-v2.local
        res_rb = run_opsctl(binaries.opsctl, [*tls_args, "reload", "--confirm-timeout", "3", "--json"])
        assert res_rb.returncode == 0, res_rb.stderr.decode()
        rl_data = json.loads(res_rb.stdout.decode("utf-8"))
        assert rl_data["config_path"] == ""

        _wait_opsctl_info(
            binaries.opsctl,
            tls_args,
            predicate=lambda d: d.get("reload_count") == 1 and d.get("reload_pending_confirm") is True,
        )
        assert "cert-v2.local" in _fetch_peer_cn(tls_port)

        time.sleep(3.8)
        _wait_opsctl_info(
            binaries.opsctl,
            tls_args,
            predicate=lambda d: d.get("last_reload_status") == "rolled_back",
        )
        assert "cert-v1.local" in _fetch_peer_cn(tls_port)

        # Now reload with confirm_timeout=0 so rotated cert-v2.local stays active
        res = run_opsctl(binaries.opsctl, [*tls_args, "reload", "--confirm-timeout", "0", "--json"])
        assert res.returncode == 0, res.stderr.decode()
        _wait_opsctl_info(
            binaries.opsctl,
            tls_args,
            predicate=lambda d: d.get("reload_count") == 2 and d.get("last_reload_status") == "ok",
        )
        assert "cert-v2.local" in _fetch_peer_cn(tls_port)
        assert tls_proc.poll() is None
    finally:
        tls_proc.send_signal(signal.SIGTERM)
        try:
            tls_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tls_proc.kill()


def test_reverse_ws_reverse_http_and_mqtt_reload(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify sys.reload & sys.reload.confirm over Reverse WS, Reverse HTTP (via ConsoleHub
    NodeHandle), and real Mosquitto MQTT (via opsctl reload / --confirm).
    """
    compose_harness.up(["mqtt"])
    cfg_dir = compose_harness.run_dir / f"multi_cfg_{uuid.uuid4().hex[:6]}"
    cfg_dir.mkdir(mode=0o755, exist_ok=True)
    os.chmod(cfg_dir, 0o755)

    spawned: list[str] = []

    async def _run_reverse_ws_and_http() -> None:
        hub = ConsoleHub(token=TEST_TOKEN)
        app = create_asgi_app(hub)
        try:
            async with UvicornServerRunner(app) as runner:
                hub_target = compose_harness.hub_upstream_for_nginx(runner.port)

                ws_cfg = cfg_dir / "rev-ws.conf"
                ws_cfg.write_text(
                    f"node_id = rev-ws-rl\n"
                    f"token = {TEST_TOKEN}\n"
                    f"console = ws://{hub_target}/v1/agent/ws\n"
                    f"log_level = info\n",
                    encoding="utf-8",
                )
                os.chmod(ws_cfg, 0o644)

                http_cfg = cfg_dir / "rev-http.conf"
                http_cfg.write_text(
                    f"node_id = rev-http-rl\n"
                    f"token = {TEST_TOKEN}\n"
                    f"console = http://{hub_target}\n"
                    f"poll_sec = 1\n"
                    f"log_level = info\n",
                    encoding="utf-8",
                )
                os.chmod(http_cfg, 0o644)

                _spawn_agent(
                    compose_harness, spawned, "agent-rev-ws-rl", binaries.full,
                    ["-c", "/cfg/rev-ws.conf"], extra_volumes=[f"{cfg_dir}:/cfg:ro"],
                )
                _spawn_agent(
                    compose_harness, spawned, "agent-rev-http-rl", binaries.full,
                    ["-c", "/cfg/rev-http.conf"], extra_volumes=[f"{cfg_dir}:/cfg:ro"],
                )

                def _try_get_node(nid: str) -> Any:
                    try:
                        return hub.get_node(nid)
                    except OpsletError:
                        return None

                # Wait for both nodes to register
                deadline = time.monotonic() + 20.0
                while time.monotonic() < deadline:
                    if _try_get_node("rev-ws-rl") and _try_get_node("rev-http-rl"):
                        break
                    await asyncio.sleep(0.25)
                ws_node = _try_get_node("rev-ws-rl")
                http_node = _try_get_node("rev-http-rl")
                assert ws_node is not None and http_node is not None

                # Reverse WS reload + confirm
                ws_cfg.write_text(
                    f"node_id = rev-ws-rl\n"
                    f"token = {TEST_TOKEN}\n"
                    f"console = ws://{hub_target}/v1/agent/ws\n"
                    f"log_level = debug\n",
                    encoding="utf-8",
                )
                r_ws = await ws_node.reload(confirm_timeout_sec=15)
                assert r_ws["ok"] is True
                assert r_ws["reloading"] is True

                # Wait for agent to reconnect with reload_count == 1
                ws_reconnected = None
                ws_inf = None
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    n = _try_get_node("rev-ws-rl")
                    if n is not None:
                        try:
                            inf = await n.info()
                        except OpsletError:
                            inf = None
                        if inf is not None and inf.get("reload_count") == 1:
                            ws_reconnected = n
                            ws_inf = inf
                            break
                    await asyncio.sleep(0.3)
                assert ws_reconnected is not None and ws_inf is not None, (
                    "Reverse WS node did not converge after reload"
                )
                assert ws_inf["reload_pending_confirm"] is True
                assert ws_reconnected.metadata.get("reload_pending_confirm") is True
                assert int(ws_reconnected.metadata.get("reload_rollback_in_sec", 0)) > 0
                c_res = await ws_reconnected.confirm_reload()
                assert c_res["confirmed"] is True
                assert c_res["reload_count"] == 1

                # Reverse HTTP reload + confirm (verifies 2xx reply drain before REINIT)
                http_cfg.write_text(
                    f"node_id = rev-http-rl\n"
                    f"token = {TEST_TOKEN}\n"
                    f"console = http://{hub_target}\n"
                    f"poll_sec = 1\n"
                    f"log_level = debug\n",
                    encoding="utf-8",
                )
                r_http = await http_node.reload(confirm_timeout_sec=15)
                assert r_http["ok"] is True
                assert r_http["reloading"] is True

                http_reconnected = None
                http_inf = None
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    n = _try_get_node("rev-http-rl")
                    if n is not None:
                        try:
                            inf = await n.info()
                        except OpsletError:
                            inf = None
                        if inf is not None and inf.get("reload_count") == 1:
                            http_reconnected = n
                            http_inf = inf
                            break
                    await asyncio.sleep(0.4)
                assert http_reconnected is not None and http_inf is not None, (
                    "Reverse HTTP node did not converge after reload"
                )
                assert http_inf["reload_pending_confirm"] is True
                assert http_reconnected.metadata.get("reload_pending_confirm") is True
                assert int(http_reconnected.metadata.get("reload_rollback_in_sec", 0)) > 0
                c_res = await http_reconnected.confirm_reload()
                assert c_res["confirmed"] is True
                assert c_res["reload_count"] == 1
        finally:
            await hub.close()

    try:
        asyncio.run(_run_reverse_ws_and_http())

        # MQTT reload + encrypt=true switch + explicit confirm via opsctl
        mqtt_cfg = cfg_dir / "mqtt.conf"
        mqtt_cfg.write_text(
            f"node_id = mqtt-rl-01\n"
            f"token = {TEST_TOKEN}\n"
            f"mqtt = mqtt://mosquitto:1883\n"
            f"mqtt_user = {MQTT_USER}\n"
            f"mqtt_pass = {MQTT_PASS}\n"
            f"mqtt_prefix = reload-it\n"
            f"encrypt = false\n",
            encoding="utf-8",
        )
        os.chmod(mqtt_cfg, 0o644)
        _spawn_agent(
            compose_harness, spawned, "agent-mqtt-rl", binaries.full,
            ["-c", "/cfg/mqtt.conf"], extra_volumes=[f"{cfg_dir}:/cfg:ro"],
        )

        mqtt_base = [
            "-H", "mqtt://mosquitto:1883",
            "-t", TEST_TOKEN,
            "-n", "mqtt-rl-01",
            "--mqtt-user", MQTT_USER,
            "--mqtt-pass", MQTT_PASS,
            "--mqtt-prefix", "reload-it",
            "--timeout", "15",
        ]
        # Wait for MQTT agent to become reachable
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            r = run_opsctl_in_container(compose_harness, [*mqtt_base, "ping"])
            if r.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("MQTT agent did not become reachable")

        # Enable encrypt=true and trigger MQTT reload (verifies QoS 1 PUBACK drain)
        mqtt_cfg.write_text(
            f"node_id = mqtt-rl-01\n"
            f"token = {TEST_TOKEN}\n"
            f"mqtt = mqtt://mosquitto:1883\n"
            f"mqtt_user = {MQTT_USER}\n"
            f"mqtt_pass = {MQTT_PASS}\n"
            f"mqtt_prefix = reload-it\n"
            f"encrypt = true\n",
            encoding="utf-8",
        )
        r_mq = run_opsctl_in_container(
            compose_harness, [*mqtt_base, "reload", "--confirm-timeout", "20", "--json"]
        )
        assert r_mq.returncode == 0, r_mq.stderr.decode()
        assert json.loads(r_mq.stdout.decode("utf-8"))["reloading"] is True

        # Connect with --encrypt and confirm reload
        mqtt_enc = [*mqtt_base, "--encrypt"]
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            r_inf = run_opsctl_in_container(compose_harness, [*mqtt_enc, "info", "--json"])
            if r_inf.returncode == 0:
                inf = json.loads(r_inf.stdout.decode("utf-8"))
                if inf.get("reload_count") == 1:
                    assert inf["reload_pending_confirm"] is True
                    break
            time.sleep(0.5)
        else:
            raise AssertionError("MQTT agent did not come back encrypted after reload")

        r_cf = run_opsctl_in_container(compose_harness, [*mqtt_enc, "reload", "--confirm", "--json"])
        assert r_cf.returncode == 0, r_cf.stderr.decode()
        assert json.loads(r_cf.stdout.decode("utf-8"))["confirmed"] is True
    finally:
        _cleanup_containers(spawned)
