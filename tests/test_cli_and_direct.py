"""Integration tests for opsctl CLI, direct HTTP/WS, TLS/mTLS, and --root-dir isolation."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import subprocess
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
import websockets

from opslet_sdk import DirectClient, ErrorCode, OpsletError
from opslet_sdk.protocol import FLAG_EOF, Frame, StreamKind
from opslet_sdk.sec import build_http_req_headers, sha256_hex, wall_ms

from conftest import (
    BinarySet,
    ComposeHarness,
    TEST_TOKEN,
    hash_file,
    run_opsctl,
    wait_tcp,
    write_random_file,
)


@pytest.mark.parametrize("proto", ["http", "ws"])
async def test_opsctl_full_commands_over_http_and_ws(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
    proto: str,
) -> None:
    compose_harness.up(["direct"])
    host, port = compose_harness.service_endpoint("agent-direct", 8380)
    await wait_tcp(host, port)
    base_url = f"http://{host}:{port}"

    common = ["-H", base_url, "-t", TEST_TOKEN, "--proto", proto]

    # 1. ping & info (-j JSON)
    ping_res = run_opsctl(binaries.opsctl, [*common, "-j", "ping"])
    assert ping_res.returncode == 0, ping_res.stderr.decode(errors="replace")
    ping_data = json.loads(ping_res.stdout.decode("utf-8"))
    assert "uptime_sec" in ping_data

    info_res = run_opsctl(binaries.opsctl, [*common, "-j", "info"])
    assert info_res.returncode == 0, info_res.stderr.decode(errors="replace")
    info_data = json.loads(info_res.stdout.decode("utf-8"))
    assert info_data["node_id"] == "agent-direct"
    assert "exec" in info_data["caps"]
    assert "file" in info_data["caps"]

    # 2. exec with env, cwd, stderr, and non-zero exit code propagation
    exec_res = run_opsctl(
        binaries.opsctl,
        [
            *common,
            "exec",
            "-e", "MY_CLI_ENV=opslet_cli_val",
            "-C", "/workspace/jail",
            "--",
            "sh", "-c", "pwd && echo $MY_CLI_ENV && echo cli_err >&2 && exit 7",
        ],
    )
    assert exec_res.returncode == 7
    out_txt = exec_res.stdout.decode()
    err_txt = exec_res.stderr.decode()
    assert "/workspace/jail" in out_txt
    assert "opslet_cli_val" in out_txt
    if proto == "ws":
        assert "cli_err" in err_txt
    else:
        assert "cli_err" in (out_txt + err_txt)

    # 3. exec --no-stream (-j truncated false/true + --shell) & stdin script (-f -)
    help_res = run_opsctl(binaries.opsctl, ["--help"])
    assert help_res.returncode == 0
    assert "--shell" in help_res.stdout.decode()

    sync_res = run_opsctl(
        binaries.opsctl,
        [*common, "-j", "exec", "--no-stream", "--shell", "/bin/bash", "--", 'echo "sync_cli_ok:$BASH_VERSION"'],
    )
    assert sync_res.returncode == 0, sync_res.stderr.decode(errors="replace")
    sync_data = json.loads(sync_res.stdout.decode("utf-8"))
    assert sync_data["truncated"] is False
    assert "sync_cli_ok:" in sync_data["stdout"]
    assert sync_data["stdout"].strip().split(":", 1)[1] != ""

    trunc_res = run_opsctl(
        binaries.opsctl,
        [*common, "-j", "exec", "--no-stream", "--", "dd if=/dev/zero bs=1024 count=80 2>/dev/null | tr '\\0' 'A'"],
    )
    assert trunc_res.returncode == 0, trunc_res.stderr.decode(errors="replace")
    trunc_data = json.loads(trunc_res.stdout.decode("utf-8"))
    assert trunc_data["truncated"] is True

    # 3a. -j exec sanitizes invalid/truncated UTF-8 and NUL identically in stream and --no-stream modes
    dirty_cmd = "printf 'ok-\\344\\270\\377\\000-\\344\\270\\255'; printf 'err-\\344\\270\\000' >&2"
    expected_out = "ok-\ufffd\ufffd\ufffd\ufffd-\u4e2d"
    expected_err = "err-\ufffd\ufffd\ufffd"

    stream_dirty_res = run_opsctl(binaries.opsctl, [*common, "-j", "exec", "--", dirty_cmd])
    assert stream_dirty_res.returncode == 0, stream_dirty_res.stderr.decode(errors="replace")
    stream_dirty = json.loads(stream_dirty_res.stdout.decode("utf-8"))

    sync_dirty_res = run_opsctl(binaries.opsctl, [*common, "-j", "exec", "--no-stream", "--", dirty_cmd])
    assert sync_dirty_res.returncode == 0, sync_dirty_res.stderr.decode(errors="replace")
    sync_dirty = json.loads(sync_dirty_res.stdout.decode("utf-8"))

    assert sync_dirty["stdout"] == expected_out
    assert sync_dirty["stderr"] == expected_err
    if proto == "ws":
        assert stream_dirty["stdout"] == sync_dirty["stdout"]
        assert stream_dirty["stderr"] == sync_dirty["stderr"]
    else:
        combined = stream_dirty["stdout"] + stream_dirty["stderr"]
        assert expected_out in combined
        assert expected_err in combined

    stdin_res = run_opsctl(
        binaries.opsctl,
        [*common, "exec", "-f", "-"],
        stdin_data=b"echo from_stdin_script_ok\n",
    )
    assert stdin_res.returncode == 0
    assert "from_stdin_script_ok" in stdin_res.stdout.decode()

    # 3b. binary stdin forwarding (-i) & simulated interactive shell (cwd + env persistence)
    stdin_blob = os.urandom(256 * 1024)
    bin_stdin_res = run_opsctl(
        binaries.opsctl,
        [*common, "exec", "-i", "--", "cat"],
        stdin_data=stdin_blob,
        timeout=60.0,
    )
    if proto == "ws":
        assert bin_stdin_res.returncode == 0, bin_stdin_res.stderr.decode(errors="replace")
        assert bin_stdin_res.stdout == stdin_blob
    else:
        assert bin_stdin_res.returncode != 0
        assert "WebSocket" in bin_stdin_res.stderr.decode(errors="replace")
        text_stdin = b"hello_http_stdin_line_1\nhello_http_stdin_line_2\n"
        txt_stdin_res = run_opsctl(
            binaries.opsctl,
            [*common, "exec", "-i", "--", "cat"],
            stdin_data=text_stdin,
            timeout=60.0,
        )
        assert txt_stdin_res.returncode == 0, txt_stdin_res.stderr.decode(errors="replace")
        assert txt_stdin_res.stdout == text_stdin

    sub_name = f"shell_sub_{proto}"
    shell_res = run_opsctl(
        binaries.opsctl,
        [*common, "shell", "--cwd", "/workspace/jail"],
        stdin_data=(
            f"pwd\nexport CLI_SHELL_VAR=ok_{proto}\n"
            f"echo VAR=$CLI_SHELL_VAR\nmkdir -p /workspace/jail/{sub_name}\n"
            f"cd {sub_name}\npwd\nexit\n"
        ).encode("utf-8"),
        timeout=60.0,
    )
    assert shell_res.returncode == 0, shell_res.stderr.decode(errors="replace")
    shell_out = shell_res.stdout.decode(errors="replace")
    assert "/workspace/jail" in shell_out
    assert f"VAR=ok_{proto}" in shell_out
    assert f"/workspace/jail/{sub_name}" in shell_out

    # 4. put / get large file (>=5MB) + mode + --no-overwrite
    big_src = compose_harness.local_dir / f"cli_big_{proto}.bin"
    expected_size = 5 * 1024 * 1024 + 321
    expected_sha = write_random_file(big_src, expected_size)
    remote_path = f"/workspace/jail/cli_big_{proto}.bin"

    put_res = run_opsctl(
        binaries.opsctl,
        [*common, "put", str(big_src), remote_path, "--mode", "0755"],
        timeout=60.0,
    )
    assert put_res.returncode == 0, put_res.stderr.decode(errors="replace")
    jail_file = compose_harness.jail_dir / f"cli_big_{proto}.bin"
    assert hash_file(jail_file) == (expected_size, expected_sha)
    assert (os.stat(jail_file).st_mode & 0o777) == 0o755

    small_src = compose_harness.local_dir / f"small_{proto}.bin"
    small_src.write_bytes(b"overwrite-check")
    no_ov_res = run_opsctl(
        binaries.opsctl,
        [*common, "put", str(small_src), remote_path, "--no-overwrite"],
    )
    assert no_ov_res.returncode != 0

    big_dst = compose_harness.local_dir / f"cli_back_{proto}.bin"
    get_res = run_opsctl(
        binaries.opsctl,
        [*common, "get", remote_path, str(big_dst)],
        timeout=60.0,
    )
    assert get_res.returncode == 0, get_res.stderr.decode(errors="replace")
    assert hash_file(big_dst) == (expected_size, expected_sha)

    # 5. status / log --follow / kill via background tasks
    async with DirectClient(base_url, TEST_TOKEN, transport=proto) as client:  # type: ignore[arg-type]
        follow_task = await client.spawn(
            "echo follow_line_1; sleep 0.8; echo follow_line_2",
            stdin_eof=True,
        )
        follow_res = await asyncio.to_thread(
            run_opsctl,
            binaries.opsctl,
            [*common, "log", follow_task.task_id, "--follow"],
        )
        assert follow_res.returncode == 0, follow_res.stderr.decode(errors="replace")
        follow_out = follow_res.stdout.decode()
        assert "follow_line_1" in follow_out
        assert "follow_line_2" in follow_out
        follow_done = await follow_task.wait()
        assert follow_done.exit_code == 0

        task = await client.spawn("echo task_started; sleep 30", stdin_eof=True)
        await asyncio.sleep(0.3)

        st_res = run_opsctl(binaries.opsctl, [*common, "-j", "status", task.task_id])
        assert st_res.returncode == 0, st_res.stderr.decode(errors="replace")
        st_data = json.loads(st_res.stdout.decode("utf-8"))
        assert st_data["task_id"] == task.task_id
        assert st_data["status"] == "running"

        log_res = run_opsctl(binaries.opsctl, [*common, "log", task.task_id])
        assert log_res.returncode == 0, log_res.stderr.decode(errors="replace")
        assert "task_started" in log_res.stdout.decode()

        kill_res = run_opsctl(binaries.opsctl, [*common, "kill", task.task_id])
        assert kill_res.returncode == 0, kill_res.stderr.decode(errors="replace")

        wait_res = await task.wait()
        assert wait_res.reason == "killed"

        # 6. Python DirectClient streaming callbacks, incremental write_stdin, BytesIO/AsyncIterator
        #    file transfers, special UTF-8/URL path characters, and .tmp cleanup
        cb_out: list[bytes] = []
        cb_err: list[bytes] = []
        cb_res = await client.exec(
            "echo py_cb_out && echo py_cb_err >&2",
            on_stdout=cb_out.append,
            on_stderr=cb_err.append,
        )
        assert cb_res.exit_code == 0
        assert b"py_cb_out" in b"".join(cb_out)
        if proto == "ws":
            assert b"py_cb_err" in b"".join(cb_err)
        else:
            assert b"py_cb_err" in b"".join(cb_out + cb_err)

        stdin_task = await client.spawn("cat", stdin_eof=False)
        await stdin_task.write_stdin(b"alpha-", eof=False)
        await stdin_task.write_stdin(b"beta\n", eof=True)
        streamed_chunks: list[str] = []
        async for chunk in stdin_task.output():
            streamed_chunks.append(chunk.text)
        stdin_done = await stdin_task.wait()
        assert stdin_done.exit_code == 0
        assert "alpha-beta" in "".join(streamed_chunks)

        stream_payload = os.urandom(180_000)
        stream_sha = hashlib.sha256(stream_payload).hexdigest()

        # BytesIO upload & download
        bio_remote = f"/workspace/jail/py_bio_{proto}.bin"
        put_bio = await client.put_file(io.BytesIO(stream_payload), bio_remote)
        assert put_bio.size == len(stream_payload)
        bio_out = io.BytesIO()
        get_bio = await client.get_file(bio_remote, bio_out)
        assert get_bio.size == len(stream_payload)
        assert bio_out.getvalue() == stream_payload

        # AsyncIterator (>64 KiB chunk) upload
        async def _chunk_gen() -> AsyncIterator[bytes]:
            for pos in range(0, len(stream_payload), 70_000):
                await asyncio.sleep(0)
                yield stream_payload[pos : pos + 70_000]

        ai_remote = f"/workspace/jail/py_asynciter_{proto}.bin"
        put_ai = await client.put_file(_chunk_gen(), ai_remote)
        assert put_ai.size == len(stream_payload)
        assert hash_file(compose_harness.jail_dir / f"py_asynciter_{proto}.bin") == (
            len(stream_payload),
            stream_sha,
        )

        # Special UTF-8 & URL-reserved characters in path
        special_name = f"测试 文件+a&b%20_py_{proto}.bin"
        special_data = f"special-py-{proto}-payload".encode("utf-8")
        special_remote = f"/workspace/jail/{special_name}"
        put_sp = await client.put_file(io.BytesIO(special_data), special_remote)
        assert put_sp.size == len(special_data)
        assert (compose_harness.jail_dir / special_name).read_bytes() == special_data
        sp_out = io.BytesIO()
        get_sp = await client.get_file(special_remote, sp_out)
        assert get_sp.size == len(special_data)
        assert sp_out.getvalue() == special_data

    # Verify zero leftover .tmp files in agent jail and local scratch dir
    for check_dir in (compose_harness.jail_dir, compose_harness.local_dir):
        leftovers = [str(p.relative_to(check_dir)) for p in check_dir.rglob("*.tmp")]
        assert leftovers == [], f"leftover .tmp files in {check_dir}: {leftovers}"


@pytest.mark.parametrize("proto", ["http", "ws"])
async def test_mtls_direct_positive_and_negative(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
    proto: str,
) -> None:
    compose_harness.up(["tls"])
    host, port = compose_harness.service_endpoint("agent-tls", 8443)
    await wait_tcp(host, port)
    tls_url = f"https://{host}:{port}"

    pki = compose_harness.pki
    valid_tls = [
        "-H", tls_url,
        "-t", TEST_TOKEN,
        "--proto", proto,
        "--tls-ca", str(pki.ca_crt),
        "--tls-cert", str(pki.client_crt),
        "--tls-key", str(pki.client_key),
    ]

    # Positive mTLS ping, exec, and file roundtrip
    ping_res = run_opsctl(binaries.opsctl, [*valid_tls, "ping"])
    assert ping_res.returncode == 0, ping_res.stderr.decode(errors="replace")

    exec_res = run_opsctl(binaries.opsctl, [*valid_tls, "exec", "--", "echo", f"mtls_{proto}_ok"])
    assert exec_res.returncode == 0, exec_res.stderr.decode(errors="replace")
    assert f"mtls_{proto}_ok" in exec_res.stdout.decode()

    payload_src = compose_harness.local_dir / f"mtls_{proto}.bin"
    expected_sha = write_random_file(payload_src, 512 * 1024 + 17)
    remote_path = f"/workspace/jail/mtls_{proto}.bin"
    assert run_opsctl(binaries.opsctl, [*valid_tls, "put", str(payload_src), remote_path]).returncode == 0
    payload_dst = compose_harness.local_dir / f"mtls_back_{proto}.bin"
    assert run_opsctl(binaries.opsctl, [*valid_tls, "get", remote_path, str(payload_dst)]).returncode == 0
    assert hash_file(payload_dst)[1] == expected_sha

    # Negative 1: missing client cert must be rejected by mTLS server
    no_cert_res = run_opsctl(
        binaries.opsctl,
        ["-H", tls_url, "-t", TEST_TOKEN, "--proto", proto, "--tls-ca", str(pki.ca_crt), "ping"],
        timeout=10.0,
    )
    assert no_cert_res.returncode != 0

    # Negative 2: client cert signed by untrusted CA must be rejected
    bad_client_res = run_opsctl(
        binaries.opsctl,
        [
            "-H", tls_url, "-t", TEST_TOKEN, "--proto", proto,
            "--tls-ca", str(pki.ca_crt),
            "--tls-cert", str(pki.untrusted_client_crt),
            "--tls-key", str(pki.untrusted_client_key),
            "ping",
        ],
        timeout=10.0,
    )
    assert bad_client_res.returncode != 0

    # Negative 3: client using wrong CA must reject server certificate
    bad_ca_res = run_opsctl(
        binaries.opsctl,
        [
            "-H", tls_url, "-t", TEST_TOKEN, "--proto", proto,
            "--tls-ca", str(pki.untrusted_ca_crt),
            "--tls-cert", str(pki.client_crt),
            "--tls-key", str(pki.client_key),
            "ping",
        ],
        timeout=10.0,
    )
    assert bad_ca_res.returncode != 0


async def test_root_dir_jail_enforcement(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    compose_harness.up(["direct"])
    host, port = compose_harness.service_endpoint("agent-direct", 8380)
    await wait_tcp(host, port)
    base_url = f"http://{host}:{port}"

    async with DirectClient(base_url, TEST_TOKEN, transport="http") as client:
        with pytest.raises(OpsletError) as exc_cwd:
            await client.exec("pwd", cwd="/etc")
        assert exc_cwd.value.code == ErrorCode.FORBIDDEN

        with pytest.raises(OpsletError) as exc_get:
            await client.get_file("/etc/passwd", compose_harness.local_dir / "passwd.out")
        assert exc_get.value.code == ErrorCode.FORBIDDEN

        escape_src = compose_harness.local_dir / "escape.txt"
        escape_src.write_bytes(b"escape")
        with pytest.raises(OpsletError) as exc_put:
            await client.put_file(escape_src, "/workspace/jail/../escape.txt")
        assert exc_put.value.code == ErrorCode.FORBIDDEN

    cli_escape = run_opsctl(
        binaries.opsctl,
        ["-H", base_url, "-t", TEST_TOKEN, "get", "/etc/passwd", str(compose_harness.local_dir / "cli_passwd")],
    )
    assert cli_escape.returncode != 0


async def test_dns_override_validation_and_precedence(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    compose_harness.up(["direct"])
    host, port = compose_harness.service_endpoint("agent-direct", 8380)
    await wait_tcp(host, port)

    def _run_in_container(
        bin_path: Path,
        target_name: str,
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        extra_volumes: list[str] | None = None,
        attach_network: bool = False,
        timeout: float = 15.0,
    ) -> subprocess.CompletedProcess[str]:
        cname = f"{compose_harness.project}-dns-{uuid.uuid4().hex[:6]}"
        cmd = [
            "docker", "run", "--rm", "--name", cname,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{bin_path}:/usr/local/bin/{target_name}:ro",
        ]
        if attach_network:
            cmd.extend(["--network", compose_harness.edge_network_name])
        for vol in extra_volumes or []:
            cmd.extend(["-v", vol])
        for k, v in (env or {}).items():
            cmd.extend(["-e", f"{k}={v}"])
        cmd.extend([compose_harness.agent_image, f"/usr/local/bin/{target_name}", *args])
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
            raise

    # 1. Invalid --dns / OPSLET_DNS values must be rejected at startup
    invalid_dns_values = [
        "dns.google",
        "127.0.0.1:99999",
        "http://1.1.1.1",
        "127.0.0.1\n53",
    ]
    for bad_dns in invalid_dns_values:
        cli_bad_arg = run_opsctl(
            binaries.opsctl,
            ["-H", f"http://{host}:{port}", "-t", TEST_TOKEN, "--dns", bad_dns, "ping"],
        )
        assert cli_bad_arg.returncode == 255, f"opsctl rc={cli_bad_arg.returncode} for --dns={bad_dns!r}"
        assert "invalid --dns" in cli_bad_arg.stderr.decode(errors="replace")

        cli_bad_env = run_opsctl(
            binaries.opsctl,
            ["-H", f"http://{host}:{port}", "-t", TEST_TOKEN, "ping"],
            env={"OPSLET_DNS": bad_dns},
        )
        assert cli_bad_env.returncode == 255, f"opsctl rc={cli_bad_env.returncode} for OPSLET_DNS={bad_dns!r}"
        assert "invalid --dns" in cli_bad_env.stderr.decode(errors="replace")

        agent_bad_arg = _run_in_container(
            binaries.full,
            "opslet",
            ["--listen", "https://0.0.0.0:8443", "--token", TEST_TOKEN, "--dns", bad_dns],
        )
        assert agent_bad_arg.returncode == 2, f"opslet rc={agent_bad_arg.returncode} for --dns={bad_dns!r}"
        assert "invalid --dns" in agent_bad_arg.stderr

        agent_bad_env = _run_in_container(
            binaries.full,
            "opslet",
            ["--listen", "https://0.0.0.0:8443", "--token", TEST_TOKEN],
            env={"OPSLET_DNS": bad_dns},
        )
        assert agent_bad_env.returncode == 2, f"opslet rc={agent_bad_env.returncode} for OPSLET_DNS={bad_dns!r}"
        assert "invalid --dns" in agent_bad_env.stderr

    # 2. Prove runtime DNS routing uses --dns / OPSLET_DNS (unreachable DNS fails; 127.0.0.11 succeeds)
    unreachable_cli = _run_in_container(
        binaries.opsctl,
        "opsctl",
        ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "2", "--dns", "127.0.0.1:1", "ping"],
        attach_network=True,
    )
    assert unreachable_cli.returncode != 0, "expected --dns 127.0.0.1:1 to fail DNS resolution"

    unreachable_env = _run_in_container(
        binaries.opsctl,
        "opsctl",
        ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "2", "ping"],
        env={"OPSLET_DNS": "127.0.0.1:1"},
        attach_network=True,
    )
    assert unreachable_env.returncode != 0, "expected OPSLET_DNS=127.0.0.1:1 to fail DNS resolution"

    for dns_fmt in ("127.0.0.11", "127.0.0.11:53", "udp://127.0.0.11", "udp://127.0.0.11:53"):
        ok_res = _run_in_container(
            binaries.opsctl,
            "opsctl",
            ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "5", "--dns", dns_fmt, "ping"],
            attach_network=True,
        )
        assert ok_res.returncode == 0, f"opsctl --dns {dns_fmt} failed: {ok_res.stderr}"

    env_ok_res = _run_in_container(
        binaries.opsctl,
        "opsctl",
        ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "5", "ping"],
        env={"OPSLET_DNS": "127.0.0.11"},
        attach_network=True,
    )
    assert env_ok_res.returncode == 0, f"opsctl OPSLET_DNS=127.0.0.11 failed: {env_ok_res.stderr}"

    # 3. opsctl precedence: CLI --dns > OPSLET_DNS
    cli_over_bad_env = _run_in_container(
        binaries.opsctl,
        "opsctl",
        ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "5", "--dns", "127.0.0.11", "ping"],
        env={"OPSLET_DNS": "dns.google"},
        attach_network=True,
    )
    assert cli_over_bad_env.returncode == 0, cli_over_bad_env.stderr

    cli_over_unreachable_env = _run_in_container(
        binaries.opsctl,
        "opsctl",
        ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "5", "--dns", "127.0.0.11", "ping"],
        env={"OPSLET_DNS": "127.0.0.1:1"},
        attach_network=True,
    )
    assert cli_over_unreachable_env.returncode == 0, cli_over_unreachable_env.stderr

    bad_cli_over_ok_env = _run_in_container(
        binaries.opsctl,
        "opsctl",
        ["-H", "http://agent-direct:8380", "-t", TEST_TOKEN, "--timeout", "5", "--dns", "dns.google", "ping"],
        env={"OPSLET_DNS": "127.0.0.11"},
        attach_network=True,
    )
    assert bad_cli_over_ok_env.returncode == 255
    assert "invalid --dns" in bad_cli_over_ok_env.stderr

    # 4. opslet precedence: CLI --dns > OPSLET_DNS > config file dns
    cfg_dir = compose_harness.local_dir / "dns_cfg"
    cfg_dir.mkdir(exist_ok=True)
    (cfg_dir / "valid.conf").write_text("dns=127.0.0.11\n", encoding="utf-8")
    (cfg_dir / "bad.conf").write_text("dns=dns.google\n", encoding="utf-8")
    cfg_vol = [f"{cfg_dir}:/cfg:ro"]

    # OPSLET_DNS (valid) overrides config (bad) -> passes DNS check and hits missing --tls-server-cert
    env_over_cfg_ok = _run_in_container(
        binaries.full,
        "opslet",
        ["-c", "/cfg/bad.conf", "--listen", "https://0.0.0.0:8443", "--token", TEST_TOKEN],
        env={"OPSLET_DNS": "127.0.0.11"},
        extra_volumes=cfg_vol,
    )
    assert env_over_cfg_ok.returncode == 2
    assert "invalid --dns" not in env_over_cfg_ok.stderr
    assert "--tls-server-cert" in env_over_cfg_ok.stderr

    # OPSLET_DNS (bad) overrides config (valid) -> fails with invalid --dns
    env_over_cfg_bad = _run_in_container(
        binaries.full,
        "opslet",
        ["-c", "/cfg/valid.conf", "--listen", "https://0.0.0.0:8443", "--token", TEST_TOKEN],
        env={"OPSLET_DNS": "dns.google"},
        extra_volumes=cfg_vol,
    )
    assert env_over_cfg_bad.returncode == 2
    assert "invalid --dns" in env_over_cfg_bad.stderr

    # CLI --dns (valid) overrides config (bad) and OPSLET_DNS (bad)
    cli_over_cfg_ok = _run_in_container(
        binaries.full,
        "opslet",
        ["-c", "/cfg/bad.conf", "--listen", "https://0.0.0.0:8443", "--token", TEST_TOKEN, "--dns", "127.0.0.11"],
        env={"OPSLET_DNS": "http://1.1.1.1"},
        extra_volumes=cfg_vol,
    )
    assert cli_over_cfg_ok.returncode == 2
    assert "invalid --dns" not in cli_over_cfg_ok.stderr
    assert "--tls-server-cert" in cli_over_cfg_ok.stderr

    # CLI --dns (bad) overrides config (valid) and OPSLET_DNS (valid)
    cli_over_cfg_bad = _run_in_container(
        binaries.full,
        "opslet",
        ["-c", "/cfg/valid.conf", "--listen", "https://0.0.0.0:8443", "--token", TEST_TOKEN, "--dns", "dns.google"],
        env={"OPSLET_DNS": "127.0.0.11"},
        extra_volumes=cfg_vol,
    )
    assert cli_over_cfg_bad.returncode == 2
    assert "invalid --dns" in cli_over_cfg_bad.stderr


async def test_direct_ak_sk_negative_and_cors(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify legacy Bearer rejection, wrong SK, tamper/replay, WS text frame, and CORS headers."""
    compose_harness.up(["direct"])
    host, port = compose_harness.service_endpoint("agent-direct", 8380)
    await wait_tcp(host, port)
    base_url = f"http://{host}:{port}"

    ping_body = json.dumps(
        {"v": 1, "id": "neg-1", "type": "req", "op": "sys.ping", "ts": wall_ms(), "data": {}}
    ).encode("utf-8")

    async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as http_cli:
        # 1. Legacy plaintext Bearer token must be rejected with unsigned 401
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

        # 2. Signed request succeeds once; replaying the exact nonce must fail with 401
        signed_hdrs, _ = build_http_req_headers(
            TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(ping_body), wall_ms()
        )
        signed_hdrs["Content-Type"] = "application/json"
        ok_resp = await http_cli.post("/v1/rpc", content=ping_body, headers=signed_hdrs)
        assert ok_resp.status_code == 200
        assert ok_resp.headers.get("x-opslet-sig", "").startswith("OPSLET-HMAC-SHA256 ")

        replay_resp = await http_cli.post("/v1/rpc", content=ping_body, headers=signed_hdrs)
        assert replay_resp.status_code == 401

        # 3. Tampered HTTP body must be rejected with 401
        tamper_hdrs, _ = build_http_req_headers(
            TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(ping_body), wall_ms()
        )
        tamper_hdrs["Content-Type"] = "application/json"
        tampered_body = ping_body.replace(b"neg-1", b"neg-2")
        tamper_resp = await http_cli.post("/v1/rpc", content=tampered_body, headers=tamper_hdrs)
        assert tamper_resp.status_code == 401

        # 4. CORS preflight must allow & expose AK/SK headers for browser consoles
        cors_resp = await http_cli.options(
            "/v1/rpc",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256",
            },
        )
        assert cors_resp.status_code == 204
        allow_hdrs = {h.strip().lower() for h in cors_resp.headers.get("access-control-allow-headers", "").split(",")}
        expose_hdrs = {h.strip().lower() for h in cors_resp.headers.get("access-control-expose-headers", "").split(",")}
        for expected in ("authorization", "x-opslet-ts", "x-opslet-nonce", "x-opslet-content-sha256"):
            assert expected in allow_hdrs, f"missing CORS allow header: {expected}"
        assert "x-chunk-sha256" not in allow_hdrs
        for expected in (
            "content-range",
            "x-file-mtime",
            "x-opslet-ts",
            "x-opslet-nonce",
            "x-opslet-content-sha256",
            "x-opslet-sig",
            "x-opslet-server-ts",
        ):
            assert expected in expose_hdrs, f"missing CORS expose header: {expected}"
        assert "x-chunk-sha256" not in expose_hdrs

    # 5. Wrong SK rejected on HTTP & WS (DirectClient and opsctl)
    async with DirectClient(base_url, "wrong-sk-value", transport="http") as bad_http:
        with pytest.raises(OpsletError) as exc_http:
            await bad_http.ping()
        assert exc_http.value.code == ErrorCode.UNAUTHORIZED

    with pytest.raises(OpsletError) as exc_ws:
        async with DirectClient(base_url, "wrong-sk-value", transport="ws"):
            pass
    assert exc_ws.value.code == ErrorCode.UNAUTHORIZED

    for proto in ("http", "ws"):
        bad_cli = run_opsctl(
            binaries.opsctl,
            ["-H", base_url, "-t", "wrong-sk-value", "--proto", proto, "ping"],
        )
        assert bad_cli.returncode != 0

    # 6. Direct WS rejects legacy ?token= + plaintext Text frame with close code 4401
    ws_url = f"ws://{host}:{port}/v1/ws?token={TEST_TOKEN}"
    async with websockets.connect(ws_url, open_timeout=5.0) as ws:
        await ws.send(ping_body.decode("utf-8"))
        with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_closed:
            await asyncio.wait_for(ws.recv(), timeout=5.0)
        rcvd = getattr(exc_closed.value, "rcvd", None)
        code = getattr(rcvd, "code", None) if rcvd is not None else getattr(exc_closed.value, "code", None)
        assert code == 4401


async def test_pure_ws_listen_rejects_plain_http(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify --listen ws:// serves WS clients while rejecting plain HTTP /v1/rpc with 426."""
    cname = f"{compose_harness.project}-pure-ws-{uuid.uuid4().hex[:6]}"
    net_name = f"{compose_harness.project}-wsnet"
    created_net = False
    connected_self = False
    try:
        docker_cmd = [
            "docker", "run", "-d", "--name", cname,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
        ]
        if compose_harness.self_cid:
            subprocess.run(["docker", "network", "create", net_name], check=True, capture_output=True)
            created_net = True
            subprocess.run(
                ["docker", "network", "connect", net_name, compose_harness.self_cid],
                check=True,
                capture_output=True,
            )
            connected_self = True
            docker_cmd.extend(["--network", net_name, "--network-alias", "pure-ws-node"])
        else:
            docker_cmd.extend(["-p", "127.0.0.1::8380"])
        docker_cmd.extend([
            compose_harness.agent_image,
            "/usr/local/bin/opslet",
            "--listen", "ws://0.0.0.0:8380",
            "--token", TEST_TOKEN,
            "--id", "pure-ws-node",
        ])
        subprocess.run(docker_cmd, check=True, capture_output=True, text=True)

        if compose_harness.self_cid:
            host, port = "pure-ws-node", 8380
        else:
            port_out = subprocess.check_output(
                ["docker", "port", cname, "8380"],
                text=True,
            ).strip().splitlines()[-1]
            _, mapped = port_out.rsplit(":", 1)
            host, port = "127.0.0.1", int(mapped)

        await wait_tcp(host, port)

        async with DirectClient(f"http://{host}:{port}", TEST_TOKEN, transport="ws") as client:
            info = await client.info()
            assert info["node_id"] == "pure-ws-node"
            assert "ws_srv" in info["caps"]
            assert "http_srv" not in info["caps"]
            res = await client.exec("echo pure_ws_ok")
            assert res.exit_code == 0
            assert "pure_ws_ok" in res.stdout

        ping_body = json.dumps(
            {"v": 1, "id": "ws-only-1", "type": "req", "op": "sys.ping", "ts": wall_ms(), "data": {}}
        ).encode("utf-8")
        signed_hdrs, _ = build_http_req_headers(
            TEST_TOKEN, "POST", "/v1/rpc", "", "", sha256_hex(ping_body), wall_ms()
        )
        signed_hdrs["Content-Type"] = "application/json"
        async with httpx.AsyncClient(base_url=f"http://{host}:{port}", timeout=10.0) as http_cli:
            resp = await http_cli.post("/v1/rpc", content=ping_body, headers=signed_hdrs)
            assert resp.status_code == 426
            assert resp.headers.get("upgrade", "").lower() == "websocket"

        # opsctl default auto mode against http:// URL must fall back to WS on 426
        auto_info = run_opsctl(
            binaries.opsctl,
            ["-H", f"http://{host}:{port}", "-t", TEST_TOKEN, "-j", "info"],
        )
        assert auto_info.returncode == 0, auto_info.stderr.decode(errors="replace")
        auto_info_data = json.loads(auto_info.stdout.decode("utf-8"))
        assert auto_info_data["node_id"] == "pure-ws-node"
        assert "ws_srv" in auto_info_data["caps"]
        assert "http_srv" not in auto_info_data["caps"]

        # Negative security boundaries: malformed /v1/ws upgrades and missing length stay 400/411
        async def raw_http_status_line(payload: bytes) -> str:
            reader, writer = await asyncio.open_connection(host, port)
            try:
                writer.write(payload)
                await writer.drain()
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                return line.decode("latin-1").strip()
            finally:
                writer.close()
                await writer.wait_closed()

        ws_body_line = await raw_http_status_line(
            b"GET /v1/ws HTTP/1.1\r\n"
            b"Host: pure-ws-node\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"Content-Length: 4\r\n\r\n"
            b"body"
        )
        assert ws_body_line.startswith("HTTP/1.1 400 "), ws_body_line

        ws_http10_line = await raw_http_status_line(
            b"GET /v1/ws HTTP/1.0\r\n"
            b"Host: pure-ws-node\r\n"
            b"Upgrade: websocket\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        assert ws_http10_line.startswith("HTTP/1.1 400 "), ws_http10_line

        post_no_len_line = await raw_http_status_line(
            b"POST /v1/rpc HTTP/1.1\r\n"
            b"Host: pure-ws-node\r\n\r\n"
        )
        assert post_no_len_line.startswith("HTTP/1.1 411 "), post_no_len_line
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        if connected_self and compose_harness.self_cid:
            subprocess.run(
                ["docker", "network", "disconnect", net_name, compose_harness.self_cid],
                capture_output=True,
            )
        if created_net:
            subprocess.run(["docker", "network", "rm", net_name], capture_output=True)


async def test_tls_insecure_positive_and_precedence(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify --tls-insecure / OPSLET_TLS_INSECURE against one-way HTTPS and CA precedence."""
    net_name = compose_harness.ensure_network()
    pki = compose_harness.pki
    cname = f"{compose_harness.project}-oneway-tls-{uuid.uuid4().hex[:6]}"
    try:
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--network", net_name,
            "--network-alias", "agent-tls",
            "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
            "-v", f"{compose_harness.certs_dir}:/certs:ro",
        ]
        if not compose_harness.self_cid:
            cmd.extend(["-p", "127.0.0.1::8443"])
        cmd.extend([
            compose_harness.agent_image,
            "/usr/local/bin/opslet",
            "--listen", "https://0.0.0.0:8443",
            "--tls-server-cert", "/certs/server.crt",
            "--tls-server-key", "/certs/server.key",
            "--token", TEST_TOKEN,
            "--id", "agent-oneway-tls",
        ])
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        if compose_harness.self_cid:
            host, port = "agent-tls", 8443
        else:
            port_out = subprocess.check_output(["docker", "port", cname, "8443"], text=True).strip().splitlines()[-1]
            _, mapped = port_out.rsplit(":", 1)
            host, port = "127.0.0.1", int(mapped)
        await wait_tcp(host, port)
        tls_url = f"https://{host}:{port}"

        for proto in ("http", "ws"):
            # Without --tls-ca or --tls-insecure must fail
            no_ca = run_opsctl(binaries.opsctl, ["-H", tls_url, "-t", TEST_TOKEN, "--proto", proto, "ping"], timeout=10.0)
            assert no_ca.returncode != 0

            # With --tls-insecure succeeds
            ok_flag = run_opsctl(
                binaries.opsctl,
                ["-H", tls_url, "-t", TEST_TOKEN, "--proto", proto, "--tls-insecure", "-j", "info"],
                timeout=10.0,
            )
            assert ok_flag.returncode == 0, ok_flag.stderr.decode(errors="replace")
            assert json.loads(ok_flag.stdout.decode())["node_id"] == "agent-oneway-tls"

            # With OPSLET_TLS_INSECURE=YES (case-insensitive valid bool) succeeds
            ok_env = run_opsctl(
                binaries.opsctl,
                ["-H", tls_url, "-t", TEST_TOKEN, "--proto", proto, "-j", "ping"],
                env={"OPSLET_TLS_INSECURE": "YES"},
                timeout=10.0,
            )
            assert ok_env.returncode == 0, ok_env.stderr.decode(errors="replace")

            # Coexistence: --tls-insecure takes precedence over and ignores --tls-ca
            coexist_cli = run_opsctl(
                binaries.opsctl,
                ["-H", tls_url, "-t", TEST_TOKEN, "--proto", proto, "--tls-ca", str(pki.ca_crt), "--tls-insecure", "-j", "ping"],
                timeout=10.0,
            )
            assert coexist_cli.returncode == 0, coexist_cli.stderr.decode(errors="replace")

            coexist_bad_ca_cli = run_opsctl(
                binaries.opsctl,
                ["-H", tls_url, "-t", TEST_TOKEN, "--proto", proto, "--tls-ca", "/nonexistent/ca.crt", "--tls-insecure", "-j", "ping"],
                timeout=10.0,
            )
            assert coexist_bad_ca_cli.returncode == 0, coexist_bad_ca_cli.stderr.decode(errors="replace")

        # Agent coexistence: --tls-insecure takes precedence over and ignores --tls-client-ca
        for client_ca_arg in ("/certs/ca.crt", "/certs/nonexistent-ca.crt"):
            ok_agent = subprocess.run(
                [
                    "docker", "run", "--rm",
                    "--user", f"{os.getuid()}:{os.getgid()}",
                    "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
                    "-v", f"{compose_harness.certs_dir}:/certs:ro",
                    compose_harness.agent_image,
                    "/usr/local/bin/opslet",
                    "--listen", "http://0.0.0.0:8380",
                    "--console", "https://127.0.0.1:8443",
                    "--token", TEST_TOKEN,
                    "--tls-client-ca", client_ca_arg,
                    "--tls-insecure",
                    "--check-config",
                ],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            assert ok_agent.returncode == 0, ok_agent.stderr

        # Agent allowed: --tls-server-ca (server mTLS) + --tls-insecure (outbound) coexist
        cname_co = f"{compose_harness.project}-mtls-insec-{uuid.uuid4().hex[:6]}"
        try:
            co_cmd = [
                "docker", "run", "-d", "--name", cname_co,
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--network", net_name,
                "--network-alias", "agent-sym-tls",
                "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
                "-v", f"{compose_harness.certs_dir}:/certs:ro",
            ]
            if not compose_harness.self_cid:
                co_cmd.extend(["-p", "127.0.0.1::8443"])
            co_cmd.extend([
                compose_harness.agent_image,
                "/usr/local/bin/opslet",
                "--listen", "https://0.0.0.0:8443",
                "--tls-server-ca", "/certs/ca.crt",
                "--tls-server-cert", "/certs/server.crt",
                "--tls-server-key", "/certs/server.key",
                "--tls-insecure",
                "--token", TEST_TOKEN,
                "--id", "agent-mtls-insec",
            ])
            subprocess.run(co_cmd, check=True, capture_output=True, text=True)
            if compose_harness.self_cid:
                co_h, co_p = "agent-sym-tls", 8443
            else:
                co_out = subprocess.check_output(["docker", "port", cname_co, "8443"], text=True).strip().splitlines()[-1]
                _, co_mapped = co_out.rsplit(":", 1)
                co_h, co_p = "127.0.0.1", int(co_mapped)
            await wait_tcp(co_h, co_p)
            async with DirectClient(
                f"https://{co_h}:{co_p}",
                TEST_TOKEN,
                tls_ca=pki.ca_crt,
                tls_cert=pki.client_crt,
                tls_key=pki.client_key,
            ) as cli:
                assert (await cli.info())["node_id"] == "agent-mtls-insec"
        finally:
            subprocess.run(["docker", "rm", "-f", cname_co], capture_output=True)
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


async def test_file_resume_and_quotas(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify HTTP/WS upload & download resume, --max-file-size rejection, and --max-tasks=1 quota."""
    compose_harness.up(["direct"], services=["agent-direct"])
    cname = f"{compose_harness.project}-quota-{uuid.uuid4().hex[:6]}"
    try:
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--network", compose_harness.edge_network_name,
            "--network-alias", "quota-node",
            "-v", f"{binaries.full}:/usr/local/bin/opslet:ro",
            "-v", f"{compose_harness.jail_dir}:/workspace/jail",
        ]
        if not compose_harness.self_cid:
            cmd.extend(["-p", "127.0.0.1::8380"])
        cmd.extend([
            compose_harness.agent_image,
            "/usr/local/bin/opslet",
            "--listen", "http://0.0.0.0:8380",
            "--token", TEST_TOKEN,
            "--id", "quota-node",
            "--root-dir", "/workspace/jail",
            "--max-file-size", str(2 * 1024 * 1024),
            "--max-tasks", "1",
        ])
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        if compose_harness.self_cid:
            host, port = "quota-node", 8380
        else:
            port_out = subprocess.check_output(["docker", "port", cname, "8380"], text=True).strip().splitlines()[-1]
            _, mapped = port_out.rsplit(":", 1)
            host, port = "127.0.0.1", int(mapped)
        await wait_tcp(host, port)
        base_url = f"http://{host}:{port}"

        # 1. --max-file-size enforcement on both HTTP and WS
        too_big = compose_harness.local_dir / "too_big.bin"
        write_random_file(too_big, 2 * 1024 * 1024 + 64)
        for proto in ("http", "ws"):
            async with DirectClient(base_url, TEST_TOKEN, transport=proto) as cli:  # type: ignore[arg-type]
                with pytest.raises(OpsletError) as exc_big:
                    await cli.put_file(too_big, f"/workspace/jail/too_big_{proto}.bin")
                assert exc_big.value.code == ErrorCode.BAD_REQUEST

        # 2. HTTP segmented upload resume (upload seg 0 = 1 MiB, then resume via DirectClient)
        http_size = 1024 * 1024 + 300 * 1024 + 77
        http_src = compose_harness.local_dir / "http_resume.bin"
        http_sha = write_random_file(http_src, http_size)
        st_http = os.stat(http_src)
        http_mtime_ms = int(st_http.st_mtime_ns // 1_000_000)
        http_remote = "/workspace/jail/http_resume.bin"
        seg0 = http_src.read_bytes()[: 1024 * 1024]

        init_body = json.dumps(
            {
                "path": http_remote,
                "size": http_size,
                "mtime_ms": http_mtime_ms,
                "overwrite": True,
                "segment_size": 1024 * 1024,
            }
        ).encode("utf-8")
        async with httpx.AsyncClient(base_url=base_url, timeout=30.0) as hcli:
            ih, _ = build_http_req_headers(TEST_TOKEN, "POST", "/v1/file/upload/init", "", "", sha256_hex(init_body), wall_ms())
            ih["Content-Type"] = "application/json"
            ir = await hcli.post("/v1/file/upload/init", content=init_body, headers=ih)
            assert ir.status_code == 200, ir.text
            init_data = ir.json()
            upload_id = init_data["upload_id"]
            assert init_data["offset"] == 0

            seg_path = f"/v1/file/upload/{quote(upload_id, safe='')}"
            sh, _ = build_http_req_headers(TEST_TOKEN, "PUT", seg_path, "offset=0", "", sha256_hex(seg0), wall_ms())
            sh["Content-Type"] = "application/octet-stream"
            sh["Content-Length"] = str(len(seg0))
            sr = await hcli.put(f"{seg_path}?offset=0", content=seg0, headers=sh)
            assert sr.status_code == 200, sr.text
            assert sr.json()["offset"] == len(seg0)

        # Resume from server checkpoint (offset=1 MiB) using DirectClient
        async with DirectClient(base_url, TEST_TOKEN, transport="http") as cli:
            res_up = await cli.put_file(http_src, http_remote, segment_size=1024 * 1024, resume_id=upload_id)
            assert res_up.size == http_size
            assert hash_file(compose_harness.jail_dir / "http_resume.bin") == (http_size, http_sha)

            # HTTP Range download resume
            range_off = 512 * 1024
            range_dst = compose_harness.local_dir / "http_resume_tail.bin"
            await cli.get_file(http_remote, range_dst, byte_range=(range_off, None))
            assert range_dst.read_bytes() == http_src.read_bytes()[range_off:]

        # 3. WS upload resume (send seg 0 = 256 KiB + file.seg.hash, wait seg.ack, drop WS, resume)
        ws_seg = 256 * 1024
        ws_size = ws_seg + 100 * 1024 + 33
        ws_src = compose_harness.local_dir / "ws_resume.bin"
        ws_sha = write_random_file(ws_src, ws_size)
        ws_bytes = ws_src.read_bytes()
        ws_mtime_ms = int(os.stat(ws_src).st_mtime_ns // 1_000_000)
        ws_remote = "/workspace/jail/ws_resume.bin"

        async with DirectClient(base_url, TEST_TOKEN, transport="ws") as ws_cli:
            init_resp = await ws_cli.rpc(
                "file.put.init",
                {
                    "path": ws_remote,
                    "size": ws_size,
                    "mtime_ms": ws_mtime_ms,
                    "chunk_size": 32768,
                    "segment_size": ws_seg,
                    "window": 8,
                    "overwrite": True,
                },
            )
            ws_xfer_id = init_resp["xfer_id"]
            ws_resume_id = init_resp["resume_id"]
            ws_sid = int(init_resp["stream_id"])
            seg0_data = ws_bytes[:ws_seg]
            seg_ack_ev = asyncio.Event()
            seg_ack_holder: dict[str, int] = {}

            class _SegAckSink:
                def on_ack(self, frame: Frame) -> None:
                    pass

                def on_seg_ack(self, data: dict) -> None:
                    if data.get("xfer_id") == ws_xfer_id:
                        seg_ack_holder["confirmed_offset"] = int(data.get("confirmed_offset", 0))
                        seg_ack_ev.set()

                def on_done(self, data: dict) -> None:
                    pass

                def on_abort(self, data: dict) -> None:
                    pass

                def on_disconnect(self, reason: str) -> None:
                    pass

            ws_cli._mux.stream_senders[ws_sid] = _SegAckSink()  # type: ignore[assignment]
            seq = 0
            for pos in range(0, ws_seg, 32768):
                await ws_cli._ws_send_frame(
                    Frame(kind=StreamKind.FILE_CHUNK, stream_id=ws_sid, seq=seq, payload=seg0_data[pos : pos + 32768])
                )
                seq += 1
            await ws_cli._send_control_event(
                "file.seg.hash",
                {
                    "xfer_id": ws_xfer_id,
                    "stream_id": ws_sid,
                    "seg_idx": 0,
                    "offset": 0,
                    "len": ws_seg,
                    "sha256": hashlib.sha256(seg0_data).hexdigest(),
                    "eof": False,
                },
            )
            await asyncio.wait_for(seg_ack_ev.wait(), timeout=15.0)
            assert seg_ack_holder["confirmed_offset"] == ws_seg
            # Closing DirectClient drops WS without file.abort -> agent suspends upload slot

        async with DirectClient(base_url, TEST_TOKEN, transport="ws") as ws_cli2:
            res_ws_up = await ws_cli2.put_file(
                ws_src,
                ws_remote,
                chunk_size=32768,
                segment_size=ws_seg,
                resume_id=ws_resume_id,
            )
            assert res_ws_up.size == ws_size
            assert hash_file(compose_harness.jail_dir / "ws_resume.bin") == (ws_size, ws_sha)

            # 4. WS download resume via file.get.init offset + wrong expected_size conflict
            remote_ws_mtime_ms = int(os.stat(compose_harness.jail_dir / "ws_resume.bin").st_mtime_ns // 1_000_000)
            with pytest.raises(OpsletError) as exc_conf:
                await ws_cli2.rpc(
                    "file.get.init",
                    {
                        "path": ws_remote,
                        "offset": ws_seg,
                        "expected_size": ws_size + 1,
                        "expected_mtime_ms": remote_ws_mtime_ms,
                        "chunk_size": 32768,
                        "segment_size": ws_seg,
                    },
                )
            assert exc_conf.value.code == ErrorCode.CONFLICT

            get_init = await ws_cli2.rpc(
                "file.get.init",
                {
                    "path": ws_remote,
                    "offset": ws_seg,
                    "expected_size": ws_size,
                    "expected_mtime_ms": remote_ws_mtime_ms,
                    "chunk_size": 32768,
                    "segment_size": ws_seg,
                    "window": 8,
                },
            )
            assert int(get_init["offset"]) == ws_seg
            g_sid = int(get_init["stream_id"])
            got = bytearray()
            done_get = asyncio.Event()

            class _GetChunkSink:
                async def on_chunk(self, frame: Frame) -> None:
                    if frame.kind == StreamKind.FILE_CHUNK:
                        got.extend(frame.payload)
                        await ws_cli2._ws_send_frame(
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

            ws_cli2._mux.stream_receivers[g_sid] = _GetChunkSink()  # type: ignore[assignment]
            await ws_cli2._mux.flush_early(g_sid)
            await asyncio.wait_for(done_get.wait(), timeout=15.0)
            assert bytes(got) == ws_bytes[ws_seg:]

            # 5. --max-tasks=1 quota saturation and recovery
            t1 = await ws_cli2.spawn("sleep 20", stdin_eof=True)
            try:
                with pytest.raises(OpsletError) as exc_busy:
                    await ws_cli2.exec("echo should_be_busy")
                assert exc_busy.value.code == ErrorCode.BUSY
            finally:
                await t1.kill()
                await t1.wait(timeout=10.0)
            ok_after = await ws_cli2.exec("echo quota_recovered")
            assert ok_after.exit_code == 0 and "quota_recovered" in ok_after.stdout
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
