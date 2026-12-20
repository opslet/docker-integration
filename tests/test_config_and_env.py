"""Integration tests for unified CLI, config file, and OPSLET_* environment variable system."""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from pathlib import Path

import pytest

from opslet_sdk import DirectClient, ErrorCode, OpsletError

from conftest import (
    BinarySet,
    ComposeHarness,
    TEST_TOKEN,
    run_opsctl,
    wait_tcp,
)


def _start_container(
    harness: ComposeHarness,
    spawned: list[str],
    alias: str,
    bin_path: Path,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    extra_volumes: list[str] | None = None,
    expose_port: int | None = None,
) -> tuple[str, int]:
    cname = f"{harness.project}-{alias}-{uuid.uuid4().hex[:6]}"
    cmd = [
        "docker", "run", "-d", "--name", cname,
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", harness.edge_network_name,
        "--network-alias", alias,
        "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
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
        return alias, 0
    if harness.self_cid:
        return alias, expose_port
    port_out = subprocess.check_output(
        ["docker", "port", cname, str(expose_port)],
        text=True,
    ).strip().splitlines()[-1]
    _, mapped = port_out.rsplit(":", 1)
    return "127.0.0.1", int(mapped)


def _run_agent_oneshot(
    harness: ComposeHarness,
    bin_path: Path,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    extra_volumes: list[str] | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        "docker", "run", "--rm",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{bin_path}:/usr/local/bin/opslet:ro",
    ]
    for vol in extra_volumes or []:
        cmd.extend(["-v", vol])
    for k, v in (env or {}).items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.extend([harness.agent_image, "/usr/local/bin/opslet", *args])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


async def test_opsctl_config_file_formats_and_precedence(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify opsctl -c/--config (JSON & kv), placement, exec -- boundary, and 4-level precedence."""
    compose_harness.up(["direct", "tls"])
    d_host, d_port = compose_harness.service_endpoint("agent-direct", 8380)
    t_host, t_port = compose_harness.service_endpoint("agent-tls", 8443)
    await wait_tcp(d_host, d_port)
    await wait_tcp(t_host, t_port)

    direct_url = f"http://{d_host}:{d_port}"
    tls_url = f"https://{t_host}:{t_port}"
    pki = compose_harness.pki
    cfg_dir = compose_harness.local_dir / "opsctl_cfg"
    cfg_dir.mkdir(exist_ok=True)

    # 1. key=value config with UTF-8 BOM, comments, and single/double quotes
    kv_cfg = cfg_dir / "direct.conf"
    kv_cfg.write_bytes(
        b"\xef\xbb\xbf"
        + (
            "# opsctl config comment\n"
            f'host = "{direct_url}"\n'
            f"token = '{TEST_TOKEN}'\n"
            "proto = http\n"
            "timeout = 15\n"
            "log_level = warn\n"
        ).encode("utf-8")
    )

    # -c before subcommand and after subcommand
    res_before = run_opsctl(binaries.opsctl, ["-c", str(kv_cfg), "-j", "info"])
    assert res_before.returncode == 0, res_before.stderr.decode(errors="replace")
    assert json.loads(res_before.stdout.decode())["node_id"] == "agent-direct"

    res_after = run_opsctl(binaries.opsctl, ["-j", "info", "--config", str(kv_cfg)])
    assert res_after.returncode == 0, res_after.stderr.decode(errors="replace")
    assert json.loads(res_after.stdout.decode())["node_id"] == "agent-direct"

    # exec -- boundary: '-c' after '--' must go to remote command, not opsctl
    res_exec_c = run_opsctl(
        binaries.opsctl,
        ["-c", str(kv_cfg), "exec", "--", "sh", "-c", "echo boundary_ok && ls -d /workspace/jail"],
    )
    assert res_exec_c.returncode == 0, res_exec_c.stderr.decode(errors="replace")
    assert "boundary_ok" in res_exec_c.stdout.decode()

    res_exec_dash_c = run_opsctl(
        binaries.opsctl,
        ["exec", "-c", str(kv_cfg), "--", "sh", "-c", "echo after_sub_ok"],
    )
    assert res_exec_dash_c.returncode == 0, res_exec_dash_c.stderr.decode(errors="replace")
    assert "after_sub_ok" in res_exec_dash_c.stdout.decode()

    # 2. JSON config with mTLS settings
    json_cfg = cfg_dir / "tls.json"
    json_cfg.write_text(
        json.dumps(
            {
                "host": tls_url,
                "token": TEST_TOKEN,
                "proto": "ws",
                "timeout": 20,
                "tls_ca": str(pki.ca_crt),
                "tls_cert": str(pki.client_crt),
                "tls_key": str(pki.client_key),
                "unknown_json_key_ignored": "ok",
            }
        ),
        encoding="utf-8",
    )
    res_json_tls = run_opsctl(binaries.opsctl, ["-c", str(json_cfg), "-j", "info"])
    assert res_json_tls.returncode == 0, res_json_tls.stderr.decode(errors="replace")
    assert json.loads(res_json_tls.stdout.decode())["node_id"] == "agent-tls"

    # 3. Missing / empty -c path and --json error contract
    missing_json = run_opsctl(binaries.opsctl, ["--json", "-c", str(cfg_dir / "nope.conf"), "ping"])
    assert missing_json.returncode != 0
    err_payload = missing_json.stdout.decode(errors="replace").strip() or missing_json.stderr.decode(errors="replace").strip()
    parsed_err = json.loads(err_payload)
    assert "err" in parsed_err or "error" in parsed_err

    empty_c = run_opsctl(binaries.opsctl, ["-c", "", "ping"])
    assert empty_c.returncode != 0

    # 4. 4-level precedence: default < config < env < cli
    bad_cfg = cfg_dir / "precedence.conf"
    bad_cfg.write_text(
        f"host={direct_url}\n"
        "token=wrong-cfg-token\n"
        "proto=http\n"
        "timeout=1\n"
        "log_level=info\n",
        encoding="utf-8",
    )
    # config fails with wrong token
    assert run_opsctl(binaries.opsctl, ["-c", str(bad_cfg), "ping"]).returncode != 0

    # env overrides config (token + host + TLS vars against agent-tls)
    env_tls_ok = run_opsctl(
        binaries.opsctl,
        ["-c", str(bad_cfg), "-j", "info"],
        env={
            "OPSLET_HOST": tls_url,
            "OPSLET_TOKEN": TEST_TOKEN,
            "OPSLET_PROTO": "http",
            "OPSLET_TIMEOUT": "15",
            "OPSLET_TLS_CA": str(pki.ca_crt),
            "OPSLET_TLS_CERT": str(pki.client_crt),
            "OPSLET_TLS_KEY": str(pki.client_key),
        },
    )
    assert env_tls_ok.returncode == 0, env_tls_ok.stderr.decode(errors="replace")
    assert json.loads(env_tls_ok.stdout.decode())["node_id"] == "agent-tls"

    # CLI overrides env (host back to agent-direct + token)
    cli_over_env = run_opsctl(
        binaries.opsctl,
        ["-c", str(bad_cfg), "-H", direct_url, "-t", TEST_TOKEN, "-j", "info"],
        env={
            "OPSLET_HOST": "http://127.0.0.1:1",
            "OPSLET_TOKEN": "wrong-env-token",
            "OPSLET_LOG_LEVEL": "bogus-level",
        },
    )
    # CLI --log-level overrides bogus env value too
    assert cli_over_env.returncode != 0
    cli_over_all = run_opsctl(
        binaries.opsctl,
        ["-c", str(bad_cfg), "-H", direct_url, "-t", TEST_TOKEN, "--log-level", "error", "-j", "info"],
        env={
            "OPSLET_HOST": "http://127.0.0.1:1",
            "OPSLET_TOKEN": "wrong-env-token",
            "OPSLET_LOG_LEVEL": "bogus-level",
        },
    )
    assert cli_over_all.returncode == 0, cli_over_all.stderr.decode(errors="replace")
    assert json.loads(cli_over_all.stdout.decode())["node_id"] == "agent-direct"

    # 5. Strict validation: old aliases, kebab-case keys, and invalid booleans rejected
    for bad_kv in (
        "id=legacy\n",
        "listen_addr=http://0.0.0.0:8380\n",
        "console_url=http://127.0.0.1:8080\n",
        "mqtt_url=mqtt://127.0.0.1:1883\n",
        "mqtt-user=legacy\n",
        "tls_insecure=flase\n",
        "tls_insecure=2\n",
    ):
        p = cfg_dir / "bad_kv.conf"
        p.write_text(f"host={direct_url}\ntoken={TEST_TOKEN}\n{bad_kv}", encoding="utf-8")
        r = run_opsctl(binaries.opsctl, ["-c", str(p), "ping"])
        assert r.returncode != 0, f"expected failure for opsctl kv {bad_kv!r}"

    bad_bool_json = cfg_dir / "bad_bool.json"
    bad_bool_json.write_text(
        json.dumps({"host": direct_url, "token": TEST_TOKEN, "tls_insecure": "true"}),
        encoding="utf-8",
    )
    assert run_opsctl(binaries.opsctl, ["-c", str(bad_bool_json), "ping"]).returncode != 0

    for bad_bool_env in ("flase", "2", "invalid"):
        r = run_opsctl(
            binaries.opsctl,
            ["-H", direct_url, "-t", TEST_TOKEN, "ping"],
            env={"OPSLET_TLS_INSECURE": bad_bool_env},
        )
        assert r.returncode != 0, f"expected failure for OPSLET_TLS_INSECURE={bad_bool_env!r}"
        assert "OPSLET_TLS_INSECURE" in r.stderr.decode(errors="replace")

    # OPSLET_TIMEOUT=0 / 999999 rejected
    for bad_to in ("0", "999999", "abc"):
        r = run_opsctl(
            binaries.opsctl,
            ["-H", direct_url, "-t", TEST_TOKEN, "ping"],
            env={"OPSLET_TIMEOUT": bad_to},
        )
        assert r.returncode != 0, f"expected failure for OPSLET_TIMEOUT={bad_to!r}"


async def test_opslet_config_file_env_precedence_and_node_id(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify opslet full OPSLET_* env startup, --node-id alias, 4-level precedence, and strict validation."""
    compose_harness.up(["direct"], services=["agent-direct"])
    cfg_dir = compose_harness.local_dir / "opslet_cfg"
    cfg_dir.mkdir(exist_ok=True)
    cfg_vol = [f"{cfg_dir}:/cfg:ro", f"{compose_harness.jail_dir}:/workspace/jail"]
    spawned: list[str] = []

    try:
        # 1. Pure env-driven startup + --node-id check
        h1, p1 = _start_container(
            compose_harness,
            spawned,
            "cfg-env-only",
            binaries.full,
            [],
            env={
                "OPSLET_LISTEN": "http://0.0.0.0:8380",
                "OPSLET_TOKEN": "env-only-tok",
                "OPSLET_NODE_ID": "env-only-node",
                "OPSLET_ROOT_DIR": "/workspace/jail",
                "OPSLET_MAX_FILE_SIZE": "1048576",
            },
            extra_volumes=cfg_vol,
            expose_port=8380,
        )
        await wait_tcp(h1, p1)
        async with DirectClient(f"http://{h1}:{p1}", "env-only-tok") as cli:
            assert (await cli.info())["node_id"] == "env-only-node"

        # 2. --node-id CLI alias behaves identically to --id
        h2, p2 = _start_container(
            compose_harness,
            spawned,
            "cfg-node-id-alias",
            binaries.full,
            ["--listen", "http://0.0.0.0:8380", "--token", TEST_TOKEN, "--node-id", "alias-node-42"],
            expose_port=8380,
        )
        await wait_tcp(h2, p2)
        async with DirectClient(f"http://{h2}:{p2}", TEST_TOKEN) as cli:
            assert (await cli.info())["node_id"] == "alias-node-42"

        # 3. 4-level precedence: config < env < cli (verified with JSON BOM config)
        prec_json = cfg_dir / "prec.json"
        prec_json.write_bytes(
            b"\xef\xbb\xbf"
            + json.dumps(
                {
                    "listen": "http://0.0.0.0:8380",
                    "token": "tok-cfg",
                    "node_id": "node-cfg",
                }
            ).encode("utf-8")
        )
        # config overridden by env
        h3, p3 = _start_container(
            compose_harness,
            spawned,
            "cfg-env-over-cfg",
            binaries.full,
            ["-c", "/cfg/prec.json"],
            env={"OPSLET_TOKEN": "tok-env", "OPSLET_NODE_ID": "node-env"},
            extra_volumes=cfg_vol,
            expose_port=8380,
        )
        await wait_tcp(h3, p3)
        with pytest.raises(OpsletError) as exc:
            async with DirectClient(f"http://{h3}:{p3}", "tok-cfg") as wrong_cli:
                await wrong_cli.ping()
        assert exc.value.code == ErrorCode.UNAUTHORIZED
        async with DirectClient(f"http://{h3}:{p3}", "tok-env") as env_cli:
            assert (await env_cli.info())["node_id"] == "node-env"

        # env overridden by CLI
        h4, p4 = _start_container(
            compose_harness,
            spawned,
            "cfg-cli-over-env",
            binaries.full,
            ["-c", "/cfg/prec.json", "--token", "tok-cli", "--node-id", "node-cli"],
            env={"OPSLET_TOKEN": "tok-env", "OPSLET_NODE_ID": "node-env"},
            extra_volumes=cfg_vol,
            expose_port=8380,
        )
        await wait_tcp(h4, p4)
        with pytest.raises(OpsletError) as exc:
            async with DirectClient(f"http://{h4}:{p4}", "tok-env") as wrong_cli:
                await wrong_cli.ping()
        assert exc.value.code == ErrorCode.UNAUTHORIZED
        async with DirectClient(f"http://{h4}:{p4}", "tok-cli") as cli:
            assert (await cli.info())["node_id"] == "node-cli"

        # 4. Old aliases, kebab-case keys, and invalid booleans fail at startup
        for bad_kv in (
            "id=legacy\n",
            "listen_addr=http://0.0.0.0:8380\n",
            "console_url=http://127.0.0.1:8080\n",
            "mqtt_url=mqtt://127.0.0.1:1883\n",
            "dns_server=127.0.0.11\n",
            "poll_interval_ms=5000\n",
            "mqtt-user=legacy\n",
            "tls_insecure=flase\n",
            "tls_insecure=2\n",
        ):
            p = cfg_dir / "bad_agent.conf"
            p.write_text(f"token={TEST_TOKEN}\n{bad_kv}", encoding="utf-8")
            r = _run_agent_oneshot(
                compose_harness,
                binaries.full,
                ["-c", "/cfg/bad_agent.conf"],
                extra_volumes=cfg_vol,
            )
            assert r.returncode != 0, f"expected opslet failure for kv {bad_kv!r}"

        bad_json = cfg_dir / "bad_agent.json"
        bad_json.write_text(
            json.dumps({"token": TEST_TOKEN, "tls_insecure": "true"}),
            encoding="utf-8",
        )
        r_j = _run_agent_oneshot(
            compose_harness,
            binaries.full,
            ["-c", "/cfg/bad_agent.json"],
            extra_volumes=cfg_vol,
        )
        assert r_j.returncode != 0

        for bad_bool_env in ("flase", "2", "invalid"):
            r_b = _run_agent_oneshot(
                compose_harness,
                binaries.full,
                ["--listen", "http://0.0.0.0:8380", "--token", TEST_TOKEN],
                env={"OPSLET_TLS_INSECURE": bad_bool_env},
            )
            assert r_b.returncode != 0, f"expected failure for OPSLET_TLS_INSECURE={bad_bool_env!r}"
    finally:
        for cname in spawned:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
