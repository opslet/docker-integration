"""End-to-end Docker integration tests for @opslet/sdk (sdk-js) against real opslet,
Nginx, and Mosquitto containers.

Covers:
1. DirectClient over HTTP, WS, and auto transports (auth negative, exec/spawn/stdin/kill,
   0B & >1 MiB files, Readable/AsyncIterable/Writable streams, special UTF-8 paths,
   optional payload encryption, and bidirectional anti-downgrade).
2. ConsoleHub + attachToServer reverse HTTP (long-poll) & reverse WS with host route
   coexistence, per-node encryptProvider (plaintext + encrypted nodes coexisting),
   >1 MiB bidirectional file & stream transfers, and mismatched agent rejection.
3. ConsoleHub + MqttBridge against real Mosquitto (auth, multi-controller concurrency,
   >1 MiB file transfers, transparent AUTH_RESET recovery on agent restart, payload
   encryption + anti-downgrade, and real LWT offline notification on SIGKILL).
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

import pytest

from conftest import (
    BinarySet,
    ComposeHarness,
    MQTT_PASS,
    MQTT_USER,
    TEST_TOKEN,
    wait_tcp,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _resolve_sdk_js_dist() -> tuple[Path, Path]:
    sdk_root = Path(os.environ.get("OPSLET_SDK_JS_ROOT", str(_REPO_ROOT / "sdk-js"))).expanduser()
    dist_index = sdk_root / "dist" / "index.js"
    dist_node_http = sdk_root / "dist" / "adapters" / "nodeHttp.js"
    if not dist_index.is_file() or not dist_node_http.is_file():
        pytest.fail(
            f"Missing built sdk-js dist artifacts at '{sdk_root / 'dist'}'. "
            f"Build sdk-js first with: (cd '{sdk_root}' && npm run build)"
        )
    return dist_index.resolve(), dist_node_http.resolve()


def _resolve_node_bin() -> str:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.fail("Node.js >= 22 is required to run sdk-js integration tests")
    return node_bin


def _assert_no_tmp_files(harness: ComposeHarness) -> None:
    for d in (harness.jail_dir, harness.local_dir):
        leftovers = [str(p.relative_to(d)) for p in d.rglob("*.tmp")]
        assert leftovers == [], f"leftover .tmp files in {d}: {leftovers}"


_DIRECT_DRIVER = r"""
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";
import { Readable, Writable } from "node:stream";
import { pathToFileURL } from "node:url";

const { DirectClient, ErrorCode, hashFileStreaming, OpsletError } = await import(
  pathToFileURL(process.env.SDK_JS_INDEX).href
);

const PLAIN_URL = process.env.PLAIN_URL;
const ENC_URL = process.env.ENC_URL;
const TOKEN = process.env.TEST_TOKEN;
const JAIL_DIR = process.env.JAIL_DIR;
const LOCAL_DIR = process.env.LOCAL_DIR;
const REMOTE_ROOT = "/workspace/jail";

async function* asyncChunkSource(buf, step = 70000) {
  for (let pos = 0; pos < buf.length; pos += step) {
    await new Promise((r) => setImmediate(r));
    yield buf.subarray(pos, Math.min(pos + step, buf.length));
  }
}

function makeBufferWritable() {
  const chunks = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(chunk));
      cb();
    },
  });
  return { stream, toBuffer: () => Buffer.concat(chunks) };
}

async function writeRandomFile(filePath, size) {
  const hash = crypto.createHash("sha256");
  const fh = await fsp.open(filePath, "w");
  try {
    let rem = size;
    while (rem > 0) {
      const chunk = crypto.randomBytes(Math.min(262144, rem));
      await fh.write(chunk);
      hash.update(chunk);
      rem -= chunk.length;
    }
  } finally {
    await fh.close();
  }
  return hash.digest("hex");
}

async function assertNoTmpFiles(...dirs) {
  for (const dir of dirs) {
    const entries = await fsp.readdir(dir, { recursive: true });
    const tmps = entries.filter((e) => String(e).endsWith(".tmp"));
    assert.deepEqual(tmps, [], `leftover .tmp files in ${dir}: ${tmps.join(", ")}`);
  }
}

// 1. Plaintext DirectClient across http, ws, and auto
for (const transport of ["http", "ws", "auto"]) {
  const badClient = new DirectClient(PLAIN_URL, "bad-token", { transport });
  await assert.rejects(
    async () => badClient.ping(),
    (err) => err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED,
  );
  await badClient.close();

  const client = new DirectClient(PLAIN_URL, TOKEN, { transport });
  try {
    await client.connect();
    assert.equal(client.activeTransport, transport === "auto" ? "ws" : transport);

    const info = await client.info();
    assert.equal(info.node_id, "agent-direct");
    const ping = await client.ping();
    assert.equal(typeof ping.uptime_sec, "number");

    const subName = `sub_${transport}`;
    await fsp.mkdir(path.join(JAIL_DIR, subName), { recursive: true });
    const res = await client.exec({
      script: "pwd\necho $MY_VAR\necho err_js >&2\nexit 0\n",
      cwd: `${REMOTE_ROOT}/${subName}`,
      env: { MY_VAR: `opslet_js_${transport}` },
    });
    assert.equal(res.exitCode, 0);
    assert.equal(res.reason, "ok");
    assert.ok(res.stdout.includes(`${REMOTE_ROOT}/${subName}`));
    assert.ok(res.stdout.includes(`opslet_js_${transport}`));
    assert.ok(res.stderr.includes("err_js"));

    // spawn + incremental writeStdin + async iteration
    const task = await client.spawn({ cmd: "cat", stdinEof: false });
    await task.writeStdin("one-", false);
    await task.writeStdin("two\n", true);
    let streamed = "";
    for await (const chunk of task.output()) {
      streamed += chunk.text;
    }
    const catRes = await task.wait();
    assert.equal(catRes.exitCode, 0);
    assert.ok(streamed.includes("one-two"));

    // spawn + kill process tree
    const killTask = await client.spawn({ cmd: "sleep 30 & wait", stdinEof: true });
    await new Promise((r) => setTimeout(r, 150));
    await killTask.kill();
    const killRes = await killTask.wait();
    assert.equal(killRes.reason, "killed");

    // 0B file put & get
    const emptySrc = path.join(LOCAL_DIR, `empty_${transport}.bin`);
    await fsp.writeFile(emptySrc, Buffer.alloc(0));
    const emptyRemote = `${REMOTE_ROOT}/empty_${transport}.bin`;
    assert.equal((await client.putFile(emptySrc, emptyRemote)).size, 0);
    const emptyDst = path.join(LOCAL_DIR, `empty_dst_${transport}.bin`);
    assert.equal((await client.getFile(emptyRemote, emptyDst)).size, 0);
    assert.equal((await fsp.readFile(emptyDst)).length, 0);

    // >1 MiB file put & get + progress
    const bigSize = 1536 * 1024 + 246;
    const bigSrc = path.join(LOCAL_DIR, `big_${transport}.bin`);
    const expectedSha = await writeRandomFile(bigSrc, bigSize);
    const bigRemote = `${REMOTE_ROOT}/big_${transport}.bin`;
    const progress = [];
    const putBig = await client.putFile(bigSrc, bigRemote, {
      onProgress: (done) => progress.push(done),
    });
    assert.equal(putBig.size, bigSize);
    assert.equal(progress[progress.length - 1], bigSize);
    assert.deepEqual(await hashFileStreaming(path.join(JAIL_DIR, `big_${transport}.bin`)), {
      size: bigSize,
      sha256: expectedSha,
    });

    const bigDst = path.join(LOCAL_DIR, `big_dst_${transport}.bin`);
    const getBig = await client.getFile(bigRemote, bigDst);
    assert.equal(getBig.size, bigSize);
    assert.deepEqual(await hashFileStreaming(bigDst), {
      size: bigSize,
      sha256: expectedSha,
    });

    // Readable + AsyncIterable upload & Writable download
    const streamPayload = crypto.randomBytes(180_000);
    const streamSha = crypto.createHash("sha256").update(streamPayload).digest("hex");
    const rsRemote = `${REMOTE_ROOT}/stream_readable_${transport}.bin`;
    assert.equal(
      (await client.putFile(
        Readable.from([streamPayload.subarray(0, 70_000), streamPayload.subarray(70_000)]),
        rsRemote,
      )).size,
      streamPayload.length,
    );
    const outW = makeBufferWritable();
    assert.equal((await client.getFile(rsRemote, outW.stream)).size, streamPayload.length);
    assert.deepEqual(outW.toBuffer(), streamPayload);

    const aiRemote = `${REMOTE_ROOT}/stream_asynciter_${transport}.bin`;
    assert.equal(
      (await client.putFile(asyncChunkSource(streamPayload, 70000), aiRemote)).size,
      streamPayload.length,
    );
    assert.deepEqual(await hashFileStreaming(path.join(JAIL_DIR, `stream_asynciter_${transport}.bin`)), {
      size: streamPayload.length,
      sha256: streamSha,
    });

    // Special UTF-8 / URL characters in path
    const specialName = `测试 文件+a&b%20_${transport}.bin`;
    const specialPayload = Buffer.from(`special-path-js-${transport}-123456`);
    const specialRemote = `${REMOTE_ROOT}/${specialName}`;
    assert.equal(
      (await client.putFile(Readable.from([specialPayload]), specialRemote)).size,
      specialPayload.length,
    );
    assert.deepEqual(await fsp.readFile(path.join(JAIL_DIR, specialName)), specialPayload);
    const spOut = makeBufferWritable();
    assert.equal((await client.getFile(specialRemote, spOut.stream)).size, specialPayload.length);
    assert.deepEqual(spOut.toBuffer(), specialPayload);
  } finally {
    await client.close();
  }
}

// 2. Encrypted DirectClient (http & ws) + bidirectional anti-downgrade
for (const transport of ["http", "ws"]) {
  const encClient = new DirectClient(ENC_URL, TOKEN, { transport, encrypt: true });
  try {
    await encClient.connect();
    assert.equal((await encClient.info()).node_id, "agent-direct-enc");
    const r = await encClient.exec(`echo enc_js_${transport}`);
    assert.equal(r.exitCode, 0);
    assert.ok(r.stdout.includes(`enc_js_${transport}`));

    const bigSize = 1280 * 1024 + 99;
    const src = path.join(LOCAL_DIR, `enc_big_${transport}.bin`);
    const sha = await writeRandomFile(src, bigSize);
    const remote = `${REMOTE_ROOT}/enc_big_${transport}.bin`;
    assert.equal((await encClient.putFile(src, remote)).size, bigSize);
    const dst = path.join(LOCAL_DIR, `enc_big_dst_${transport}.bin`);
    assert.equal((await encClient.getFile(remote, dst)).size, bigSize);
    assert.deepEqual(await hashFileStreaming(dst), { size: bigSize, sha256: sha });
  } finally {
    await encClient.close();
  }

  // Plaintext client against encrypted agent must fail
  const plainToEnc = new DirectClient(ENC_URL, TOKEN, { transport, encrypt: false });
  try {
    await assert.rejects(() => plainToEnc.ping(), OpsletError);
  } finally {
    await plainToEnc.close();
  }

  // Encrypted client against plaintext agent must fail
  const encToPlain = new DirectClient(PLAIN_URL, TOKEN, { transport, encrypt: true });
  try {
    await assert.rejects(() => encToPlain.ping(), OpsletError);
  } finally {
    await encToPlain.close();
  }
}

await assertNoTmpFiles(JAIL_DIR, LOCAL_DIR);
process.stdout.write(JSON.stringify({ ok: true }) + "\n");
"""


_REVERSE_DRIVER = r"""
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import readline from "node:readline";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";

const { ConsoleHub, hashFileStreaming } = await import(
  pathToFileURL(process.env.SDK_JS_INDEX).href
);
const { attachToServer } = await import(
  pathToFileURL(process.env.SDK_JS_NODE_HTTP).href
);

const TOKEN = process.env.TEST_TOKEN;
const JAIL_DIR = process.env.JAIL_DIR;
const LOCAL_DIR = process.env.LOCAL_DIR;
const REMOTE_ROOT = "/workspace/jail";

async function* asyncChunkSource(buf, step = 60000) {
  for (let pos = 0; pos < buf.length; pos += step) {
    await new Promise((r) => setImmediate(r));
    yield buf.subarray(pos, Math.min(pos + step, buf.length));
  }
}

function makeBufferWritable() {
  const chunks = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(chunk));
      cb();
    },
  });
  return { stream, toBuffer: () => Buffer.concat(chunks) };
}

async function writeRandomFile(filePath, size) {
  const hash = crypto.createHash("sha256");
  const fh = await fsp.open(filePath, "w");
  try {
    let rem = size;
    while (rem > 0) {
      const chunk = crypto.randomBytes(Math.min(262144, rem));
      await fh.write(chunk);
      hash.update(chunk);
      rem -= chunk.length;
    }
  } finally {
    await fh.close();
  }
  return hash.digest("hex");
}

const allowedNodes = new Set([
  "js-rev-http",
  "js-rev-ws",
  "js-rev-http-enc",
  "js-rev-ws-enc",
  "js-rev-mismatch-enc",
]);

const hub = new ConsoleHub({
  secretProvider: async (nodeId) => (allowedNodes.has(nodeId) ? TOKEN : null),
  encryptProvider: async (nodeId) => nodeId.endsWith("-enc"),
  pollIntervalMs: 3000,
  longPollMs: 4000,
});

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("healthy");
    return;
  }
  res.writeHead(404);
  res.end("not found");
});
const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
await new Promise((resolve) => server.listen(0, "0.0.0.0", resolve));
const port = server.address().port;

process.stdout.write(JSON.stringify({ ready: true, port }) + "\n");

const rl = readline.createInterface({ input: process.stdin });
await new Promise((resolve) => rl.once("line", () => resolve()));
rl.close();

try {
  // Host route coexistence check
  const healthRes = await fetch(`http://127.0.0.1:${port}/health`);
  assert.equal(await healthRes.text(), "healthy");

  const nodeHttp = await hub.waitForNode("js-rev-http", 20_000);
  const nodeWs = await hub.waitForNode("js-rev-ws", 20_000);
  const nodeHttpEnc = await hub.waitForNode("js-rev-http-enc", 20_000);
  const nodeWsEnc = await hub.waitForNode("js-rev-ws-enc", 20_000);

  assert.equal(nodeHttp.transportType, "http");
  assert.equal(nodeWs.transportType, "ws");
  assert.equal(nodeHttpEnc.transportType, "http");
  assert.equal(nodeWsEnc.transportType, "ws");
  assert.equal(
    hub.listNodes().some((n) => n.nodeId === "js-rev-mismatch-enc"),
    false,
    "plaintext agent claiming encrypted node_id must be rejected",
  );

  // Verify exec, spawn+stdin+kill, 0B file, >1 MiB file, and stream transfer on all 4 reverse nodes
  const bigSize = 1536 * 1024 + 321;
  const bigSrc = path.join(LOCAL_DIR, "rev_js_big.bin");
  const bigSha = await writeRandomFile(bigSrc, bigSize);
  const emptySrc = path.join(LOCAL_DIR, "rev_js_empty.bin");
  await fsp.writeFile(emptySrc, Buffer.alloc(0));

  for (const [label, node] of [
    ["http", nodeHttp],
    ["ws", nodeWs],
    ["http_enc", nodeHttpEnc],
    ["ws_enc", nodeWsEnc],
  ]) {
    const info = await node.info();
    assert.equal(info.node_id, node.nodeId);

    const execRes = await node.exec({
      script: `echo rev_${label}\necho $EV1\necho err_${label} >&2\n`,
      env: { EV1: `VAL_${label}` },
    });
    assert.equal(execRes.exitCode, 0);
    assert.ok(execRes.stdout.includes(`rev_${label}`));
    assert.ok(execRes.stdout.includes(`VAL_${label}`));
    assert.ok(execRes.stderr.includes(`err_${label}`));

    const catTask = await node.spawn({ cmd: "cat", stdinEof: false });
    await catTask.writeStdin(`stdin-${label}-a-`, false);
    await catTask.writeStdin("b\n", true);
    const catRes = await catTask.wait();
    assert.equal(catRes.exitCode, 0);
    assert.ok(catRes.stdout.includes(`stdin-${label}-a-b`));

    const killTask = await node.spawn({ cmd: "sleep 30", stdinEof: true });
    await new Promise((r) => setTimeout(r, 150));
    await killTask.kill();
    assert.equal((await killTask.wait()).reason, "killed");

    // 0B file
    const emptyRemote = `${REMOTE_ROOT}/rev_empty_${label}.bin`;
    assert.equal((await node.putFile(emptySrc, emptyRemote)).size, 0);
    const emptyDst = path.join(LOCAL_DIR, `rev_empty_back_${label}.bin`);
    assert.equal((await node.getFile(emptyRemote, emptyDst)).size, 0);

    // >1 MiB bidirectional file
    const remoteBig = `${REMOTE_ROOT}/rev_big_${label}.bin`;
    assert.equal((await node.putFile(bigSrc, remoteBig)).size, bigSize);
    assert.deepEqual(await hashFileStreaming(path.join(JAIL_DIR, `rev_big_${label}.bin`)), {
      size: bigSize,
      sha256: bigSha,
    });
    const dstBig = path.join(LOCAL_DIR, `rev_big_back_${label}.bin`);
    assert.equal((await node.getFile(remoteBig, dstBig)).size, bigSize);
    assert.deepEqual(await hashFileStreaming(dstBig), { size: bigSize, sha256: bigSha });

    // AsyncIterable upload + Writable download
    const sData = crypto.randomBytes(150_000);
    const sRemote = `${REMOTE_ROOT}/rev_stream_${label}.bin`;
    assert.equal((await node.putFile(asyncChunkSource(sData, 60000), sRemote)).size, sData.length);
    const sOut = makeBufferWritable();
    assert.equal((await node.getFile(sRemote, sOut.stream)).size, sData.length);
    assert.deepEqual(sOut.toBuffer(), sData);
  }

  assert.equal(
    hub.listNodes().some((n) => n.nodeId === "js-rev-mismatch-enc"),
    false,
  );
  process.stdout.write(JSON.stringify({ ok: true }) + "\n");
} finally {
  await hub.close();
  await attached.detach();
  await new Promise((resolve) => server.close(() => resolve()));
}
"""


_MQTT_DRIVER = r"""
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";

const { ConsoleHub, hashFileStreaming, MqttBridge, OpsletError } = await import(
  pathToFileURL(process.env.SDK_JS_INDEX).href
);

const MQTT_URL = process.env.MQTT_URL;
const MQTT_USER = process.env.MQTT_USER;
const MQTT_PASS = process.env.MQTT_PASS;
const TOKEN = process.env.TEST_TOKEN;
const JAIL_DIR = process.env.JAIL_DIR;
const LOCAL_DIR = process.env.LOCAL_DIR;
const REMOTE_ROOT = "/workspace/jail";

async function writeRandomFile(filePath, size) {
  const hash = crypto.createHash("sha256");
  const fh = await fsp.open(filePath, "w");
  try {
    let rem = size;
    while (rem > 0) {
      const chunk = crypto.randomBytes(Math.min(262144, rem));
      await fh.write(chunk);
      hash.update(chunk);
      rem -= chunk.length;
    }
  } finally {
    await fh.close();
  }
  return hash.digest("hex");
}

const rl = readline.createInterface({ input: process.stdin });
const lines = [];
const waiters = [];
rl.on("line", (line) => {
  if (waiters.length > 0) waiters.shift()(line);
  else lines.push(line);
});
function nextLine() {
  if (lines.length > 0) return Promise.resolve(lines.shift());
  return new Promise((resolve) => waiters.push(resolve));
}
function emit(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

const hubA = new ConsoleHub({
  token: TOKEN,
  encryptProvider: (nodeId) => nodeId === "agent-mqtt-js-enc",
});
const hubB = new ConsoleHub({ token: TOKEN });
const bridgeA = new MqttBridge(hubA, MQTT_URL, {
  prefix: "opslet",
  username: MQTT_USER,
  password: MQTT_PASS,
  controllerId: "c-js-ctrl-a",
});
const bridgeB = new MqttBridge(hubB, MQTT_URL, {
  prefix: "opslet",
  username: MQTT_USER,
  password: MQTT_PASS,
  controllerId: "c-js-ctrl-b",
});

try {
  await bridgeA.start();
  await bridgeB.start();

  // 1. Two independent MqttBridge controllers share one real Mosquitto & agent-mqtt
  const nodeA = await hubA.waitForNode("agent-mqtt", 20_000);
  const nodeB = await hubB.waitForNode("agent-mqtt", 20_000);
  assert.equal(nodeA.transportType, "mqtt");
  assert.equal(nodeB.transportType, "mqtt");

  const [resA, resB] = await Promise.all([
    nodeA.exec("echo js_mqtt_ctrl_a"),
    nodeB.exec("echo js_mqtt_ctrl_b"),
  ]);
  assert.equal(resA.exitCode, 0);
  assert.ok(resA.stdout.includes("js_mqtt_ctrl_a"));
  assert.equal(resB.exitCode, 0);
  assert.ok(resB.stdout.includes("js_mqtt_ctrl_b"));

  // >1 MiB bidirectional file transfer over MQTT
  const bigSize = 1024 * 1024 + 512;
  const bigSrc = path.join(LOCAL_DIR, "mqtt_js_big.bin");
  const bigSha = await writeRandomFile(bigSrc, bigSize);
  const bigRemote = `${REMOTE_ROOT}/mqtt_js_big.bin`;
  assert.equal((await nodeA.putFile(bigSrc, bigRemote)).size, bigSize);
  assert.deepEqual(await hashFileStreaming(path.join(JAIL_DIR, "mqtt_js_big.bin")), {
    size: bigSize,
    sha256: bigSha,
  });
  const bigDst = path.join(LOCAL_DIR, "mqtt_js_big_back.bin");
  assert.equal((await nodeB.getFile(bigRemote, bigDst)).size, bigSize);
  assert.deepEqual(await hashFileStreaming(bigDst), { size: bigSize, sha256: bigSha });

  // 2. Encrypted MQTT node via hubA (encryptProvider=true) + anti-downgrade on plaintext hubB
  const encNode = await hubA.waitForNode("agent-mqtt-js-enc", 20_000);
  const encExec = await encNode.exec("echo js_mqtt_enc_ok");
  assert.equal(encExec.exitCode, 0);
  assert.ok(encExec.stdout.includes("js_mqtt_enc_ok"));
  const encRemote = `${REMOTE_ROOT}/mqtt_js_enc_big.bin`;
  assert.equal((await encNode.putFile(bigSrc, encRemote)).size, bigSize);
  const encDst = path.join(LOCAL_DIR, "mqtt_js_enc_big_back.bin");
  assert.equal((await encNode.getFile(encRemote, encDst)).size, bigSize);
  assert.deepEqual(await hashFileStreaming(encDst), { size: bigSize, sha256: bigSha });
  assert.equal(
    hubB.listNodes().some((n) => n.nodeId === "agent-mqtt-js-enc"),
    false,
    "plaintext bridge must not onboard encrypted MQTT node",
  );

  // 3. Ask pytest to restart agent-mqtt container; verify AUTH_RESET transparent recovery
  emit({ phase: "restart_agent_mqtt" });
  assert.equal(await nextLine(), "restarted");

  const deadline = Date.now() + 25_000;
  let recovered = false;
  while (Date.now() < deadline) {
    try {
      const r = await nodeA.exec("echo recovered_after_restart", { timeoutMs: 3000 });
      if (r.exitCode === 0 && r.stdout.includes("recovered_after_restart")) {
        recovered = true;
        break;
      }
    } catch {
      await new Promise((r) => setTimeout(r, 400));
    }
  }
  assert.equal(recovered, true, "MqttBridge did not self-heal after agent-mqtt restart");

  // 4. Real Mosquitto LWT on SIGKILL fails active task and fires onNodeOffline
  const lwtNode = await hubA.waitForNode("agent-mqtt-js-lwt", 20_000);
  const sleepTask = await lwtNode.spawn({ cmd: "sleep 30", stdinEof: true });
  let resolveOffline;
  const offlinePromise = new Promise((r) => {
    resolveOffline = r;
  });
  hubA.onNodeOffline((n) => {
    if (n.nodeId === "agent-mqtt-js-lwt") resolveOffline();
  });

  emit({ phase: "kill_lwt_agent" });
  assert.equal(await nextLine(), "killed");

  await Promise.race([
    offlinePromise,
    new Promise((_, rej) => setTimeout(() => rej(new Error("LWT offline timeout")), 15_000)),
  ]);
  assert.equal(lwtNode.online, false);
  await assert.rejects(() => sleepTask.wait(5000), OpsletError);

  emit({ ok: true });
} finally {
  rl.close();
  await bridgeA.stop().catch(() => {});
  await bridgeB.stop().catch(() => {});
  await hubA.close().catch(() => {});
  await hubB.close().catch(() => {});
}
"""


async def test_sdk_js_direct_http_ws_and_encryption(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify @opslet/sdk DirectClient over HTTP, WS, auto, encryption, and anti-downgrade."""
    dist_index, _ = _resolve_sdk_js_dist()
    node_bin = _resolve_node_bin()

    compose_harness.up(["direct"])
    plain_host, plain_port = compose_harness.service_endpoint("agent-direct", 8380)
    await wait_tcp(plain_host, plain_port)

    _, enc_host, enc_port = compose_harness.spawn_agent(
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

    driver = compose_harness.run_dir / f"sdk_js_direct_{uuid.uuid4().hex[:6]}.mjs"
    driver.write_text(_DIRECT_DRIVER, encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "SDK_JS_INDEX": str(dist_index),
            "PLAIN_URL": f"http://{plain_host}:{plain_port}",
            "ENC_URL": f"http://{enc_host}:{enc_port}",
            "TEST_TOKEN": TEST_TOKEN,
            "JAIL_DIR": str(compose_harness.jail_dir),
            "LOCAL_DIR": str(compose_harness.local_dir),
        }
    )
    proc = await asyncio.create_subprocess_exec(
        node_bin,
        str(driver),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=120.0)
        out_text = stdout_b.decode("utf-8", errors="replace").strip()
        err_text = stderr_b.decode("utf-8", errors="replace").strip()
        assert proc.returncode == 0, f"sdk-js direct driver failed:\nSTDOUT: {out_text}\nSTDERR: {err_text}"
        assert json.loads(out_text.splitlines()[-1])["ok"] is True
        _assert_no_tmp_files(compose_harness)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


async def test_sdk_js_reverse_http_ws_and_encryption(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify @opslet/sdk ConsoleHub + attachToServer over Reverse HTTP & WS (plain + encrypted)."""
    dist_index, dist_node_http = _resolve_sdk_js_dist()
    node_bin = _resolve_node_bin()

    driver = compose_harness.run_dir / f"sdk_js_reverse_{uuid.uuid4().hex[:6]}.mjs"
    driver.write_text(_REVERSE_DRIVER, encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "SDK_JS_INDEX": str(dist_index),
            "SDK_JS_NODE_HTTP": str(dist_node_http),
            "TEST_TOKEN": TEST_TOKEN,
            "JAIL_DIR": str(compose_harness.jail_dir),
            "LOCAL_DIR": str(compose_harness.local_dir),
        }
    )
    proc = await asyncio.create_subprocess_exec(
        node_bin,
        str(driver),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        ready_line = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
        assert ready_line, f"reverse driver exited early: {(await proc.stderr.read()).decode(errors='replace')}"
        ready = json.loads(ready_line.decode("utf-8"))
        assert ready.get("ready") is True
        hub_target = compose_harness.hub_upstream_for_nginx(int(ready["port"]))

        # Spawn 4 valid reverse agents (plain & encrypted, HTTP & WS) + 1 mismatched plaintext agent
        for alias, args in (
            (
                "js-rev-http",
                ["--console", f"http://{hub_target}", "--poll-sec", "1", "--token", TEST_TOKEN, "--id", "js-rev-http", "--root-dir", "/workspace/jail"],
            ),
            (
                "js-rev-ws",
                ["--console", f"ws://{hub_target}/v1/agent/ws", "--token", TEST_TOKEN, "--id", "js-rev-ws", "--root-dir", "/workspace/jail"],
            ),
            (
                "js-rev-http-enc",
                ["--console", f"http://{hub_target}", "--poll-sec", "1", "--token", TEST_TOKEN, "--id", "js-rev-http-enc", "--root-dir", "/workspace/jail", "--encrypt"],
            ),
            (
                "js-rev-ws-enc",
                ["--console", f"ws://{hub_target}/v1/agent/ws", "--token", TEST_TOKEN, "--id", "js-rev-ws-enc", "--root-dir", "/workspace/jail", "--encrypt"],
            ),
            (
                "js-rev-mismatch-enc",
                ["--console", f"ws://{hub_target}/v1/agent/ws", "--token", TEST_TOKEN, "--id", "js-rev-mismatch-enc", "--root-dir", "/workspace/jail"],
            ),
        ):
            compose_harness.spawn_agent(alias, binaries.full, args)

        proc.stdin.write(b"go\n")
        await proc.stdin.drain()

        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=120.0)
        out_text = stdout_b.decode("utf-8", errors="replace").strip()
        err_text = stderr_b.decode("utf-8", errors="replace").strip()
        assert proc.returncode == 0, f"sdk-js reverse driver failed:\nSTDOUT: {out_text}\nSTDERR: {err_text}"
        assert json.loads(out_text.splitlines()[-1])["ok"] is True
        _assert_no_tmp_files(compose_harness)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


async def test_sdk_js_mqtt_mosquitto_multictrl_recovery_and_encryption(
    compose_harness: ComposeHarness,
    binaries: BinarySet,
) -> None:
    """Verify @opslet/sdk MqttBridge with real Mosquitto: multi-controller, AUTH_RESET, encryption, and LWT."""
    dist_index, _ = _resolve_sdk_js_dist()
    node_bin = _resolve_node_bin()

    compose_harness.up(["mqtt", "mqtt-agents"], services=["mosquitto", "agent-mqtt"])
    mq_host, mq_port = compose_harness.service_endpoint("mosquitto", 1883)
    await wait_tcp(mq_host, mq_port)

    compose_harness.spawn_agent(
        "agent-mqtt-js-enc",
        binaries.full,
        [
            "--mqtt", "mqtt://mosquitto:1883",
            "--mqtt-user", MQTT_USER,
            "--mqtt-pass", MQTT_PASS,
            "--mqtt-prefix", "opslet",
            "--token", TEST_TOKEN,
            "--id", "agent-mqtt-js-enc",
            "--root-dir", "/workspace/jail",
            "--encrypt",
        ],
    )
    lwt_cname, _, _ = compose_harness.spawn_agent(
        "agent-mqtt-js-lwt",
        binaries.full,
        [
            "--mqtt", "mqtt://mosquitto:1883",
            "--mqtt-user", MQTT_USER,
            "--mqtt-pass", MQTT_PASS,
            "--mqtt-prefix", "opslet",
            "--token", TEST_TOKEN,
            "--id", "agent-mqtt-js-lwt",
            "--root-dir", "/workspace/jail",
        ],
    )

    driver = compose_harness.run_dir / f"sdk_js_mqtt_{uuid.uuid4().hex[:6]}.mjs"
    driver.write_text(_MQTT_DRIVER, encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "SDK_JS_INDEX": str(dist_index),
            "MQTT_URL": f"mqtt://{mq_host}:{mq_port}",
            "MQTT_USER": MQTT_USER,
            "MQTT_PASS": MQTT_PASS,
            "TEST_TOKEN": TEST_TOKEN,
            "JAIL_DIR": str(compose_harness.jail_dir),
            "LOCAL_DIR": str(compose_harness.local_dir),
        }
    )
    proc = await asyncio.create_subprocess_exec(
        node_bin,
        str(driver),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    restarted_seen = False
    lwt_killed_seen = False
    ok_seen = False
    try:
        while True:
            try:
                raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=90.0)
            except asyncio.TimeoutError:
                proc.kill()
                _, err_b = await proc.communicate()
                raise AssertionError(
                    f"sdk-js mqtt driver timed out waiting for phase; STDERR:\n{err_b.decode(errors='replace')}"
                )
            if not raw_line:
                break
            line_text = raw_line.decode("utf-8", errors="replace").strip()
            try:
                msg: dict[str, Any] = json.loads(line_text)
            except json.JSONDecodeError as exc:
                proc.kill()
                _, err_b = await proc.communicate()
                raise AssertionError(
                    f"sdk-js mqtt driver emitted non-JSON line {line_text!r}: {exc}\n"
                    f"STDERR:\n{err_b.decode(errors='replace')}"
                ) from exc
            if msg.get("phase") == "restart_agent_mqtt":
                await asyncio.to_thread(compose_harness.restart, "agent-mqtt")
                proc.stdin.write(b"restarted\n")
                await proc.stdin.drain()
                restarted_seen = True
            elif msg.get("phase") == "kill_lwt_agent":
                await asyncio.to_thread(
                    subprocess.run,
                    ["docker", "kill", "-s", "SIGKILL", lwt_cname],
                    check=True,
                    capture_output=True,
                )
                proc.stdin.write(b"killed\n")
                await proc.stdin.drain()
                lwt_killed_seen = True
            elif msg.get("ok") is True:
                ok_seen = True
                break

        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        err_text = stderr_b.decode("utf-8", errors="replace").strip()
        assert proc.returncode == 0, f"sdk-js mqtt driver failed (rc={proc.returncode}):\nSTDERR: {err_text}\nSTDOUT: {stdout_b.decode(errors='replace')}"
        assert restarted_seen, "expected restart_agent_mqtt phase to execute"
        assert lwt_killed_seen, "expected kill_lwt_agent phase to execute"
        assert ok_seen, "expected sdk-js mqtt driver to emit final ok=true marker"
        _assert_no_tmp_files(compose_harness)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
