<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">Opslet Docker Integration Test Suite</h1>

<p align="center">English | <a href="README.zh-CN.md">简体中文</a></p>

This directory provides a Docker integration test suite based on **host-side `pytest` + zero-build binary mounts**, covering real TLS/mTLS, end-to-end `opsctl` CLI workflows, Nginx reverse proxying and `internal: true` isolated network traversal, a real Mosquitto broker (including multi-controller concurrency, WebSocket port, Web Console `NodeConnection` driver, and `AUTH_RESET` recovery), and the multi-profile build trimming matrix (host Linux profiles).

## 1. Prerequisites

1. **Docker environment**: `docker` and `docker compose` (v2) installed on the host.
2. **Base images** (no package installation or source compilation happens inside containers at runtime):
   - `ubuntu:24.04` (agent runtime container, compatible with both dynamic glibc and static musl binaries)
   - `nginx:alpine` (forward/reverse proxy gateway)
   - `eclipse-mosquitto:2` (MQTT broker exposing `1883` TCP, `8883` mTLS, and `9001` WebSocket)
3. **Host tools**: `openssl` CLI (for generating temporary CA and server/client certificates during tests) and `Node.js >= 22.18` (used by `test_mqtt_mosquitto.py` and `test_payload_encryption.py` to drive `../web-console/src/client/nodeConnection.ts`, and by `test_sdk_js_interop.py` to drive built `../sdk-js/dist` artifacts; override path via `OPSLET_SDK_JS_ROOT` and build `sdk-js` first via `cd ../sdk-js && npm run build`).
4. **Host Python environment**: Create a standalone virtual environment under `docker-integration/` and install `requirements.txt` (includes `pytest`, `pytest-asyncio`, `uvicorn`, and `opslet-sdk[mqtt,crypto]`):

```bash
cd docker-integration
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# If a sibling sdk-python source directory exists locally, you can override with an editable install:
# .venv/bin/pip install -e "../sdk-python[mqtt,crypto]"
```

## 2. Required Prebuilt Binaries (Fail if Missing)

The test suite does not compile C source inside containers; instead, it bind-mounts prebuilt host binaries read-only. By default, artifacts are read from the sibling `../opslet/` directory (override the root with `OPSLET_ROOT`, or override individual binaries with their respective environment variables). **All of the following binaries must be built before running the suite (missing any one will cause test failures):**

| Purpose | Default Path (relative to `../opslet`) | Override Env Var | Build Command |
| :--- | :--- | :--- | :--- |
| Full-featured Agent (CLI / TLS / mTLS / Nginx / Mosquitto) | `build/native-full-openssl/agent/opslet` | `OPSLET_FULL_BIN` | `make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON` |
| Full-featured Control CLI | `build/native-full-openssl/cli/opsctl` | `OPSCTL_BIN` | `make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON` |
| Minimal Direct Profile | `build/native-direct-none/agent/opslet` | `OPSLET_DIRECT_BIN` | `make build PROFILE=direct` |
| Reverse HTTP Profile | `build/native-edge-http-none/agent/opslet` | `OPSLET_EDGE_HTTP_BIN` | `make build PROFILE=edge-http` |
| Reverse WS Profile | `build/native-edge-ws-none/agent/opslet` | `OPSLET_EDGE_WS_BIN` | `make build PROFILE=edge-ws` |
| IoT MQTT Profile | `build/native-iot-mqtt-none/agent/opslet` | `OPSLET_IOT_MQTT_BIN` | `make build PROFILE=iot-mqtt` |

Build all required binaries from `../opslet`:

```bash
cd ../opslet
make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON
for p in direct edge-http edge-ws iot-mqtt; do
  make build PROFILE="$p"
done
```

To build static musl binaries (requires static Mbed TLS or OpenSSL `.a` archives in the target sysroot), set `TARGET=linux-amd64` and point the environment variables to the corresponding output paths (such as `build/linux-amd64-full-mbedtls/...`):

```bash
cd ../opslet
make build TARGET=linux-amd64 PROFILE=full TLS_BACKEND=MBEDTLS MTLS=ON
for p in direct edge-http edge-ws iot-mqtt; do
  make build TARGET=linux-amd64 PROFILE="$p"
done
```

## 3. Running Tests

From `docker-integration/`:

```bash
.venv/bin/pytest -v tests
```

Run individual test modules:

```bash
.venv/bin/pytest -v tests/test_cli_and_direct.py
.venv/bin/pytest -v tests/test_config_and_env.py   # Config files on both sides, 4-level precedence, --node-id, and strict validation
.venv/bin/pytest -v tests/test_nginx_proxy.py
.venv/bin/pytest -v tests/test_mqtt_mosquitto.py   # Broker auth/prefix/mTLS/WebSocket, multi-controller concurrency & opsctl, forged packets & slot exhaustion, resume & quota
.venv/bin/pytest -v tests/test_payload_encryption.py # Optional end-to-end payload encryption across HTTP/WS/Reverse/MQTT, encrypted status/LWT & anti-downgrade
.venv/bin/pytest -v tests/test_profiles_matrix.py
.venv/bin/pytest -v tests/test_config_reload.py      # --check-config, in-process sys.reload / sys.reload.confirm, timeout auto-rollback, replay preservation & SIGHUP
.venv/bin/pytest -v tests/test_process_restart.py    # cross-platform sys.restart across HTTP/WS/Reverse/MQTT, in-place/symlink switch, preflight & SIGTERM priority
.venv/bin/pytest -v tests/test_sdk_js_interop.py     # @opslet/sdk (sdk-js) Direct/Reverse/MQTT interoperability, multi-controller, AUTH_RESET, LWT & payload encryption
```

## 4. Directory Layout

- `compose.yml`: Core topology orchestration defining `edge_net`, `agent_internal` (`internal: true` isolated network), and service mount conventions.
- `nginx/nginx.conf.template`: Nginx template covering forward HTTPS/WSS proxying (buffering disabled) and reverse `console-http` / `console-ws` proxying (with mTLS client verification).
- `mosquitto/mosquitto.conf.tmpl`: Mosquitto template enabling username/password auth (`1883`) and mandatory mTLS (`8883`).
- `tests/conftest.py`: Runtime directory management (under `.runtime/`, ignored by `.gitignore`), temporary certificate and password generation, Compose lifecycle management, host/DooD network adaptation, and failure log dumping.
