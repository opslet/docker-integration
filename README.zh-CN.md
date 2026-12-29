<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">Opslet Docker 集成测试套件</h1>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

本目录提供基于 **宿主机 `pytest` + 零构建二进制挂载** 的 Docker 集成测试，覆盖真实 TLS/mTLS、`opsctl` CLI 全链路、Nginx 反代与 `internal: true` 隔离内网穿透、真实 Mosquitto Broker（含多控制端并发、WebSocket 端口、Web 控制台 `NodeConnection` 驱动与 `AUTH_RESET` 自愈）以及多 Profile 编译裁剪矩阵（宿主机 Linux 产物）。

## 1. 前置条件

1. **Docker 环境**：宿主机已安装 `docker` 与 `docker compose`（v2）。
2. **基础镜像**（容器运行期不执行任何包安装或源码编译）：
   - `ubuntu:24.04`（Agent 运行容器，同时兼容动态 glibc 与静态 musl 产物）
   - `nginx:alpine`（正向/反向代理网关）
   - `eclipse-mosquitto:2`（MQTT Broker，暴露 `1883` TCP、`8883` mTLS、`9001` WebSocket 监听）
3. **宿主机工具**：`openssl` CLI（用于测试期生成临时 CA 与服务端/客户端证书）与 `Node.js >= 22.18`（用于驱动 `../web-console/src/client/nodeConnection.ts` 进行 MQTT-over-WS/加密验证，以及驱动已构建的 `../sdk-js/dist` 进行 `@opslet/sdk` 跨端互通验证；可通过 `OPSLET_SDK_JS_ROOT` 覆盖路径，运行前须在 `../sdk-js` 执行 `npm run build`）。
4. **宿主机 Python 环境**：在 `docker-integration/` 下创建独立虚拟环境并安装 `requirements.txt`（包含 `pytest`、`pytest-asyncio`、`uvicorn` 及 `opslet-sdk[mqtt,crypto]`）：

```bash
cd docker-integration
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 若本地已有相邻的 sdk-python 源码目录，也可覆盖为本地可编辑安装：
# .venv/bin/pip install -e "../sdk-python[mqtt,crypto]"
```

## 2. 必需的预编译二进制产物（缺失即失败）

测试套件不会在容器内编译 C 源码，而是直接以只读方式挂载宿主机已编译好的二进制。默认从相邻的 `../opslet/` 目录读取产物（可通过 `OPSLET_ROOT` 覆盖根目录，或通过单品环境变量覆盖）。**运行前必须先构建以下全部产物（任意一项缺失将直接导致测试失败）：**

| 用途 | 默认路径（相对 `../opslet`） | 覆盖环境变量 | 对应构建命令 |
| :--- | :--- | :--- | :--- |
| 全功能 Agent（CLI / TLS / mTLS / Nginx / Mosquitto） | `build/native-full-openssl/agent/opslet` | `OPSLET_FULL_BIN` | `make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON` |
| 全功能控制端 CLI | `build/native-full-openssl/cli/opsctl` | `OPSCTL_BIN` | `make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON` |
| 精简直连 Profile | `build/native-direct-none/agent/opslet` | `OPSLET_DIRECT_BIN` | `make build PROFILE=direct` |
| 反向 HTTP Profile | `build/native-edge-http-none/agent/opslet` | `OPSLET_EDGE_HTTP_BIN` | `make build PROFILE=edge-http` |
| 反向 WS Profile | `build/native-edge-ws-none/agent/opslet` | `OPSLET_EDGE_WS_BIN` | `make build PROFILE=edge-ws` |
| IoT MQTT Profile | `build/native-iot-mqtt-none/agent/opslet` | `OPSLET_IOT_MQTT_BIN` | `make build PROFILE=iot-mqtt` |

在 `../opslet` 目录一键构建全部必需产物：

```bash
cd ../opslet
make build PROFILE=full TLS_BACKEND=OPENSSL MTLS=ON
for p in direct edge-http edge-ws iot-mqtt; do
  make build PROFILE="$p"
done
```

如需构建静态 musl 产物（须在目标 sysroot 中提供 Mbed TLS 或 OpenSSL 静态归档 `.a`），可指定 `TARGET=linux-amd64` 并通过环境变量指向对应输出目录（如 `build/linux-amd64-full-mbedtls/...`）：

```bash
cd ../opslet
make build TARGET=linux-amd64 PROFILE=full TLS_BACKEND=MBEDTLS MTLS=ON
for p in direct edge-http edge-ws iot-mqtt; do
  make build TARGET=linux-amd64 PROFILE="$p"
done
```

## 3. 运行测试

在 `docker-integration/` 目录执行：

```bash
.venv/bin/pytest -v tests
```

按测试模块单独运行示例：

```bash
.venv/bin/pytest -v tests/test_cli_and_direct.py
.venv/bin/pytest -v tests/test_config_and_env.py   # 双端配置文件、四级优先级、--node-id 与严格校验
.venv/bin/pytest -v tests/test_nginx_proxy.py
.venv/bin/pytest -v tests/test_mqtt_mosquitto.py   # Broker 鉴权/前缀/mTLS/WebSocket、多控制端并发与 opsctl、伪造包与槽位耗尽、续传与配额
.venv/bin/pytest -v tests/test_payload_encryption.py # 全协议可选端到端载荷加密（直连/反向/MQTT）、加密 status/LWT 与防降级验证
.venv/bin/pytest -v tests/test_profiles_matrix.py
.venv/bin/pytest -v tests/test_config_reload.py      # --check-config、进程内 sys.reload / sys.reload.confirm、超时自动回滚、防重放保留与 SIGHUP
.venv/bin/pytest -v tests/test_process_restart.py    # 全五类传输 sys.restart、原地替换与软链切换、预检拦截、互斥守卫与外部停机优先
.venv/bin/pytest -v tests/test_sdk_js_interop.py     # @opslet/sdk（sdk-js）直连/反向/MQTT 全链路互通、多控制端、AUTH_RESET、LWT 与载荷加密
```

## 4. 目录结构说明

- `compose.yml`：核心拓扑编排，定义 `edge_net` 与 `agent_internal`（`internal: true` 隔离网）及各服务挂载约定。
- `nginx/nginx.conf.template`：Nginx 模板，覆盖正向 HTTPS/WSS 代理（关闭缓冲）与反向 `console-http` / `console-ws`（含 mTLS 客户端验证）代理。
- `mosquitto/mosquitto.conf.tmpl`：Mosquitto 模板，开启账密鉴权（`1883`）与强制 mTLS（`8883`）。
- `tests/conftest.py`：运行时目录管理（位于 `.runtime/`，已在 `.gitignore` 忽略）、临时证书与密码生成、Compose 启停、宿主机/DooD 网络自适配及失败日志转储。
