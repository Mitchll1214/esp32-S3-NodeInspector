# ESP32-S3 Node Inspector

在 ESP32-S3 开发板上长期运行的**代理节点采集与检测设备**。

设备连上 Wi-Fi 后，从你配置的 GitHub / 订阅源采集公开节点，解析并按协议分类，
做**真实连接**层面的检测（不是端口扫描），把检测结果和失败原因保存在本地
8 MB 文件系统里，通过板载 Web 后台查看和管理，可选同步到你自己的云端 API。

> 一句话：**一个插在桌上、用浏览器管、自己会定期体检代理节点的盒子。**

---

## 目录

- [它解决什么问题](#它解决什么问题)
- [能做什么 / 不能做什么](#能做什么--不能做什么)
- [硬件要求](#硬件要求)
- [五分钟上手](#五分钟上手)
- [Web 后台](#web-后台)
- [检测是怎么做的](#检测是怎么做的)
- [协议支持矩阵](#协议支持矩阵)
- [云端同步（可选）](#云端同步可选)
- [从源码构建](#从源码构建)
- [主机单元测试](#主机单元测试)
- [仓库结构](#仓库结构)
- [文档索引](#文档索引)
- [已知限制](#已知限制)
- [设计决策：与需求原文的差异](#设计决策：与需求原文的差异)

---

## 它解决什么问题

机场订阅动辄上千个节点，哪个还活着、哪个 TLS 握手就挂、哪个只是 DNS 不通，
在手机客户端里只能一个个点。这个小设备做的事是把体检**放到一个常开的小盒子里**：

- 自己按间隔去抓订阅，不需要你开着电脑；
- 对每个节点做分层检测（DNS → TCP → TLS/协议握手 → **经代理真的访问一次 HTTPS**）；
- 把 `VALID` / `TIMEOUT` / `AUTH_FAILED` / `TLS_ERROR` / `UNSUPPORTED` 这些结论和原因留下来；
- 失败节点不全删，进复检队列，后续成功可以恢复；
- 全部配置、查询都在**板子自己的 Web 页面**上，不依赖任何第三方服务。

---

## 能做什么 / 不能做什么

**能做**

| 能力 | 说明 |
| --- | --- |
| 多源采集 | 数据源全部在后台配置，固件不写死任何地址；支持 TXT / Base64 / JSON / YAML 订阅 |
| 增量抓取 | 用 ETag、Last-Modified、内容哈希判断是否变化，单源失败不影响其他源 |
| 指纹去重 | `protocol + server + port + credential + transport + security + path` 的 CRC32，跨源同一节点只留一份 |
| 分层检测 | L1 连通性 → L2 协议握手/TLS/认证 → L3 真实代理访问，只有通过 L3 才算有效 |
| 失败复检 | 失败节点按周期重回队列，不会一次超时就永久删除 |
| 本地持久化 | 节点表、检测历史、待同步队列落在 8 MB LittleFS，断电保留 |
| 板载 Web 后台 | 概览 / 节点 / 检测历史 / 数据源 / 配置五页，含登录鉴权 |
| 手动启停 | **默认 IDLE**，重启后也回到 IDLE，必须你点「开始」才会采集检测 |
| 云端同步（可选） | 拉配置、批量上传结果、断网暂存补传；空 `api_base_url` 即完全关闭 |

**不能做**

- **不做代理**。它只检测节点，不提供翻墙/转发功能，也不保存可导出的完整订阅。
- **不支持 5 GHz Wi-Fi**（ESP32-S3 只有 2.4 GHz）。
- **QUIC 系协议本机不检测**。Hysteria2 等 QUIC 节点在本机一律标 `UNSUPPORTED`，
  交由云端检测后回填；自己并不会跑 QUIC 握手。
- **没有 OTA 网页升级**。分区表预留了双 OTA 槽，但固件尚未接入上传接口，
  升级需要 USB 重烧（见 [从源码构建](#从源码构建)）。
- **不校验节点证书**（默认）：按 SNI 正常握手，证书状态作为独立字段记录，
  后台可切严格模式。

---

## 硬件要求

| 项 | 规格 |
| --- | --- |
| 开发板 | **ESP32-S3-R8N16**（必须） |
| Flash | 16 MB |
| PSRAM | **8 MB Octal**（R8 是 Octal 模式，Quad 模式会识别不到，`sdkconfig.defaults` 已固定） |
| 接口 | 板载 USB（原生 USB-Serial/JTAG 或 CH343/CP210x） |
| 供电 | USB 5V，长期运行建议带散热 |

其他 S3 板子（N4R8、N8R2 等）**跑不了**：分区表按 16 MB 规划，8 MB PSRAM 是检测
队列和解析缓存的前提。硬件细节与引脚见 [`docs/hardware/BOARD.md`](docs/hardware/BOARD.md)。

---

## 五分钟上手

### 1. 烧录

从 [Releases](../../releases) 下载 `nodeinspector-factory-16MB.bin`（或按
[从源码构建](#从源码构建) 自己生成）：

```sh
pip install esptool
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x0 nodeinspector-factory-16MB.bin
```

`<PORT>`：Windows 如 `COM3`，macOS 如 `/dev/cu.usbserial-*`，Linux 如 `/dev/ttyUSB0`。
进下载模式：按住 **BOOT** → 点一下 **RST** → 松开 **BOOT**。烧完按 **RST** 启动。

### 2. 配网

1. 设备广播**开放热点**，SSID 形如 `NodeInspector-3F2A`（无密码）；
2. 连上后打开 <http://192.168.4.1>，填 Wi-Fi 名称/密码与**后台管理密码**；
3. 保存后设备**立即**切到 STA 连接，热点关闭，无需重启；
4. 在同一网段访问 `http://<设备IP>/`，用刚设的密码登录。

### 3. 添加数据源并开始

1. 「数据源」页 → 添加订阅地址（GitHub Raw / TXT / Base64 / JSON / YAML 均可）；
2. 点「立即抓取」拉一次，回到「节点」页看解析结果；
3. 点「开始」，设备进入采集与检测循环。

设备不会自己启动——上电永远是 IDLE。

---

## Web 后台

后端是编译进固件的单页应用（无外部 CDN 依赖，离线可用），默认端口 80，
登录后持有会话 Cookie。

| 页签 | 内容 |
| --- | --- |
| **概览** | 运行状态（IDLE/RUNNING）、IP、RSSI、固件版本、采集/检测统计、内存 |
| **节点** | 节点表分页（状态、协议、地址、延迟、成功/失败次数）、筛选与手动重检 |
| **检测历史** | 按时间的检测记录，含 `via`（`device` 本机 / `cloud` 云端回填）与失败原因 |
| **数据源** | 增删改订阅、优先级、抓取间隔、上限，单源手动抓取与错误信息 |
| **配置** | Wi-Fi、后台密码、批次大小、并发、超时、复检周期、云端地址与令牌、协议开关 |

主要 API（全部 JSON，除登录外需要会话）：

```text
POST /api/login          POST /api/logout
GET  /api/state          POST /api/control/start   POST /api/control/stop
GET  /api/config         POST /api/config
GET  /api/sources        POST /api/sources         POST /api/sources/fetch
GET  /api/collect
GET  /api/nodes          POST /api/nodes
GET  /api/checks         POST /api/checks/run
GET  /api/cloud          POST /api/cloud/sync      POST /api/cloud/pull
```

---

## 检测是怎么做的

**分层，逐级加码；只有 L3 通过才进有效库。**

```text
采集 ─→ 解析 ─→ 指纹去重 ─→ 待检测队列
                                 │
                                 ├─ L1  DNS 解析 + TCP（UDP 用于 QUIC 类）
                                 │      失败 → NETWORK_ERROR / DNS_ERROR
                                 ├─ L2  TLS 握手（带正确 SNI）+ 协议认证
                                 │      失败 → TLS_ERROR / AUTH_FAILED / PROTOCOL_ERROR
                                 └─ L3  经该代理真实请求 HTTPS 测试地址并校验响应
                                        失败 → PROXY_ERROR / REMOTE_ERROR
                                        通过 → VALID
```

关键点：

- **不是端口扫描**。L3 会真的建立代理隧道、发出 HTTP 请求、读回响应。
- **`UNSUPPORTED ≠ INVALID`**。这台设备做不到的（REALITY、gRPC、XHTTP、KCP、QUIC）
  标为不支持，不算节点失效，也不被删除。
- **默认参数**：批次 100、并发 1、超时 12 s、失败复检 2 次、复检间隔 45 min，
  全部可在后台调整。
- **调度节拍**：采集与检测分离，检测器有独立任务循环，单个节点超时只影响自己。
- **纯 C 核心**：判定逻辑在 `components/nodeinsp_core`，零 ESP-IDF 依赖，
  能在 PC 上逐条断言（见[主机单元测试](#主机单元测试)）。

状态取值：`PENDING` `CHECKING` `VALID` `RETEST` `INVALID` `UNSUPPORTED`
`CONFIG_ERROR` `NETWORK_ERROR` `AUTH_FAILED` `TIMEOUT` `TLS_ERROR` `REMOTE_ERROR`。

---

## 协议支持矩阵

| 协议 | 解析 | 本机检测 | 说明 |
| --- | --- | --- | --- |
| **VLESS** | ✅ | ✅ TCP / TLS / WS / WS+TLS | UUID 认证、SNI、WS Path、真实 L3 访问 |
| **Trojan** | ✅ | ✅ TLS | 密码认证、SNI、TCP 代理转发、区分密码错/TLS 错/超时 |
| **VMess** | ✅ | ✅ AEAD / TCP / WS / TLS | AEAD 帧层自实现，含响应流校验 |
| **Hysteria2** | ✅ | ⛔ 转云端 | QUIC 本机不做，标 `UNSUPPORTED`，结果由云端回填后写回本地 |

被明确判为 `UNSUPPORTED`（不是失效）的模式：**REALITY**、**gRPC**、**XHTTP /
SplitHTTP**、**KCP/mKCP**、任何 QUIC 传输。这些节点的解析信息仍会保存，
只是本机不给结论。

---

## 云端同步（可选）

不配也能完整使用。配上之后，设备经 HTTPS 与你的服务端交互，统一前缀
`/api/v1/device`：

| 接口 | 用途 |
| --- | --- |
| `GET config` | 拉系统配置、数据源表、待执行任务 |
| `POST nodes` | 上传节点统计（按 `(device, seq)` 幂等） |
| `POST checks` | 上传检测结果（幂等） |
| `POST heartbeat` | 上报运行状态 |
| `GET checks` | 拉云端检测结果（Hysteria2 等 QUIC 节点），合并进本地表 |

约定：`Authorization: Bearer <token>`，服务端只存 `sha256(token)`；请求体上限
64 KB、单批上限 100 条；`2xx` 成功、`408/429/5xx`/断网指数退避重试（15 s 起，
上限 900 s，最多 5 次）、其余 `4xx` 永久丢弃，避免毒化行堵住队列。

仓库里带了一套可直接部署的参考后端：**Cloudflare Workers + D1**，零依赖无框架。

```sh
cd cloud/worker
npm install
npx wrangler d1 create nodeinspector         # 把 database_id 填进 wrangler.toml
npx wrangler d1 execute nodeinspector --file=../schema.sql --remote
npx wrangler deploy
```

然后在「配置」页填 `api_base_url` 与 `api_token`。完整契约见
[`docs/api/CLOUD_API.md`](docs/api/CLOUD_API.md)，部署步骤与令牌登记见
[`docs/cloud/DEPLOY.md`](docs/cloud/DEPLOY.md)。**固件只认 HTTP 契约**，
换 Supabase / 自建服务同样可用。

---

## 从源码构建

### 方式一：GitHub Actions（推荐，不用装工具链）

在 Actions 页面选「固件构建与发布」→ **Run workflow**，**不需要填版本号**：
版本号自动取 **`v1.0-<7 位提交短 SHA>`**（如 `v1.0-0754e1c`），同时作为
Release tag 与固件内的版本号（真机 `/api/version` 可见）。同一提交重复构建会
覆盖同名 Release，不同提交各留一个，历史全部保留。

构建只手动触发：push / PR / 打 tag 都不会自动跑固件构建，避免未经确认就发出固件。

产物说明：

| 文件 | 用途 |
| --- | --- |
| `nodeinspector-factory-16MB.bin` | **整片烧录（USB）**：0x0 起、填满 16 MB 的合并镜像 |
| `nodeinspector-ota.bin` | 仅应用分区，为后续 Web OTA 在线升级预留（当前固件还没有上传接口） |
| `nodeinspector.elf` / `nodeinspector.map` | 崩溃 backtrace 地址反解 |
| `build-info.txt` | 版本、提交、IDF 版本、构建序号 |

不再产出分片 `bootloader.bin` 等单体 bin 与 `flasher_args.json`：内容已全部
包含在 factory 镜像里。

### 方式二：本地 ESP-IDF

需要 **ESP-IDF v5.5.x**（LTS）。

```sh
cd firmware
rm -f sdkconfig sdkconfig.old      # 从 sdkconfig.defaults 重新生成
idf.py set-target esp32s3
# 版本号与 CI 规则一致：v1.0-<7 位短 SHA>；不传时会落到默认值 "1"。
export NI_GIT_COMMIT="$(git rev-parse --short=7 HEAD)"
idf.py -DPROJECT_VER="v1.0-$NI_GIT_COMMIT" build
idf.py -p <PORT> flash monitor
```

> 重烧 factory 合并镜像会覆盖 `nvs`（Wi-Fi 凭据、后台密码、数据源、云端设置）
> 和 `storage`（节点表、检测历史、同步队列），等于恢复出厂。

Flash 布局（`firmware/partitions.csv`）：

| 分区 | 偏移 | 大小 | 用途 |
| --- | --- | --- | --- |
| `nvs` | 0x9000 | 24 KB | Wi-Fi、后台密码、数据源、协议开关、云端设置 |
| `otadata` | 0xf000 | 8 KB | OTA 选择器 |
| `phy_init` | 0x11000 | 4 KB | RF 校准 |
| `ota_0` / `ota_1` | 0x20000 / 0x3a0000 | 各 3.5 MB | 双应用槽（固件 + 内嵌前端） |
| `storage` | 0x720000 | 8.81 MB | LittleFS：节点表、检测历史、同步队列 |

---

## 主机单元测试

纯 C 核心不依赖 ESP-IDF，任何 C11 编译器都能跑整套回归——这是本项目
"检测判定必须能被证明"的落地方式。

```sh
sh tools/host_test.sh              # 自动找 cc / gcc / clang
CC=/path/to/gcc sh tools/host_test.sh
```

- 编译选项：`-std=c11 -O1 -Wall -Wextra -Werror`
- 目标文件写入 `$TMPDIR`，不污染仓库
- 当前结果：**17 个套件 / 1829 个断言 / 0 失败**（测试源文件 15 个，均由 `tools/host_test.sh` 逐个编译运行）

覆盖：JSON 解析、订阅解析（TXT/Base64/JSON/YAML）、节点模型与指纹、状态机、
调度、缓存、检测判定、L3、VLESS 帧、Trojan 帧、VMess AEAD 帧、云端契约、
以及 `tests/corpus/` 下的真实订阅语料对照。

逐阶段记录见 [`docs/testing/`](docs/testing/)。

---

## 仓库结构

```text
firmware/
├── CMakeLists.txt              # ESP-IDF 工程入口
├── partitions.csv              # 16 MB 分区表（双 OTA + 8 MB LittleFS）
├── sdkconfig.defaults          # R8N16 默认配置（Octal PSRAM、16 MB flash）
├── components/nodeinsp_core/   # ★ 纯 C 核心：零 IDF 依赖，可主机测试
│   ├── include/nodeinsp/       #   json / subparse / node / check / l3 / sched
│   │                           #   vless / trojan / vmess / cloud / cache ...
│   ├── src/
│   └── test/                   #   15 个主机测试套件
└── main/                       # 设备层：Wi-Fi、TLS、HTTP、存储、Web、云端、检测器
    ├── app_main.c
    ├── ni_wifi.cpp  ni_tls.c  ni_http_client.cpp  ni_fetch.c
    ├── ni_store.cpp  ni_config.c  ni_state.c
    ├── ni_collector.c  ni_checker.c  ni_checker_exec.c  ni_cloud.c
    └── ni_web.cpp              # 内置 SPA + JSON API
cloud/
├── worker/src/index.js         # 参考后端（Cloudflare Workers + D1）
├── worker/wrangler.toml
├── worker/scripts/enroll.sh    # 设备令牌登记
└── schema.sql                  # 建表 + 协议初始行
tests/corpus/                   # 真实订阅语料与期望结果
tools/host_test.sh              # 主机测试入口
docs/
├── requirements/               # PRD 归档 + 决策记录（差异以此为准）
├── architecture/               # 设计与可行性
├── hardware/                   # 板子与分区
├── api/                        # 云端 API 契约
├── cloud/                      # 后端部署
└── testing/                    # 各阶段测试记录 + CI 构建/烧录说明
.github/workflows/firmware.yml  # 主机测试 + 固件构建 + Release
```

---

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [`docs/requirements/PRD.md`](docs/requirements/PRD.md) | 需求原文归档（开发依据） |
| [`docs/requirements/DECISIONS.md`](docs/requirements/DECISIONS.md) | **与 PRD 的差异及确认来源**，冲突时以此为准 |
| [`docs/architecture/DESIGN.md`](docs/architecture/DESIGN.md) | 总体架构、状态机、数据流、存储、安全 |
| [`docs/architecture/FEASIBILITY.md`](docs/architecture/FEASIBILITY.md) | 可行性分析 |
| [`docs/hardware/BOARD.md`](docs/hardware/BOARD.md) | 开发板规格、分区、首次上电 |
| [`docs/api/CLOUD_API.md`](docs/api/CLOUD_API.md) | 云端 API 契约（含设备侧合并规则） |
| [`docs/cloud/DEPLOY.md`](docs/cloud/DEPLOY.md) | Workers + D1 部署、令牌登记 |
| [`docs/testing/gha-build.md`](docs/testing/gha-build.md) | CI 构建、烧录、常见失败排查 |
| [`docs/testing/phase-*.md`](docs/testing/) | 各阶段测试记录与真机验证项 |

---

## 已知限制

- **只支持 2.4 GHz Wi-Fi**。
- **QUIC 未在本机实现**：Hysteria2 等只能标 `UNSUPPORTED` 走云端检测；
  不配云端时这类节点永远没有结论（这是设计选择，不是 bug）。
- **REALITY / gRPC / XHTTP / KCP 不检测**：解析会保留，检测标 `UNSUPPORTED`。
- **无 OTA 网页升级**，只能 USB 重烧；双 OTA 槽已预留。
- **节点证书默认不校验**（按 SNI 正确握手即可），可切严格模式。
- **真机端到端验收依赖真实活跃节点与联网环境**：离线环境只能证明机制正确，
  不能证明节点有效。真机检查清单见 [`docs/testing/phase-5-tests.md`](docs/testing/phase-5-tests.md)。

---

## 设计决策：与需求原文的差异

需求文档 V1.0 是开发依据，但若干处在开发中经确认做了调整，全部记录在
[`docs/requirements/DECISIONS.md`](docs/requirements/DECISIONS.md)。最影响使用者的几条：

| # | 调整 |
| --- | --- |
| D1 | 管理后台从"云端 Web 后台"改为**设备本地 Web 后台**（访问设备 IP） |
| D2 | 云端只交付 **API 契约 + 建表 SQL + Workers/D1 参考实现**，不做独立图形后台 |
| D4 | 节点 TLS 证书**默认不校验**，证书状态单独记录，可切严格 |
| D5 | **纯 C 核心 + ESP-IDF 设备层**两层结构，核心可主机测试 |
| D7 | Hysteria2 的 QUIC 评估后不本机实现，改标 `UNSUPPORTED` 转云端 |
| D8 | 增加阶段 5.5 端到端验证与质量闸门 |

完整表格（含用户确认来源）见该文件。

---

## 许可证

本仓库尚未附带 LICENSE 文件。在它被添加之前，默认保留所有权利；
如需开源复用，请先补一个许可证（如 MIT / Apache-2.0）。
