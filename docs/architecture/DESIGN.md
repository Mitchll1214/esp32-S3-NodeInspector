# 架构设计（第一步：D）

> 依据：`docs/requirements/PRD.md` + `docs/requirements/DECISIONS.md`（D1–D9 为用户确认的差异）+ `docs/architecture/FEASIBILITY.md`。

## 1. 总体架构

```
 ┌──────────────────────────── ESP32-S3-R8N16 ────────────────────────────┐
 │  HTTP Server (:80)                                                      │
 │   ├─ /api/state /api/control /api/config /api/sources /api/nodes /api/checks
 │   │  /api/checks/history /api/collect /api/cloud /api/version
 │   └─ / (深色 SPA，gzip 内嵌资源，约 150KB)                                │
 │  Task: web  |  Task: main(supervisor)  |  Task: wifi  |  Task: detect(N) │
 │                                                                          │
 │   core/        状态机(唯一写者)、调度器、事件队列                          │
 │   network/     wifi_manager、dns、tls_factory（SNI / skip-verify / 证书记录）│
 │   cloud/       api_client(HTTPS+Token)、config_sync、uploader、heartbeat   │
 │   collector/   github_manager、http_downloader(流式)、source_scheduler     │
 │   parser/      base64 / txt / json / yaml / uri、normalizer、fingerprint   │
 │   protocols/   http / https / socks4 / socks4a / socks5                 │
 │   checker/     connectivity、handshake、proxy_test、latency、stability     │
 │   storage/     nvs(config/secret)、littlefs(node_cache, progress, sync_q)  │
 │   security/    credential_manager、log_redactor                           │
 │   diagnostics/ memory_monitor、error_logger                               │
 └───────────────┬──────────────────────────────────────────────────────────┘
                 │ HTTPS (API_TOKEN)
                 ▼
 ┌──────────────────── Cloud (不持有管理后台 UI) ───────────────────────────┐
 │  API: /v1/config /v1/sources /v1/nodes:batch /v1/checks:batch             │
 │       /v1/tasks/pending /v1/cloud-check/report /v1/heartbeat             │
 │  DB: devices, system_configs, github_sources, protocol_configs, nodes,    │
 │      node_checks, collection_tasks, sync_logs, cloud_check_tasks           │
 └──────────────────────────────────────────────────────────────────────────┘
```

- **管理后台在设备上**（D1）：数据源、协议开关、检测参数、有效代理、检测历史、远程启停都在本地页面操作。
- **云端是可选层**（D2）：后台在“数据源”页可配置 GitHub 源；若云端 API 已配置，设备同时拉取云端数据源/协议配置并上传代理状态。**不配置云端时设备完全独立运行**（本地缓存即数据源）。
- **状态机唯一写者**：所有模块不直接改全局状态，只能投递事件给 `system_state`，由 main task 消费。

## 2. 运行模式与状态机（PRD 九，第一阶段落实）

```
BOOT ──▶ IDLE ──(start)──▶ RUNNING ──(stop 请求)──▶ PAUSING ──(短连接结束/进度落盘)──▶ STOPPED ──(start)──▶ RUNNING
          ▲                    │                                                    │
          │                    └──(周期性)──▶ SYNCING ──▶ RUNNING                      │
          └────────(用户 clear / 下次上电)────────── IDLE ◀───────────────────────────┘
任意状态 ──(不可恢复错误)──▶ ERROR（仍可返回 IDLE，web 可用）
```

| 状态 | 允许的动作 |
|---|---|
| IDLE | Wi-Fi 维护、Web、配置查询、状态展示、云端心跳。**禁止** 采集/解析/检测/复检 |
| READY | 活跃（已开始采集） |
| RUNNING | 采集 → 解析 → 入队 → 检测 → 入库 → 批量上传 → 周期复检 |
| PAUSING | **不接收**新采集/检测任务；当前 TCP/TLS 短连接安全结束（≤ 检测超时）；进度落盘；本次待上传数据落盘 |
| STOPPED | 静默，web 可用；下次上电必回 IDLE |
| SYNCING | 同步上传队列（不阻塞检测） |

**上电纪律**：`nvs` 中不持久化“运行中”标记；每次 `BOOT` 即使上次异常掉电也进入 IDLE。

## 3. 目录结构（与 PRD 十三对齐，按 IDF 组件模型落地）

```
firmware/
  CMakeLists.txt                 # IDF 工程入口
  sdkconfig.defaults             # N16R8：16MB flash / Octal 8MB PSRAM / 16 socket
  partitions.csv                 # nvs, factory 7MB（单应用槽，无 OTA）, littlefs 8.81MB
  components/
    proxyinsp_core/               # 纯 C11，零 ESP-IDF 依赖 —— 可在 PC 上测试
      include/proxyinsp/*.h       # json subparse node check l3 sched fetch
                                 # collect cache probe cloud
                                 # state_machine
      src/
      test/                      # 13 个主机测试套件（不依赖框架，自写断言）
  main/                          # 设备层（C/C++）：只做 I/O 与调度
    app_main.c  pi_wifi.cpp  pi_tls.c  pi_http_client.cpp  pi_fetch.c
    pi_store.cpp  pi_config.c  pi_state.c  pi_hwinfo.c  pi_diag.c
    pi_collector.c  pi_checker.c  pi_checker_exec.c  pi_probe.c
    pi_sources_api.c  pi_cloud.c  pi_web.cpp
rust/
  Cargo.toml                     # workspace：成员只有 proxyinsp-core
  proxyinsp-core/                 # 同一套判定模型的 Rust 实现：no_std、零三方依赖、禁 unsafe
    src/                         # node subparse base64 clash json fixed crc32
                                 # check sched store api
    tests/                       # 语料回归（与 C 版共用同一份期望结果）
cloud/worker/                    # 参考实现：Workers + D1（schema.sql, worker.js, README）
docs/                            # 本目录
```

约定：
- **解析/指纹/状态机/协议头构造/失败分类全部放 `proxyinsp_core`**（C 版由固件直接调用，Rust 版是等价实现），ESP-IDF 层只做 I/O（socket、TLS）。这样“机制正确性”可以在没有开发板的机器上被证明。
- 两份核心都不 include 任何 `esp_*` 头；C 版 `cc -I include test/*.c src/*.c`、Rust 版 `cargo test` 都能在主机上跑。
- 不做 OTA：分区表只有一个 `factory` 应用槽，升级一律 USB 重烧整片镜像。

## 4. 核心数据流

### 4.1 采集（IDLE 下不执行）
```
source_scheduler → http_downloader(流式, ETag/Last-Modified/If-None-Match, max_size 限制)
   → 探测编码(Base64 / 明文 / TXT / JSON / YAML)
   → 分批(默认100) → parser(逐行 URI / JSON / YAML) → normalizer → CONFIG_ERROR 隔离
   → 指纹去重(内存 LRU + 本地 recently见表) → 端点级去重 → 检测队列(有界, 满则背压)
```
- **内存**：下载器只保留 4–8KB 窗口；订阅正文**不整体入内存**，边下边解析（TXT/Base64 走流式解码；JSON/YAML 因需要结构先行，限制为 256KB 并落 LittleFS 再分块解析）。
- **数据源配置位置**：本地后台（NVS/JSON）+ 可选云端拉取（`/v1/sources`）。固件内部**没有任何 URL 常量**（仅 `docs/` 与测试夹具里有样本，不进固件）。

### 4.2 检测（四级）
```
detect task (并发1, 后台可调2)
 L1 connectivity: DNS(A/AAAA) + TCP connect to server:port            → TIMEOUT/NETWORK_ERROR
 L2 handshake:   protocol_registry → 协议模块 (TLS + 认证 + 参数校验)
                 → UNSUPPORTED / CONFIG_ERROR / AUTH_FAILED / TLS_ERROR
 L3 proxy_test:  经代理请求 GET https://<target>/generate_204
                 → 校验状态码/内容 → VALID
                 → 失败时做一次 直连对照 (见质量闸门) → INVALID 或 INCONCLUSIVE
 L4 stability:   每 N 轮复测, 记录 latency/成功失败/连续失败, 产出稳定度评分
```
- 检测器接口（C 抽象）：
```c
typedef struct {
  protocol_id_t id;
  const char *version;
  pi_support_t (*support)(const pi_node_t *n, char *why, size_t cap);  /* 返回本机支持与否 */
  pi_result_t  (*check)(pi_netif_t *net, const pi_node_t *n,
                        const pi_check_req_t *req, pi_check_out_t *out);
} pi_protocol_vt;
```
- 测试目标：`targets[]`（后台可配，≥3 个），按成功率加权轮换；`generate_204` 与 `GET /` 两种校验方式。

### 4.3 入库 / 上传
```
VALID → node_cache(LittleFS, 按协议分文件, 带版本头) → upload_queue(有界, 每条带 uuid, 幂等键)
同步: 每 10–20 条或 SYNCING 时批量 POST；服务端按 (device_id, config_fingerprint, check_ts) 幂等
失败 → 留队列(上限, 达到预警阈值降采集速度) → 网络恢复补传
```

## 5. 存储设计

| 位置 | 内容 | 说明 |
|---|---|---|
| NVS (`pi_cfg`) | Wi-Fi、后台参数、数据源列表、API 地址/Token 引用、协议开关 | 配置版本号，写入"双缓冲 + 版本"防掉电半写 |
| NVS (`pi_sec`) | API Token、Wi-Fi 密码 | `nvs` 未开加密则**至少不明文入日志**；文档说明启 `CONFIG_NVS_ENCRYPTION` 的方式 |
| LittleFS | `nodes/<proto>.dat`（有效代理条目+统计）、`progress.json`、`sync_queue/<n>.json`、`history.ndjson`（环形，上限 5 万行/2MB） | 掉电一致性：写 `.tmp` + rename |
| 内存 | 去重 LRU（指纹→状态）、检测队列（有界 200）、DEAD_CACHE（失败配置记忆） | 队列/缓存有硬上限，满了背压而非增长 |

## 6. 本地 Web 后台（D1）

- `esp_http_server`，路由分层：静态资源（gzip 内嵌，`tools/build_web_assets.mjs` 生成，纯 Node 无依赖）+ JSON API。
- 认证：首次启动生成随机后台密码，显示在串口 / 首屏；登录后 `HttpOnly` Cookie + 会话超时。
- 页面：总览（设备/Flash/PSRAM/运行时长）、检测面板（计数、当前协议、进度、平均延迟、最近结果）、运行控制（启动/停止/手动同步/刷新）、**数据源管理**（增删改启停/优先级/解析类型/采集周期/批次/手动触发）、**代理与历史**（筛选/详情/重检/删除/导出）、**系统配置**（并发/超时/复检/批次/测试目标/云端 API/测试连接）。
- 实现约束：httpd 单连接处理 + WS 推送（`CONFIG_HTTPD_WS_SUPPORT`）或 3s 轮询；**任何检测任务不受 web 影响**（REQ: 界面不得影响检测性能）。

## 7. 云端 API 契约（D2：固件只认统一契约）

```
GET  /v1/config?device_id=      → {config_version, params{}, protocols[], test_targets[]}
GET  /v1/sources                → [{source_id, source_name, source_url, source_type, parser_type, enabled,
                                     priority, fetch_interval, max_download_size, batch_size, ...}]
POST /v1/nodes:batch            → {accepted, duplicates, rejected}
POST /v1/checks:batch           → {accepted, duplicates}
GET  /v1/tasks/pending          → [{task_id, node{...}, kind:"cloud_check"}]
POST /v1/cloud-check/report     → {task_id, result}
POST /v1/heartbeat              → {server_time}
```
- 公共头：`Authorization: Bearer <API_TOKEN>`、`X-Device-Id`、`Idempotency-Key`（批次）。
- 幂等：`(device_id, config_fingerprint, check_ts)` / `(device_id, batch_uuid)` 唯一索引。
- DATABASE_TYPE / TABLE_* 等字段是**服务端配置**（D3），固件不感知；参考 Worker 从 `env` 读表名并做白名单。

## 8. 安全

- 日志脱敏：UUID/密码统一经 `log_redactor`（保留前 4 位），协议模块禁止直接打印 credential。
- TLS 客户端对云端 API **强制校验**（IDF 内置根证书）；对代理出口默认不校验（D4）但记录证书状态。
- 云端检测默认关闭，按协议开启；提交内容最小化。
- Web 后台：限速 + 会话 + 密码；不做公网暴露。

## 9. 诊断与稳定性

- `memory_monitor`：每 30s 记录 `esp_get_free_heap_size`、`heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL)`、PSRAM 空闲；检测前后差值入统计；差值持续 > N 告警。
- 错误日志环形缓冲 + 计数（按失败分类），web 可看，不无限增长。
- 看门狗：`esp_task_wdt` 监控 main/detect/wifi 任务；panic → 重启后必 IDLE。
- 升级：不支持 OTA，只有一个 `factory` 应用槽，升级一律 USB 重烧整片镜像。

## 10. 可测试性设计（D5 / D9 的关键）

1. `proxyinsp_core` 主机测试：URI 解析（4 协议 × 支持/不支持/坏配置）、指纹、状态机（含掉电语义）、VMess AEAD **用 RFC 测试向量 + 与 PC 参考实现的已知向量对照**、失败分类决策表。
2. 离线语料：`tests/corpus/` 存放**手工裁剪**的真实代理条目样本（脱敏 UUID），阶段 2 交付；`scripts/analyze_corpus.mjs` 离线统计。
3. 网络路径（TLS、代理访问）必须上板验证：每阶段给出“板上验收脚本/步骤 + 预期输出”，结果由用户回贴日志后我归档到 `docs/testing/`。
4. 不做任何“模拟代理/假检测结果”冒充验收（PRD 十六 / 十七-14）。
