# ESP32-S3 ProxyInspector — 需求文档（归档）

> 本文是用户提供的 V1.0 需求文档原文归档，作为开发依据。
> 与原文的**实际差异**（均经用户确认）记录在 `docs/requirements/DECISIONS.md`，以 DECISIONS.md 为准。

**文档版本：** V1.0
**目标硬件：** ESP32-S3-R8N16（16MB Flash + 8MB PSRAM）
**固件框架：** ESP-IDF + FreeRTOS

---

## 一、项目概述

开发一套运行于 ESP32-S3-R8N16 开发板上的多协议节点采集与检测系统。

设备通过 Wi-Fi 连接互联网，访问管理员在云端后台配置的 GitHub 数据源，自动采集公开代理节点信息，解析节点配置，识别协议类型，并根据协议分配相应的检测任务。

检测成功的节点上传至指定云端数据库保存；检测失败的节点不进入有效节点库，但可以保留必要的失败统计和检测日志。

设备采用长期循环工作模式，支持多数据源、多协议、分批采集、低并发检测、失败复检、节点自动清理以及云端同步。

### 1.2 核心设计原则

1. 充分利用 ESP32-S3 的硬件资源，但不得超出实际硬件能力。
2. 优先实现真正的协议连接和实际代理访问测试，不得使用简单端口扫描冒充协议可用性检测。
3. 所有 GitHub 数据源必须由后台动态配置，禁止在固件中写死数据源地址。
4. 云端数据库连接信息必须支持自定义。
5. 本地保存必要的缓存、运行进度和待同步数据。
6. 采用模块化协议架构，后续能够独立增加协议。
7. 不支持的协议或配置必须明确标记，不能误判为节点失效。
8. 默认不启动采集和检测任务，必须人工启动。
9. 设备断电后重新上电，必须进入待机状态，不允许自动恢复检测。
10. 设备应具有长期运行能力，出现网络异常、数据异常或单节点故障时不能导致整个系统崩溃。

## 二、目标硬件及资源要求

- 双核 Xtensa LX7，512KB 片上 SRAM，8MB PSRAM（16MB Flash 版本的 R8N16 命名即 8MB PSRAM / 16MB Flash）。
- 开发前必须通过实际硬件检测确认 Flash、PSRAM 的可用容量和配置，不得仅根据商品名称推断。
- PSRAM 优先承担订阅解析缓存、节点队列和临时数据；Flash 保存固件、配置、必要缓存和运行状态。
- 禁止一次性将全部节点加载到 RAM；必须分批处理；对 JSON/YAML/Base64/URI 设置长度限制。
- 对 TLS、QUIC 等高内存操作进行独立资源评估；监控空闲内存、最大连续块、内存泄漏。
- 内存不足时暂停当前批次并释放缓存，不允许直接重启。

## 三、协议支持要求及开发优先级

产品优先级 VLESS → Trojan → Hysteria2 → VMess；工程验证顺序 VLESS → Trojan → VMess → Hysteria2。

- VLESS：TCP / TLS / WebSocket / WS+TLS、UUID 认证、SNI、WS Path、传输参数、实际代理访问；REALITY / Vision Flow / gRPC 后续评估；不支持的模式返回 UNSUPPORTED。
- Trojan：TLS、密码认证、SNI、TCP 代理转发、实际 HTTPS 访问；识别密码错误 / TLS 错误 / 超时。
- VMess：AEAD、TCP / WS / TLS、UUID、AlterId 兼容识别。
- Hysteria2：URI 解析、密码认证、TLS、SNI、QUIC、基础 TCP 代理测试；QUIC 可行性单独评估。
- 协议模块必须支持：启用开关、本机检测开关、云端检测开关、支持模式、超时、内存预算、版本、兼容状态；一个协议不可用不得影响其他协议。

## 四、GitHub 数据源采集系统

- 数据源全部由后台配置，固件不得写死；设备启动后从后台获取已启用数据源列表；多数据源顺序调度。
- 支持类型：GitHub Raw、仓库文件、GitHub API、TXT、Base64 订阅、JSON、YAML、其他公开订阅。
- 字段：source_id, source_name, source_url, source_type, parser_type, enabled, priority, fetch_interval, max_download_size, batch_size, last_fetch_time, last_modified, etag, content_hash, fetch_status, error_message。
- 功能：ETag / Last-Modified / 内容哈希增量、分批解析、异常隔离、重试、进度记录。
- 默认批次 100（范围 50–500）、并发检测 1（稳定后 2），后台可调。
- 异常：GitHub 不可达、404、仓库不存在、API 限流、返回 HTML、空内容、Base64/JSON/YAML 错误、文件过大、重复节点 —— 单源故障不得停止采集，不得清空有效节点库。

## 五、节点解析及统一数据模型

- URI：http:// https:// socks4:// socks4a:// socks5://（含 socks://、socks5h://）。裸 `host:port` 行没有 scheme，说明不了它是什么协议，不当作节点。
- 解析：Base64、URI、JSON、YAML、名称、域名/IP、端口、`user:pass` 凭据、TLS 参数、SNI、ALPN、封装传输、非法配置识别、完整性检查。
- 非本机协议（vless://、vmess://、trojan://、ss://、hysteria2:// 等）不解析，按 `NOT_TARGET` 计数。
- 统一节点模型：node_id, protocol, name, server, port, source_id, credential, transport, tls_config, protocol_config, config_fingerprint, first_seen, last_seen, last_check, status, latency, success_count, fail_count。
- 指纹需考虑协议、地址、端口、身份标识和关键配置；敏感字段不得明文写入日志。

## 六、节点检测系统

- L1 连通性（DNS、TCP/UDP 基础连通）；L2 协议握手 / TLS / 认证；L3 实际代理访问（经代理请求指定 HTTPS 测试地址并校验响应）；L4 稳定性（多次复测、延迟、成功率、连续失败、评级）。
- 只有通过 L3 的节点进入有效节点库。
- 状态：PENDING CHECKING VALID RETEST INVALID UNSUPPORTED CONFIG_ERROR NETWORK_ERROR AUTH_FAILED TIMEOUT TLS_ERROR REMOTE_ERROR。UNSUPPORTED ≠ INVALID。
- 参数：并发 1（可调 2）、超时 10–15s、失败复检 1–2 次、复检周期 30–60min、批次 100、批量上传 10–20 条 —— 全部后台可配。
- 生命周期：标准化 → 指纹去重 → 待检测队列 → 分配检测器 → L1–L3 → 成功入库 → 失败进复检 → 确认失效移出 → 失败原因保留 → 后续成功可恢复。不得一次超时永久删除。

## 七、云端数据库与 API 系统

- ESP32 不直接连数据库管理端口，统一经 HTTPS API。
- API 能力（原文 7.1 清单）：获取系统配置、获取 GitHub 数据源、上传节点、上传检测结果、查询检测任务、获取协议配置、更新设备运行状态、获取云端检测结果。
- 建议数据库：Supabase / PostgreSQL / MySQL / Cloudflare D1（经 Worker API）。
- 配置字段：API_BASE_URL, API_PORT, API_TOKEN, DATABASE_TYPE, DATABASE_NAME, TABLE_NODES, TABLE_CHECKS, TABLE_SOURCES, TABLE_DEVICES, SYNC_INTERVAL, BATCH_UPLOAD_SIZE, RETRY_COUNT, DATA_RETENTION_DAYS, ENCRYPTION_ENABLED。敏感信息加密保存，支持修改 / 测试连接 / 更换凭证。
- 建议表：devices, system_configs, github_sources, protocol_configs, nodes, node_checks, collection_tasks, sync_logs, cloud_check_tasks。
- 同步：批量、去重、重试、断网暂存、恢复补传、上传确认、状态管理、版本控制、服务端幂等。缓存达阈值时降低采集速度。

## 八、云端检测服务

- 用于 Hysteria2、VLESS REALITY、复杂 VMess 等本机不适合的模式。
- 流程：识别 → 后台允许 → 认证 API 提交 → 云端真实检测 → 返回结果 → 统一入库 → 仅实际访问成功入库。
- 安全：默认关闭、按协议启用、HTTPS 传输、敏感参数加密、不记明文、限制出站、单任务超时、完成后清理凭证、流量不得他用。云端检测为独立模块，不与数据库服务耦合。

## 九、设备运行模式及启动控制（核心）

- 上电：初始化硬件 → Flash/PSRAM → Wi-Fi → 连接 → 本地 Web Server → 按需拉云端配置 → IDLE。
- IDLE 禁止采集 / 解析 / 检测 / 周期复检；允许网络维护、Web 服务、配置查询、状态展示、必要心跳。
- 手动启动后 RUNNING 并持续运行，直到手动停止或断电。
- 停止：不再接新采集/检测任务、当前短连接安全结束、保存进度与待同步数据、清理临时资源、进入 STOPPED。
- 断电后上电进入 IDLE，不自动恢复；有效节点不丢、进度可恢复、未完成任务可重新排队、待上传数据保留。
- 状态：BOOT IDLE READY RUNNING PAUSING STOPPED SYNCING ERROR，统一状态机管理。

## 十、本地 Web 管理界面

- 设备总览、节点检测面板、任务控制（启动/停止/暂停可选/恢复可选/手动同步/刷新）、系统配置查看。
- 深色科技风、蓝紫强调、卡片、实时状态、进度条、协议分类、响应式；不得影响检测性能。

## 十一、云端 Web 管理后台

数据总览、设备管理（注册/认证/在线/配置/日志/远程启停/版本）、GitHub 数据源管理、数据库配置、协议管理、节点管理、检测历史。

## 十二、稳定性和容错设计

网络异常自动重连与退避；数据异常隔离；内存监控与预算；数据保护（持久化、断电一致性、幂等、重启不自动检测）。

## 十三、建议工程目录

`firmware/{core,network,cloud,collector,parser,protocols,checker,storage,web,security,diagnostics}`、`cloud/{api_service,admin_panel,database,github_sources,protocol_checker,device_manager,task_manager}`、`docs/`、`deployment/`。允许按实际技术框架调整，但必须保留模块边界。

## 十四、开发阶段及交付要求

1. 硬件与基础系统 → 2. 采集与解析 → 3. VLESS 与 Trojan → 4. 云端数据库与 API → 5. VMess 与 Hysteria2 → 6. 管理后台和完整测试。每阶段必须提供真实测试结果。

## 十五、验收标准

硬件（识别、Wi-Fi、PSRAM、HTTPS、无泄漏）、采集（后台可配、不写死、多源、四协议识别、分批、去重）、协议（四种协议真实代理访问、不用端口开放冒充、不支持准确标记、区分设备网络错误与节点错误）、数据库（可改地址/凭据/表映射、上传、历史、断网不丢、恢复补传、幂等）、运行模式（默认 IDLE、手动启动持续、手动停止安全退出、断电重启回 IDLE、不自动恢复）、长期运行（72 小时 + 7 天、各种故障不崩溃、内存不足安全降级、可重复启停）。

## 十六、交付物清单

固件源码、可编译 IDF 工程、可烧录固件、云端 API / 管理后台 / 检测服务源码、数据库初始化文件、数据库结构文档、API 文档、数据源配置说明、协议兼容性说明、烧录教程、部署教程、设备使用说明、测试报告、已知限制。不得只提供片段、伪代码或无法独立构建的工程；不得以模拟节点 / 假数据作为正式验收结果。

## 十七、交给 AI 开发工具的执行指令

先理解再计划；不直接跳到全部协议；先分析硬件限制；四协议分别评估；明确本机/云端分工；第三方库须评估许可证/维护/资源/IDF 兼容；不得移植 PC 客户端就宣称可运行；不得端口扫描冒充协议检测；协议模块独立；数据源后台动态配置；数据库连接可自定义；默认待机与手动启动从第一阶段落实；每阶段提供真实测试结果；无法实现的功能明确说明；不静默降低功能（提本机/云端分工方案）；敏感信息按安全要求处理。

第一步：A 可行性分析、B 硬件与协议兼容性、C 四协议实现路线与风险、D 完整架构设计、E 阶段计划与验收 —— 只输出设计，确认后再开发。
