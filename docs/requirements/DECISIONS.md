# 设计决策记录（与 PRD 原文的差异）

> 规则：PRD 中已确认的核心功能一律不删。下列每一条都是**经用户明确确认的调整**，或 PRD 本身允许的形式变化；
> 其余与原文的差异会在开发中随时追加到本文，未经确认不静默改动。

| # | 项目 | PRD 原文 | 实际方案 | 确认来源 |
|---|------|---------|---------|---------|
| D1 | 管理后台位置 | 云端 Web 管理后台，独立部署 | **设备本地 Web 后台**（固件内置：数据管理、GitHub 数据源、有效代理、检测历史、运行状态、远程启停）。云端只保留 API + 数据库 | 用户确认：“后台是在开发板上面的，访问指定IP进入管理后台的” |
| D2 | 云端交付范围 | 云端 API + 管理后台 + 检测服务源码 | 固件 + **统一 API 契约文档** + **建表 SQL** + 一个 Workers+D1 参考实现。不做独立图形后台（由 D1 替代） | 用户确认：只做固件 + 接口契约 + 参考服务 |
| D3 | 数据库配置字段 | DATABASE_TYPE / DATABASE_NAME / TABLE_NODES / TABLE_CHECKS / TABLE_SOURCES / TABLE_DEVICES | 固件只认 HTTPS API，不直连数据库（符合 PRD 7.1）；上述字段在 API 契约中保留（作为后台/服务端配置项），固件仅使用 API_BASE_URL / API_TOKEN / 同步参数 | A1 推断，已随 A1 一并向用户呈现 |
| D4 | TLS 证书校验 | 计划包含“TLS 证书验证” | **默认不校验代理出口证书**（发送正确 SNI），证书校验结果作为独立字段记录（valid / self-signed / mismatch / none）；后台可切严格模式 | 用户确认：默认跳过、证书状态单独记录 |
| D5 | 固件架构 | 未指定 | 纯 C 核心组件（`components/proxyinsp_core`，零 ESP-IDF 依赖，可在 PC 上编译测试）+ ESP-IDF 设备层（`main/`、网络/TLS/Web） | 用户确认：纯 C 核心 + IDF 设备层 |
| D6 | 参考服务形态 | — | “Cloudflare Subset” 指云端参考实现只做 **Workers + D1 的最小 API**（不含图形后台），且固件下载用 `esp_http_client` 原始数据接收，不依赖 IDF HTTP 客户端内部的 cJSON | 本方澄清 |
| D7 | Hysteria2 | 本机 QUIC 需单独评估 | 先做**最小自研 QUIC 栈**（mbedTLS + 自研 QUIC 帧/握手），时间盒 2 天；失败则官方标为“需云端检测”，不宣称支持 | 用户确认：先评估后决定 |
| D8 | 阶段划分 | 六阶段 | 增加**阶段 5.5 端到端验证与质量闸门**（基线命中率、失效检测、配置指纹记忆、测试目标轮换、端点级去重） | 用户确认：加 |
| D9 | 依赖安装 | — | 用户要求**不安装任何依赖**（ESP-IDF 工具链、主机编译器均不装）。因此固件二进制构建与主机测试的本机构建需用户在装好后自行执行，交付时明确标注验证状态 | 用户确认：都不装 |
| D10 | 重构语言 | 未指定（原为 C） | **设备层 `main/` 改写为 C++，`components/proxyinsp_core` 保留纯 C 并由 C++ 调用**。理由：C++ 兼容 C 调用，协议内核（VLESS/VMess/Trojan 真实握手，1350+ 条主机断言）重写等于清零已有验证；而“后台全是 BUG”的缺陷全部落在设备层（Web/Wi-Fi/HTTP/存储接口）。IDF 自身为 C 内核 + C++ 封装，这是性能与可维护性最优的切法 | 用户授权由我按开发板与性能最优决定 |
| D11 | 镜像身份 | — | 固件自报构建身份：启动首行打印 `version @编译时间 commit 提交号`，并提供免登录 `GET /api/version`。CI 注入 `PI_GIT_COMMIT`（本地构建报 `unknown`）。用于区分“旧 bin 被重复烧录”与“新代码真的有 BUG” | 本方澄清（由同日烧录排障引出） |
| D12 | 核心语言 | 未指定（原为纯 C） | **判定核心增加 Rust 实现** `rust/proxyinsp-core`：`no_std`、零三方依赖、`forbid(unsafe_code)`，`cargo test` 在主机与 CI 都能跑，与 C 核心共用同一份语料期望结果。设备层（Wi-Fi / TLS / HTTP / Web）仍为 C/C++：本机没有 ESP-IDF 与 xtensa 工具链，无法构建或验证 Rust 固件二进制，把无法验证的设备层重写只会把“稳定长期运行”换成未经验证的风险 | 用户要求改用 Rust 重构；按可验证范围落地，边界记于此 |
| D13 | OTA | 分区表原先预留 `otadata` + `ota_0`/`ota_1` 双槽 | **剔除 OTA**：分区表只保留一个 `factory` 应用槽，删除 `app_update` 依赖与全部 `esp_ota_ops` 调用，`/api/version` 与启动日志不再报槽位，升级一律 USB 重烧整片镜像 | 用户要求：为保证稳定长期运行剔除 OTA |
| D14 | 数据源类型 | 原有多类数据源（raw / repo / api / http） | 数据源类型简化为**在线 / 本地**两种，正文格式恒为自动识别；旧类型码升级后按在线读取 | 本方按实现收敛记录（README 决策摘要表列为 D14；原始确认未单独留档） |
| D15 | 项目更名 | 项目名 ESP32-S3 NodeInspector，固件工程名 `nodeinspector`，内部前缀 `ni_`/`NI_` | 统一更名为 **ESP32-S3 ProxyInspector**：固件工程与产物 `esp32-s3-proxy-inspector`，云端资源 `proxyinspector`（Worker `proxyinspector-cloud`、D1 库 `proxyinspector`），内部前缀 `pi_`/`PI_`、组件 `components/proxyinsp_core`、头路径 `include/proxyinsp/`、设备热点与设备名 `ProxyInspector-XXXX`。持久化与协议标识同步更换（NVS `pxicfg`、缓存文件头 `pxisrc`/`pxinod`/`pxiseen`/`pxiprg`、L3 token `proxyinsp-ok`、TLS DRBG 标签 `proxyinsp-tls`），**不保留旧数据兼容** | 用户要求：改名并同步改掉代码里对应的名字 |

## 待观察 / 风险（不改变需求）

- R1 PRD 要求“必须经过真实代理访问测试”与“不得用模拟数据作验收” —— 需要真实活跃代理出口 + 本机联网才能产出验收数据；离线环境只能证明“机制正确”，不能证明“出口有效”。
- R2 不装 ESP-IDF ⇒ 固件 `idf.py build` 无法在本机验证。缓解：核心组件主机测试 + 逐阶段提供构建清单供用户执行；若后续允许，建议只用 Espressif 官方离线安装器。
- R3 8MB PSRAM 是 Octal 模式，需在 `sdkconfig.defaults` 中固定 `CONFIG_SPIRAM_MODE_OCT`，并在启动时读取 `esp_psram_get_size()` 以实际为准。
