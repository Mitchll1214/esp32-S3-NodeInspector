# ESP32-S3 ProxyInspector

把代理出口体检这件事，交给一个常年插在桌上、用浏览器管理的小盒子。

设备连上 Wi-Fi 后，从你配置的数据源（在线订阅 URL，或直接粘贴的代理列表）采集公开代理条目，
解析并按协议分类，在**真实连接**层面做分层检测——DNS → TCP → TLS/协议认证 → **经该代理真的
发出一次请求并校验响应**——把结论和失败原因写进板载 8 MB LittleFS，通过设备自带的 Web 后台
查看和管理，可选同步到你自己的云端 API。

> 一句话：**一个自己会定期体检代理出口、结论留在本地、管理入口就在设备上的固件。**

---

## 目录

- [它是什么 / 不是什么](#它是什么--不是什么)
- [它解决什么问题](#它解决什么问题)
- [能力边界](#能力边界)
- [硬件要求](#硬件要求)
- [快速开始](#快速开始)
- [Web 后台](#web-后台)
- [检测模型](#检测模型)
- [协议支持矩阵](#协议支持矩阵)
- [数据源](#数据源)
- [存储与分区](#存储与分区)
- [云端同步（可选）](#云端同步可选)
- [从源码构建](#从源码构建)
- [主机单元测试](#主机单元测试)
- [仓库结构](#仓库结构)
- [文档索引](#文档索引)
- [已知限制](#已知限制)
- [故障排查](#故障排查)
- [安全说明](#安全说明)
- [设计决策：与需求原文的差异](#设计决策与需求原文的差异)
- [许可证](#许可证)

---

## 它是什么 / 不是什么

| | |
| --- | --- |
| **是** | 运行在 ESP32-S3 上的代理采集 + 出口检测固件，含板载 Web 后台、本地持久化、可选云端同步 |
| **是** | 一个可以被证明的判定系统：核心逻辑零 ESP-IDF 依赖，判定规则在 PC 上逐条断言 |
| **不是** | 代理软件。它不转发流量、不做分流、不提供可导出的订阅 |
| **不是** | 云端图形后台。云端只保留 API 契约 + 建表 SQL + 一个 Workers/D1 参考实现 |
| **不是** | 通用测速工具。它关心的是「这条代理现在能不能真的用、出口 IP 是不是预期的那个」，不是带宽跑分 |

和手机客户端里一个个点「延迟测试」相比，区别在于：**它常开、自动、分层、留证据**。
一次超时不会让代理条目消失，一次握手成功也不会被当成出口有效。

---

## 它解决什么问题

一个订阅动辄几百上千条代理，哪个还活着、哪个 TLS 握手就挂、哪个只是 DNS 不通、
哪个是客户端不支持的传输方式——在客户端里只能靠反复点点点，还得开着电脑。

这个固件把体检放到一个常开的设备里：

- **自己按间隔去抓订阅**，不需要电脑在线；
- **对每条代理分层检测**：解析 → TCP → TLS/认证 → 真实请求，逐级留证据；
- **结论落到本地**：`VALID` / `TIMEOUT` / `AUTH_FAILED` / `TLS_ERROR` / `UNSUPPORTED` 等状态和失败原因，断电不丢；
- **失败条目进复检队列**，不是一次超时就永久删除，后续成功可以恢复；
- **配置和查询都在板子自己的 Web 页面**上，不依赖任何第三方面板；
- **本机做不到的模式明确标 `UNSUPPORTED`**，不会把「我测不了」伪装成「出口已死」。

---

## 能力边界

**能做**

| 能力 | 说明 |
| --- | --- |
| 多源采集 | 数据源全部在后台配置，固件不写死任何地址；在线订阅自动识别 TXT / Base64 / JSON / YAML |
| 增量抓取 | 用 ETag、Last-Modified、内容哈希判断是否变化，单源失败不影响其他源 |
| 指纹去重 | `protocol + server + port + credential + transport + security + path` 的 CRC32，跨源同一条代理只留一份 |
| 分层检测 | L1 连通性 → L2 协议握手/TLS/认证 → L3 经代理真实请求，**只有通过 L3 才是 `VALID`** |
| 失败复检 | 失败条目按周期重回队列，连续失败达阈值才转 `INVALID` |
| 本地持久化 | 代理表、检测历史、待同步队列落在 8 MB LittleFS，断电保留 |
| 板载 Web 后台 | 概览 / 有效代理 / 检测历史 / 数据源 / 配置五页，登录鉴权，离线可用 |
| 手动启停 | **默认 IDLE**，重启后仍回到 IDLE，必须手动点「开始」才采集检测 |
| 数据源探测 | 每个在线数据源可单独测一次「能不能取到内容」，结论落盘、重启可见 |
| 本地粘贴源 | 不想让它抓网络时，直接把代理文本贴进后台作为一个 `local` 源，保存后立即解析并显示条数 |
| 云端同步（可选） | **单向**上报代理出口状态、检测记录与心跳，断网暂存补传；「云 写入地址」选 `关闭` 即完全停用 |
| 镜像自证身份 | 启动首行打印版本/编译时间/提交号，并提供免登录 `GET /api/version` |

**不做**

- **不做代理**。只通过代理测出口，不转发流量，不保存可导出的完整订阅。
- **不支持 5 GHz Wi-Fi**（ESP32-S3 只有 2.4 GHz）。
- **不检测 VLESS / VMess / Trojan / SS 等自有协议**。这类行一律记为 `NOT_TARGET`，只计数不给结论。
- **不支持 OTA 升级**。分区表只有一个 `factory` 应用槽，升级只能用 USB 重烧整片镜像。
- **默认不校验代理出口证书**：按 SNI 正常握手，证书状态作为独立字段记录，后台可切严格模式。

---

## 硬件要求

| 项 | 规格 |
| --- | --- |
| 开发板 | **ESP32-S3-R8N16**（必须） |
| Flash | 16 MB，QIO 80 MHz |
| PSRAM | **8 MB Octal**（R8 为 Octal 模式；Quad 模式会识别不到，`sdkconfig.defaults` 已固定） |
| CPU | 240 MHz（显式固定，不依赖 Kconfig 默认值） |
| 接口 | 板载 USB（原生 USB-Serial/JTAG 或 CH343 / CP210x） |
| 供电 | USB 5V；长期运行建议加散热 |

其他 S3 板子（N4R8、N8R2 等）**跑不了**：分区表按 16 MB 规划，8 MB PSRAM 是检测队列
和解析缓存的前提。引脚、首次上电与板载信息见 [`docs/hardware/BOARD.md`](docs/hardware/BOARD.md)。

---

## 快速开始

### 1. 烧录

从 [Releases](https://github.com/Mitchll1214/esp32-s3-proxy-inspector/releases) 下载
`esp32-s3-proxy-inspector-factory-16MB.bin`（或按[从源码构建](#从源码构建)自己生成）：

```sh
pip install esptool
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x0 esp32-s3-proxy-inspector-factory-16MB.bin
```

`<PORT>`：Windows 如 `COM3`，macOS 如 `/dev/cu.usbserial-*`，Linux 如 `/dev/ttyUSB0`。

进下载模式：按住 **BOOT** → 点一下 **RST** → 松开 **BOOT**；烧完按 **RST** 启动。

> 这是从 `0x0` 起、按 16 MB 填满的合并镜像，已含 bootloader、分区表与应用，
> 一次写完整片即可。它也会**覆盖** `nvs` 与 `storage`，等于恢复出厂设置。

### 2. 配网

1. 设备广播**开放热点**，SSID 形如 `ProxyInspector-3F2A`（无密码）；
2. 连上后打开 <http://192.168.4.1>，填 Wi-Fi 名称 / 密码与**后台管理密码**；
3. 保存后设备**立即**切到 STA 连接，热点关闭，无需重启；
4. 在同一网段访问 `http://<设备IP>/`，用刚设的密码登录。

设备 IP 可在路由器列表里按 MAC 找，或在串口日志里看 DHCP 结果。

### 3. 添加数据源并开始

1. 「数据源」页 → **新增数据源**，在弹窗里选类型：**在线（远程拉取）** 填 URL，
   或 **本地（粘贴列表）** 留空 URL；
2. **在线源**：点该卡片「检测」确认地址能取到内容；**本地源**：在卡片下方文本框粘贴代理文本，点「上传」；
3. 回「有效代理」页看检测通过的条目（失败与未检测的条目去「检测历史」页看）；
4. 点「开始」，设备进入采集与检测循环。

**上电永远是 IDLE**，不会自己开始。这是刻意的：无人值守的设备不应该在你不知情时开始发请求。

### 4.（可选）接云端

在「配置 → 同步配置」卡片把「云 写入地址」选成 `SQLPUB`，填好 API Key、数据库名称、表名，
或先按[云端同步](#云端同步可选)在 SQLPub 里建好表。不配也能完整使用。

---

## Web 后台

前端是编译进固件的单页应用：无外部 CDN、无远程字体，断网也能打开。默认端口 80，
登录后持有会话 Cookie（会话有有效期，长期不操作的旧标签页不会一直保留管理员权限）。

| 页签 | 内容 |
| --- | --- |
| **概览** | 运行状态（IDLE / RUNNING）、IP、RSSI、固件版本与提交、采集/检测统计、内存 |
| **有效代理** | 只列出检测结果为**有效**的代理（失败/超时/未检测的不在此列）：地址、协议、来源、延迟、成功/失败次数、位置（国家/城市，自动查询 geojs，点击格子可单条更新）、最后检测；延迟与最后检测列头可点击排序；支持筛选、复制、重检、删除 |
| **检测历史** | 每一次检测的详细日志（成功与失败都记），最近 256 条分页浏览，可按全部/仅成功/仅失败筛选；每条含代理地址、细分结果、连通阶段、延迟、原因与检测方式 |
| **数据源** | 逐条卡片：启用开关、名称、类型（在线/本地）、探测结论、条目数；编辑弹窗里改类型/URL/间隔，单源探测、本地粘贴、排序、删除 |
| **配置** | Wi-Fi、后台密码、批次大小、并发、超时、复检周期、云端地址与令牌；设备名固定为设备广播的热点名，只读不可改 |

### 数据源页操作要点

- 每条数据源是一张卡：勾选框控制**启用**，右侧按钮是「编辑 / 检测 / ↑ / ↓ / 删除」。
- **编辑弹窗**里只有「类型」一项会改变行为：`online` 要填 `http(s)://` 开头的 URL，`local` 不需要 URL；
  格式（TXT / Base64 / JSON / YAML）一律由固件自动识别，**不再有解析器选项**。
- 已保存的在线源**不能改成**本地源（旧订阅会丢），需要时新增一个本地源。
- 本地源保存后自动走一遍解析并入代理表，卡片上直接显示解析出的条目数。
- **运行中数据源不可编辑**（卡片与按钮变灰），先点「停止」。

### HTTP API

全部返回 JSON。除 `POST /api/login` 与 `GET /api/version` 外都需要会话。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| `GET` | `/` | 内置管理页面 |
| `POST` | `/api/login` | 登录，成功后种下会话 Cookie |
| `POST` | `/api/logout` | 退出并作废会话 |
| `GET` | `/api/version` | **免登录**：版本、提交、编译时间、运行槽位 |
| `GET` | `/api/state` | 运行状态、统计、内存等概览数据 |
| `POST` | `/api/control/start` | 进入 RUNNING，开始采集检测 |
| `POST` | `/api/control/stop` | 回到 IDLE，停止后台循环 |
| `GET` | `/api/config` | 读取配置（密码字段不明文回显） |
| `POST` | `/api/config` | 保存配置，越界值会被夹取而不是静默接受 |
| `GET` | `/api/sources` | 整张数据源表 + 存储状态 |
| `POST` | `/api/sources` | 用 `{"sources":[...]}` 整体替换数据源表 |
| `GET` | `/api/sources/probe` | 探测结果与统计 |
| `POST` | `/api/sources/probe` | 排队探测指定数据源（或 `{"all":true}`） |
| `DELETE` | `/api/sources/probe` | 清空探测结果 |
| `GET` | `/api/sources/local?id=<n>` | 读取某个本地粘贴源的内容 |
| `POST` | `/api/sources/local?id=<n>` | 写入某个本地粘贴源的内容（空正文即清空） |
| `DELETE` | `/api/sources/local?id=<n>` | 清空某个本地粘贴源 |
| `POST` | `/api/sources/local/ingest` | 把该粘贴源的内容重新走一遍解析并并入代理表 |
| `GET` | `/api/collect` | 下载器状态、解析计数、代理表规模 |
| `GET` | `/api/nodes` | 有效代理分页（只含 state=valid，附地址、来源与位置字段） |
| `POST` | `/api/nodes` | 代理表操作（手动重检、删除、单条位置更新 `{"action":"enrich","fp":"..."}`） |
| `GET` | `/api/checks` | 调度状态、计数、调度日志与历史汇总 |
| `GET` | `/api/checks/history` | 检测历史分页（新→旧，含代理地址与细分结果） |
| `POST` | `/api/checks/run` | 立即排队检测全部条目 |
| `GET` | `/api/cloud` | 云端同步状态与统计 |
| `POST` | `/api/cloud/sync` | 立即触发一次同步 |
| `GET` | `/api/wifi/scan` | 扫描附近 2.4 GHz 热点 |

> `id` 走查询串而不是路径段，是刻意的：早期版本用 `/api/sources/local/<id>` 需要通配路由，
> 真机上被 IDF 的 URI 匹配器判成 404，导致粘贴功能整体不可用。精确 URI 不会被任何 IDF 版本误匹配。

**注意**：运行中数据源表与配置表是只读的——避免在采集/检测跑到一半时换掉正在使用的表。
需要修改请先在「概览」点停止。

---

## 检测模型

**分层，逐级加码；只有 L3 通过才进有效库。**

```text
采集 ─→ 解析 ─→ 指纹去重 ─→ 待检测队列
                                 │
                                 ├─ L1  DNS 解析 + TCP 连接（QUIC 类为 UDP）
                                 │      失败 → NETWORK_ERROR
                                 ├─ L2  TLS 握手（带正确 SNI）+ 协议认证
                                 │      失败 → TLS_ERROR / AUTH_FAILED
                                 └─ L3  经该代理真实发一次请求并校验响应
                                        失败 → REMOTE_ERROR / TIMEOUT 等
                                        通过 → VALID
```

关键点：

- **不是端口扫描。** L3 会真的建立代理隧道（HTTP `CONNECT`、SOCKS4/4a/5 各自的握手与认证）、
  发出 HTTP/1.1 请求、读回状态行与响应头，并按判据校验结果。握手成功本身不算有效。
- **默认目标是「204 + 空体」语义判据**：状态码必须是 204 且没有响应体。劫持式代理、
  强制门户、只回一个 `200` 的错误页都过不了这一关。核心同时保留 nonce token 强判据接口，
  用于需要「响应体必须是这一次请求的应答」的场合。
- **`UNSUPPORTED ≠ INVALID`。** 本机做不到的模式（代理上的 `type=ws` / `grpc` / `xhttp` 等封装、
  `security=reality`、读不懂的 `security=`）标为不支持，不算出口失效，也不会被删除。
- **设备侧的失败不算出口的错。** 设备自身断网 / 内存不足时，代理计数不动、状态不变，
  绝不因为「设备掉线」把出口判死。
- **TLS 证书状态是独立结论。** 握手完成但证书链不被信任，记 `TLS_ERROR` 状态但 `reach = TLS`——
  它确实跑完了一次 TLS 会话，不能和「对端根本不是 TLS」混为一谈。
- **分段计时。** 执行器分别记录首字节时间（TTFB）与总耗时，能区分「连不上」和「连上了很慢」。
- **核心与设备层分离。** 判定逻辑有两份等价实现：`firmware/components/proxyinsp_core`（纯 C，
  固件直接调用）与 `rust/proxyinsp-core`（`no_std`、零三方依赖、禁 `unsafe`）。两者都不依赖
  ESP-IDF，共用同一份语料期望结果，`tools/host_test.sh` 与 `cargo test` 都能在 PC 上逐条断言；
  设备层只做 I/O，然后把传输结果喂回核心。

### 状态取值

| 状态 | 含义 |
| --- | --- |
| `PENDING` | 已入库，等待检测 |
| `CHECKING` | 正在检测（生命周期状态，不落盘为结论） |
| `VALID` | L3 通过 |
| `RETEST` | 失败但未达阈值，等待复检 |
| `INVALID` | 连续失败达阈值 |
| `UNSUPPORTED` | 本机不支持该模式，不给结论 |
| `CONFIG_ERROR` | 代理条目配置本身不可用 |
| `NETWORK_ERROR` | DNS / 连接失败，或设备侧断网 |
| `AUTH_FAILED` | 协议拒绝了凭据 |
| `TIMEOUT` | 超时 |
| `TLS_ERROR` | 握手失败，或证书链不被信任 |
| `REMOTE_ERROR` | 隧道通了但请求没穿过去，或对端返回错误 |

### 调度与默认参数

| 参数 | 默认 | 可调范围 |
| --- | --- | --- |
| 每批条目数 | 100 | 50 – 500 |
| 检测并发 | 1 | 1 – 2 |
| 单条代理超时 | 3000 ms | 3000 – 30000 ms |
| 复检间隔 | 0（即时关闭，只查一次不复检） | 0 – 1440 min |
| 连续失败阈值 | 3 | 判定核心固定 3 次 |
| 上传批量 | 按配置 | 1 – 100 条 / 批 |
| 数据源拉取间隔 | 0（只在运行时拉取一次，不循环拉取） | 0 或 60 s – 7 天 |

采集与检测是分离的：检测器有独立任务循环，单条代理超时只影响它自己，不拖住整批。

---

## 协议支持矩阵

设备只检测 **HTTP / HTTPS / SOCKS 代理**：这类协议在 ESP32 上只需要明文请求头或几十字节的
握手，L2 认证与 L3 真实请求都能逐字节构造并校验。

| 协议 | 解析 | 本机检测 | 说明 |
| --- | --- | --- | --- |
| **HTTP** | ✅ | ✅ TCP（或 `tls=1` 的 TLS 隧道） | `CONNECT` 隧道；`user:pass` 走 407 认证，`sni` / `alpn` 可指定 |
| **HTTPS** | ✅ | ✅ TLS | 与 `http://` 相同的隧道语义，`https://` 直接表示 TLS 承载 |
| **SOCKS4 / SOCKS4a** | ✅ | ✅ TCP | SOCKS4 仅 IPv4 字面量；SOCKS4a 由代理侧解析域名 |
| **SOCKS5** | ✅ | ✅ TCP | 无认证或用户名/密码认证（RFC 1929） |
| **裸 `host:port`** | ⛔ | ⛔ | 行上没有 scheme，说明不了它是什么协议：不当作节点，按散文计入 `ignored` |
| **VLESS / VMess / Trojan / SS / Hysteria2 / TUIC 等** | ⛔ | ⛔ | 不识别为本机协议，行被记为 `NOT_TARGET`，只计数不检测 |

**明确判为 `UNSUPPORTED`（不是失效）的模式**：`type=ws` / `grpc` / `xhttp` 等代理不支持的封装
传输、`security=reality`、以及任何读不懂的 `security=` 值。

这些条目的**解析信息仍会保存**，只是本机不给结论——它们不会出现在「有效代理」页，
但会在「检测历史」里留下 `UNSUPPORTED` 的记录，你可以据此知道它们需要别的手段去验证。

---

## 数据源

### 类型

| 类型 | 说明 |
| --- | --- |
| `online` | **在线**：给一个能取到订阅正文的 `http(s)://` URL（GitHub Raw / 任意托管 TXT / Base64 / JSON / YAML 订阅都算），按 `fetch_interval_s` 定期拉取 |
| `local` | **本地**：不联网，把代理文本直接贴在后台，作为一个源参与解析 |

> 早期版本把在线源细分为 `raw` / `repo` / `api` / `http` 四种，现已合并为一种：正文格式总是
> 自动识别，URL 是什么形式不再影响行为。旧固件里保存的这几类在升级后**按在线读取**，
> 不会丢数据源（磁盘值 0–3 → 在线，4 → 本地）。

### 正文格式（自动识别）

| 格式 | 识别方式 |
| --- | --- |
| `TXT` / `LIST` | 一行一个代理 URI；以 `#` 开头的配置行被忽略；代码围栏内的内容照常解析 |
| `BASE64` | 整个正文是 TXT 正文的 base64（容忍空白与缺失填充） |
| `JSON` | URI 数组、`{"nodes":[...]}`、或 Clash 风格的 `{"outbounds":[{...}]}` |
| `YAML` | `proxies:` / `proxy:` 列表，或裸列表，每项以 `-` 起始 |

格式判断是**严格**的：遇到认不出的字段或层会被拒绝（报 `PARSE_ERROR` 并给出原因），
不会被宽松地猜成别的格式后悄悄解析出错误的条目。单行解析失败不会中断整个源：
坏行计入 `ignored`，其余照常入库。JSON / YAML 的正文有独立上限，命中上限会被记录
（`body_capped`），不会静默截断成假结果。

### 探测与增量

- 每个数据源可单独「检测」，结论为 `OK` / `EMPTY` / `HTTP_ERROR` / `NETWORK` / `TLS` / `SKIPPED`，
  `SKIPPED` 表示该源是本地或已禁用、本来就不该发请求。
- 探测结论、时间与 HTTP 状态随数据源行一起落盘，重启后仍能在后台看到。
- 抓取用 ETag / Last-Modified / 内容哈希判断是否变化；单源失败只影响该源。
- 最多 16 个数据源，按列表顺序（可 ↑ / ↓ 调整）与优先级拉取。

---

## 存储与分区

Flash 布局见 [`firmware/partitions.csv`](firmware/partitions.csv)：

| 分区 | 偏移 | 大小 | 用途 |
| --- | --- | --- | --- |
| `nvs` | 0x9000 | 24 KB | Wi-Fi、后台密码、数据源表、协议开关、云端设置 |
| `phy_init` | 0x11000 | 4 KB | RF 校准 |
| `factory` | 0x20000 | 7 MB | 唯一应用槽（固件 + 内嵌前端），不支持 OTA |
| `storage` | 0x720000 | 8.81 MB | LittleFS：代理表、检测历史、同步队列 |

`storage` 里放的是「能被重建、但重建很贵」的东西：代理原始 URI、每个条目的统计记录
（首次/最近出现、最近检测、成功与连续失败次数、延迟、状态、来源）、检测历史环、
抓取断点与待上传队列。整片重烧会清掉它们。

落盘文件带格式版本号，版本不对的行**丢弃而不是强行解读**：`sources.dat` / `progress.dat`
保持 v1（升级后运营者配置的数据源不会丢）；`nodes.dat` / `seen.dat` 为 v2，因为指纹算法在
v2 中把每个影响线路的字段都算进去了，旧指纹在新固件里永远不会再命中，留着只会占满代理表。

> **从 Node Inspector 更名为 ProxyInspector 的兼容性**：设备内的持久化与协议标识已随更名一起
> 更换——NVS 命名空间 `pxicfg`、缓存文件头 `pxisrc` / `pxinod` / `pxiseen` / `pxiprg`、
> TLS DRBG 标签 `proxyinsp-tls`、L3 token `proxyinsp-ok`（内置检测走公共 204 端点，
> 不使用 token；该 token 只出现在核心库测试与语料里）。旧固件升级到本版后：旧 NVS 命名空间
> 里的配置读不到（表现为设备重新进入配网），`storage` 里的旧缓存文件因文件头不匹配会被整份
> 忽略并重建。这是**有意不保留旧数据兼容**的取舍。

NVS **故意不加密**：本布局没有 `nvs_keys` 分区，开启 NVS 加密会让 IDF 的
`nvs_sec_provider.c` 直接编译失败（`HMAC_EFUSE_KEY_ID out of range`）。

---

## 云端同步（可选）

不配也能完整使用。当前固件内置的写入目标是 **SQLPub（MySQL 共享库）的 REST API**，
在「配置 → 同步配置」卡片里把「云 写入地址」选成 `SQLPUB`，填好 **API Key**、**数据库名称**、
**表名** 三项即可；选 `关闭` 则完全不发请求。

设备的调用方式（与 [SQLPub API 文档](https://sqlpub.com/docs/api) 一致，路径固定，无需配置 URL）：

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| `POST` | `/api/v1/databases/{database_name}/execute` | 批量 `INSERT` 检测记录 / 代理最新出口状态 / 心跳 |

- 请求头 `Authorization: Bearer <API Key>` + `Content-Type: application/json`
- 请求体只有一个字段：`{"sql":"<完整 SQL 语句>"}`
- 成功时 `data` 为 `{"rowsAffected":N,"lastInsertId":0}`；设备据此确认整批已落库，
  确认后才从本地环形队列删除这批记录（未确认则保留并按退避重试）

**同步是单向的，设备不拉取任何东西。** 配置与数据源表只由设备自己的 Web 后台持有，
云端无法静默改写它们，设备发出的每个请求都由运维者在后台配置。核心层保留了合并
`via=cloud` 结果的解析接口，但当前设备层没有拉取链路——这是刻意的边界，详见
[`docs/api/CLOUD_API.md`](docs/api/CLOUD_API.md)。

约定：

- `Authorization: Bearer <API Key>`，Key 只填在设备后台，固件从不把它写进日志或记录；
- 单批上限 100 条、请求体上限 24 KB；
- `rowsAffected` 正常返回即视为成功；`408 / 429 / 5xx` 与断网按指数退避重试（15 s 起，上限 900 s，最多 5 次）；
- 其余 `4xx` 永久丢弃——坏行不能把队列堵死；
- 表名与数据库名都按裸标识符校验（只允许字母、数字、下划线），直接拼进 SQL 也不可能注入。

### SQLPub 建表语句

在 SQLPub 控制台「Web SQL 客户端」里执行。下面的 `node_checks` 是**表名前缀**，
对应后台「同步配置 → 表名」；改前缀就整段替换掉前缀。

设备会写三张表：`<表名>_checks`（检测流水）、`<表名>_nodes`（代理最新出口状态）、`<表名>_status`（设备心跳）。

```sql
-- 1. 检测流水：一台设备每完成一次检测就追加一行
--    唯一键 (device, fingerprint, checked_at) 让重复上传天然幂等
CREATE TABLE IF NOT EXISTS node_checks_checks (
  id          BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT COMMENT '自增主键',
  device      VARCHAR(32)      NOT NULL COMMENT '设备名，固定为设备广播的热点名（ProxyInspector-XXXX，由 MAC 派生，不可改）',
  fingerprint CHAR(8)          NOT NULL COMMENT '代理指纹，出口地址 + 协议参数的 crc32，8 位十六进制；不是 URI 本身',
  protocol    VARCHAR(16)      NOT NULL COMMENT '协议：http / https / socks4 / socks4a / socks5 / other',
  state       VARCHAR(16)      NOT NULL COMMENT '检测状态：valid / invalid / retest / timeout / auth_failed 等',
  latency_ms  INT UNSIGNED     NOT NULL DEFAULT 0 COMMENT '本次检测耗时（毫秒）',
  checked_at  INT UNSIGNED     NOT NULL COMMENT '检测完成时间（Unix 秒）',
  level       TINYINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '连通深度 0-5：0 未连通，5 代理请求成功',
  reach       VARCHAR(16)      NOT NULL DEFAULT 'none' COMMENT '最远到达：none / dns / tcp / tls / auth / proxy',
  via         VARCHAR(8)       NOT NULL DEFAULT 'device' COMMENT '检测来源：device 本机 / cloud 云端',
  reason      VARCHAR(191)     NOT NULL DEFAULT '' COMMENT '失败原因码，如 tcp_timeout、tls_verify；成功时为空',
  checker     VARCHAR(64)      NOT NULL DEFAULT '' COMMENT '发起检测的数据源标识',
  PRIMARY KEY (id),
  UNIQUE KEY uk_device_fp_time (device, fingerprint, checked_at),
  KEY idx_device_time (device, checked_at),
  KEY idx_fp_time (fingerprint, checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='代理出口检测流水，只追加不修改';

-- 2. 代理最新出口状态：每个指纹一行，设备用 ON DUPLICATE KEY UPDATE 覆盖
CREATE TABLE IF NOT EXISTS node_checks_nodes (
  device        VARCHAR(32)  NOT NULL COMMENT '设备名',
  fingerprint   CHAR(8)      NOT NULL COMMENT '代理指纹，8 位十六进制',
  protocol      VARCHAR(16)  NOT NULL COMMENT '协议',
  state         VARCHAR(16)  NOT NULL COMMENT '最近一次检测状态',
  latency_ms    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '最近一次延迟（毫秒）',
  success_count INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '累计成功次数',
  fail_count    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '累计失败次数，达到后台「最大重试」后条目会被本地删除',
  source_id     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '来源数据源 id',
  first_seen    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '首次发现该条目的时间（Unix 秒）',
  last_seen     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '最近一次仍出现在订阅里的时间（Unix 秒）',
  last_check    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '最近一次检测时间（Unix 秒）',
  updated_at    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '云端该行最后更新时间（Unix 秒）',
  PRIMARY KEY (device, fingerprint),
  KEY idx_device_state (device, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='代理最新出口状态，按指纹覆盖';

-- 3. 设备心跳：一台设备一行；run_s 是累计「实际检测运行时长」，不含通电空转
CREATE TABLE IF NOT EXISTS node_checks_status (
  device      VARCHAR(32)  NOT NULL COMMENT '设备名，主键（一台设备一行）',
  uptime_s    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '本次上电以来的秒数',
  run_s       INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '累计实际检测运行秒数，仅 RUNNING 时累加',
  fw          VARCHAR(32)  NOT NULL DEFAULT '' COMMENT '固件版本，如 v1.0-0754e1c',
  ip          VARCHAR(15)  NOT NULL DEFAULT '' COMMENT '设备当前 IPv4 地址',
  state       VARCHAR(16)  NOT NULL DEFAULT '' COMMENT '状态机状态：IDLE / READY / RUNNING / ERROR 等',
  rssi        INT          NOT NULL DEFAULT 0 COMMENT 'Wi-Fi 信号强度（dBm，负数）',
  heap_kb     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '当前空闲堆（KB）',
  nodes_total INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '本地代理条目总数',
  nodes_valid INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '本地出口有效条目数',
  queue       INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '尚未上传的记录条数',
  sources     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '已配置的数据源数量',
  updated_at  INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '该行最后更新时间（Unix 秒）',
  PRIMARY KEY (device)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='设备心跳，按设备名覆盖';
```

**表设计要点**

| 表 | 写入方式 | 幂等键 | 增长 |
| --- | --- | --- | --- |
| `<表名>_checks` | `INSERT`，只追加 | `(device, fingerprint, checked_at)` 唯一 | 随检测次数线性增长，需定期清理 |
| `<表名>_nodes` | `INSERT … ON DUPLICATE KEY UPDATE` | `(device, fingerprint)` 主键 | 收敛于条目数 |
| `<表名>_status` | `INSERT … ON DUPLICATE KEY UPDATE` | `device` 主键 | 收敛于设备数 |

- 指纹是代理条目（出口地址 + 协议参数）的 `crc32`，**不是 URI，也不含任何凭据**；云端因此拿不到订阅内容。
- `checked_at` / `first_seen` 等时间列统一用 Unix 秒（`INT UNSIGNED`），
  查询时用 `FROM_UNIXTIME(checked_at)` 转成可读时间。
- 清理旧流水（保留 30 天）：

```sql
DELETE FROM node_checks_checks WHERE checked_at < UNIX_TIMESTAMP() - 30 * 86400;
```

### 部署参考后端（Cloudflare Workers + D1）

仓库带了一套零依赖、无框架的参考实现：

```sh
cd cloud/worker
npm install
npx wrangler d1 create proxyinspector      # 把 database_id 填进 wrangler.toml
npx wrangler d1 execute proxyinspector --file=../schema.sql --remote
npx wrangler deploy
```

然后在设备「配置 → 同步配置」里把「云 写入地址」选成 `SQLPUB`，并填 API Key 与数据库名；
这套 Workers 后端只作协议参考，固件当前内置的写入目标是 SQLPub。

示例数据源行（`cloud/schema.sql` 里的 `github_sources.type` 现在只有 `online` / `local`）：

```sql
INSERT INTO github_sources
  (device, source_id, name, url, type, parser, priority, enabled, fetch_interval_s, max_download, updated_at)
VALUES
  ('pi-one', 1, 'list-a', 'https://raw.githubusercontent.com/<user>/<repo>/main/list.txt', 'online', 'auto', 0, 1, 3600, 262144, unixepoch()),
  ('pi-one', 2, 'paste',  'local://', 'local', 'auto', 1, 1, 3600, 262144, unixepoch());
```

**固件只认 HTTP 契约**：换 Supabase、自建服务、任何能实现上表的东西都可以，
不要求 Cloudflare。完整契约见 [`docs/api/CLOUD_API.md`](docs/api/CLOUD_API.md)，
部署与排障见 [`docs/cloud/DEPLOY.md`](docs/cloud/DEPLOY.md)。

---

## 从源码构建

### 方式一：GitHub Actions（推荐，本机不用装工具链）

Actions 页面 → **固件构建与发布** → **Run workflow**，**不需要填版本号**。

版本号自动取 **`v1.0-<7 位提交短 SHA>`**（如 `v1.0-0754e1c`），同时作为 Release tag、
Release 标题与固件内的版本标识（真机 `GET /api/version` 可直接看到）。同一提交重复构建会覆盖
同名 Release，不同提交各留一个，历史全部保留。

构建**只手动触发**：push / PR / 打 tag 都不会自动跑固件构建——未经确认不应该发出固件。

流水线先跑主机单元测试（C 核心 + Rust 核心，编译快、失败原因精确），通过后才进入固件构建，
避免逻辑回归被编译产物掩盖。

产物：

| 文件 | 用途 |
| --- | --- |
| `esp32-s3-proxy-inspector-factory-16MB.bin` | **整片烧录（USB）**：`0x0` 起、按 16 MB 填满的合并镜像 |
| `esp32-s3-proxy-inspector.elf` / `esp32-s3-proxy-inspector.map` | 崩溃 backtrace 地址反解 |
| `build-info.txt` | 版本、提交、IDF 版本、构建序号 |

不再产出分片 `bootloader.bin` 等单体 bin 与 `flasher_args.json`：内容已全部包含在 factory 镜像里。

### 方式二：本地 ESP-IDF

需要 **ESP-IDF v5.5.x**（LTS，CI 默认容器 `v5.5.1`）。

```sh
cd firmware
rm -f sdkconfig sdkconfig.old        # 从 sdkconfig.defaults 重新生成
idf.py set-target esp32s3
# 版本号与 CI 规则一致：v1.0-<7 位短 SHA>；不传时落到默认值 "1"
export PI_GIT_COMMIT="$(git rev-parse --short=7 HEAD)"
idf.py -DPROJECT_VER="v1.0-$PI_GIT_COMMIT" build
idf.py -p <PORT> flash monitor
```

> 重烧 factory 合并镜像会覆盖 `nvs`（Wi-Fi、后台密码、数据源、云端设置）与
> `storage`（代理表、检测历史、同步队列），等于恢复出厂。

### 关键 sdkconfig 选择（`firmware/sdkconfig.defaults`）

| 配置 | 值 | 原因 |
| --- | --- | --- |
| `CONFIG_ESPTOOLPY_FLASHSIZE_16MB` | 开 | 分区表按 16 MB 规划 |
| `CONFIG_SPIRAM_MODE_OCT` | 开 | R8 是 Octal PSRAM，Quad 会识别不到 |
| `CONFIG_SPIRAM_SPEED_120M` | 120 MHz | 订阅解析要跨 PSRAM 总线扫多 MB 正文 |
| `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY` | 开 | 检测队列与代理表暂存必须落在 PSRAM，否则链接时 `dram0_0_seg` 溢出 |
| `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL` | 4 KB | 网络栈与 TLS 缓冲不能跨 PSRAM 总线 |
| `CONFIG_LWIP_MAX_SOCKETS` | 16 | 后台 + 下载器 + 检测器 + 云上传 + DNS 并发 |
| `CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240` | 240 | 显式固定，不依赖 Kconfig 默认值 |
| `CONFIG_MBEDTLS_SSL_IN/OUT_CONTENT_LEN` | 16 KB | 与 `pi_tls.c` 的缓冲上限一致 |
| `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE` | 关 | 每个连接省下数 KB 内部 RAM |
| `CONFIG_HEAP_POISONING_COMPREHENSIVE` | 开 | 临时：用于定位一次写悬垂指针的崩溃，问题确认后可关 |

---

## 主机单元测试

两份核心都不依赖 ESP-IDF，在 PC 上就能跑整套回归。这是「检测判定必须能被证明」
的落地方式：判定表、状态机、帧格式都在 PC 上逐条断言，而不是靠真机上看日志猜。

```sh
# C 核心：任何 C11 编译器都能跑
sh tools/host_test.sh                 # 自动找 cc / gcc / clang
CC=/path/to/gcc sh tools/host_test.sh # 指定编译器
```

- 编译选项：`-std=c11 -O1 -g -Wall -Wextra -Werror`；目标文件写入 `$TMPDIR`，不污染仓库
- 13 个功能套件（`test/*.c`，另有 `pi_test.h` 断言头，不计入套件数）

| 套件 | 覆盖 |
| --- | --- |
| `test_cloud` | 云端契约、幂等、退避、毒行丢弃 |
| `test_l3` | L3 判据：204 空体、非 204、token、截断与溢出 |
| `test_check` | 结果映射、reach、node-fault 判定、复检与阈值 |
| `test_subparse` | TXT / Base64 / JSON / YAML 解析 |
| `test_cache` | 数据源/代理/统计/断点的编码与解码 |
| `test_corpus` | `tests/corpus/` 真实语料对照 |
| `test_node` | 代理 URI（http/https/socks）解析、指纹、base64 |
| `test_state_machine` | 采集/检测状态机 |
| `test_fetch` | 增量抓取判定（ETag / 时间 / 哈希） |
| `test_sched` | 调度、批次、复检排序、`status()` 与 `pick()` 时钟一致 |
| `test_collect` | 采集计数与限额 |
| `test_probe` | 数据源探测分类 |
| `test_json` | 最小 JSON 解析器 |

> 具体断言条数与语料计数会随提交变化，以 `tools/host_test.sh` 的实时输出为准；
> 历史记录见 [`docs/testing/`](docs/testing/)。

```sh
# Rust 核心：no_std、零三方依赖，stable 工具链即可
cd rust && cargo test                 # 单测 + tests/corpus.rs 语料回归
cd rust && cargo clippy --all-targets -- -D warnings
```

Rust 侧同样带语料回归（`rust/proxyinsp-core/tests/corpus_cases.json`），与 C 版共用同一份
`tests/corpus/corpus_expected.json` 的判定结论：一边改了判定、另一边没跟上，测试会直接失败。

真机端到端检查清单见 [`docs/testing/phase-5-tests.md`](docs/testing/phase-5-tests.md)，
一次完整的真机接口核查记录见 [`docs/testing/full-api-report.md`](docs/testing/full-api-report.md)。

---

## 仓库结构

```text
firmware/
├── CMakeLists.txt                  # ESP-IDF 工程入口
├── partitions.csv                  # 16 MB 分区表（单应用 7 MB + 8.81 MB LittleFS）
├── sdkconfig.defaults              # R8N16 默认配置（Octal PSRAM、16 MB flash）
├── components/proxyinsp_core/       # ★ 纯 C 核心：零 IDF 依赖，可主机测试
│   ├── include/proxyinsp/           #   json subparse node check l3 sched fetch
│   │                               #   collect cache probe cloud
│   │                               #   state_machine
│   ├── src/
│   └── test/                       #   13 个主机测试套件
└── main/                           # 设备层（C/C++）：只做 I/O 与调度
    ├── app_main.c
    ├── pi_wifi.cpp  pi_tls.c  pi_http_client.cpp  pi_fetch.c
    ├── pi_store.cpp  pi_config.c  pi_state.c  pi_hwinfo.c  pi_diag.c
    ├── pi_collector.c  pi_checker.c  pi_checker_exec.c
    ├── pi_probe.c  pi_sources_api.c  pi_cloud.c
    └── pi_web.cpp                  # 内置 SPA + JSON API
rust/
├── Cargo.toml                     # workspace（成员只有核心库，主机 cargo test 直接可用）
└── proxyinsp-core/                 # ★ 同一套判定模型的 Rust 实现：no_std、零依赖、禁 unsafe
    ├── src/                       #   node subparse base64 clash json fixed crc32
    │                              #   check sched store api
    └── tests/                     #   语料回归（与 C 版共用同一份期望结果）
cloud/
├── worker/src/index.js             # 参考后端（Cloudflare Workers + D1，零依赖）
├── worker/wrangler.toml
├── worker/scripts/enroll.sh        # 设备令牌登记
├── worker/package.json
└── schema.sql                      # 建表 + 协议初始行
tests/corpus/                       # 真实订阅语料与期望结果对照
tools/host_test.sh                  # 主机测试入口
docs/
├── requirements/                   # PRD 归档 + 决策记录（差异以此为准）
├── architecture/                   # 总体设计与可行性
├── hardware/                       # 板子、分区、首次上电
├── api/                            # 云端 API 契约
├── cloud/                          # 后端部署
└── testing/                        # 各阶段测试记录 + CI 构建/烧录说明
.github/workflows/firmware.yml      # 主机测试 + 固件构建 + Release
```

**分层原则**：`proxyinsp_core` 里不出现任何 `esp_*` 符号；`main/` 里不出现判定规则。
判定改了，主机测试必须跟着改；传输改了，判定不该动。这条边界是这套代码能被验证的前提。

---

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [`docs/requirements/PRD.md`](docs/requirements/PRD.md) | 需求原文归档（开发依据） |
| [`docs/requirements/DECISIONS.md`](docs/requirements/DECISIONS.md) | **与 PRD 的差异及确认来源**，冲突时以此为准 |
| [`docs/architecture/DESIGN.md`](docs/architecture/DESIGN.md) | 总体架构、状态机、数据流、存储、安全 |
| [`docs/architecture/FEASIBILITY.md`](docs/architecture/FEASIBILITY.md) | 可行性分析与技术选型 |
| [`docs/hardware/BOARD.md`](docs/hardware/BOARD.md) | 开发板规格、分区、首次上电 |
| [`docs/api/CLOUD_API.md`](docs/api/CLOUD_API.md) | 云端 API 契约（含设备侧合并与幂等规则） |
| [`docs/cloud/DEPLOY.md`](docs/cloud/DEPLOY.md) | Workers + D1 部署、令牌登记 |
| [`docs/testing/gha-build.md`](docs/testing/gha-build.md) | CI 构建、烧录、常见失败排查 |
| [`docs/testing/full-api-report.md`](docs/testing/full-api-report.md) | 真机路由实测与缺陷修复记录 |
| [`docs/testing/phase-*.md`](docs/testing/) | 各阶段测试记录与真机验证项 |

---

## 已知限制

- **只支持 2.4 GHz Wi-Fi**（硬件限制）。
- **自有代理协议不检测**：VLESS / VMess / Trojan / SS / Hysteria2 / TUIC 不解析、不检测，
  行记为 `NOT_TARGET`。设备只给 HTTP / HTTPS / SOCKS 代理下结论。
- **代理上的封装传输与 REALITY 不检测**：解析保留，状态标 `UNSUPPORTED`。
- **不支持 OTA**：只有一个 `factory` 应用槽，升级只能 USB 重烧。
- **代理出口证书默认不校验**：按 SNI 正确握手即可，证书状态单独记录，可切严格模式。
- **L3 的请求是 HTTP over tunnel**，不是 HTTPS-over-CONNECT。这样同一条判据能覆盖 TCP / TLS / WS
  全部分支，且不需要在一次检测预算里再套一层握手。隧道本身若带 TLS，流量仍在该层内加密。
- **在线数据源不支持在后台改成本地源**：避免误把旧订阅的内容清掉，需要就新建一个本地源。
- **最多 16 个数据源**，单个在线源正文有独立上限。
- **真机端到端验收依赖真实活跃代理与联网环境**：离线环境只能证明「机制正确」，
  不能证明「出口有效」。真机检查清单见 [`docs/testing/phase-5-tests.md`](docs/testing/phase-5-tests.md)。
- **检测并发最大 2**：受内存与射频时间片限制，不是可任意调大的参数。

---

## 故障排查

| 现象 | 先看什么 |
| --- | --- |
| 烧完连不上热点 | 是否按 RST 启动；串口是否有启动日志；板子是否 R8N16（Quad PSRAM 会认不到） |
| 分不清跑的是不是新固件 | `curl http://<IP>/api/version`，对比提交号与编译时间 |
| 配网后找不到设备 | 路由器 DHCP 列表按 MAC 找；串口日志里有 IP |
| 数据源一直抓不到 | 「数据源」页点该卡「检测」，看是 `NETWORK` / `TLS` 还是 `HTTP_ERROR` |
| 数据源一直 `PARSE_ERROR` | 正文里有认不出的字段/层，看该源的 `error`；改到在线源或改用 `local` 手动整理 |
| 改了数据源没生效 | 运行中数据源只读，先在「概览」点「停止」 |
| 旧固件升级后数据源类型 | 旧的 `raw` / `repo` / `api` / `http` 一律按「在线」读入，无需重配 |
| 条目全是 `UNSUPPORTED` | 该列表里的代理都带 ws / grpc / reality 等本机不支持的封装 |
| 条目全是 `NOT_TARGET` | 该列表是 VLESS / VMess / Trojan / SS 等自有协议，本机只检测 HTTP / SOCKS 代理 |
| 条目全是 `TIMEOUT` | 先确认设备自己能上网，再看 L3 目标是否可达 |
| 后台某页 404 或空 | 先「停止」，再回到该页刷新 |
| CI 构建失败 | [`docs/testing/gha-build.md`](docs/testing/gha-build.md) |
| 崩溃需要反解地址 | 用同一版本的 `esp32-s3-proxy-inspector.elf` / `.map` |

---

## 安全说明

这套固件处理的是代理凭据，因此边界要说清楚：

- **配网热点是开放的、无密码**，仅在未配置 Wi-Fi 时存在，配网成功即关闭。首次配网请在可信环境完成。
- **管理后台只有密码，没有 HTTPS**（明文 HTTP + 会话 Cookie），默认只应在内网使用；
  不要把管理端口映射到公网。
- **`nvs` 不加密**：Wi-Fi 密码、后台密码、云端令牌以明文形式存放于 Flash。能物理接触设备的人
  可以读出它们。这是当前布局的取舍，不是疏忽。
- **日志与失败原因里不写凭据**：`reason` 字段是日志安全的短字符串，代理 URI 的敏感部分不进日志；
  云端参考实现也不把 token 或请求体写进日志。
- **服务端只存 `sha256(token)`**：数据库泄露不等于设备令牌泄露。
- **代理出口证书默认不校验**：这是被测代理出口的属性，不代表对你的云端 API 的连接也不校验——
  出站 API / 传输 TLS 始终校验。
- **仓库与文档中不含真实代理凭据**：`tests/corpus/` 里是脱敏语料。

---

## 设计决策：与需求原文的差异

需求文档 V1.0 是开发依据，但若干处在开发中经确认做了调整，全部记录在
[`docs/requirements/DECISIONS.md`](docs/requirements/DECISIONS.md)。最影响使用者的几条：

| # | 调整 |
| --- | --- |
| D1 | 管理后台从「云端 Web 后台」改为**设备本地 Web 后台**（访问设备 IP） |
| D2 | 云端只交付 **API 契约 + 建表 SQL + Workers/D1 参考实现**，不做独立图形后台 |
| D4 | 代理出口 TLS 证书**默认不校验**，证书状态单独记录，可切严格 |
| D5 | **纯 C 核心 + ESP-IDF 设备层**两层结构，核心可主机测试 |
| D7 | 收敛检测面：只检测 HTTP / HTTPS / SOCKS 代理，VLESS / VMess / Trojan / SS / Hysteria2 的解析与检测代码整体移除，行记为 `NOT_TARGET` |
| D8 | 增加阶段 5.5 端到端验证与质量闸门 |
| D9 | 不强制安装 ESP-IDF / 主机编译器；构建与测试在需要时自行执行 |
| D10 | 设备层 `main/` 改为 C/C++，`proxyinsp_core` 保留纯 C 由 C++ 调用 |
| D11 | 固件自报构建身份（启动首行 + 免登录 `GET /api/version`），用于区分「旧 bin 重烧」与「新代码真有问题」 |
| D12 | 判定核心增加 **Rust 实现**（`rust/proxyinsp-core`，`no_std`、零依赖、禁用 unsafe、主机测试），与 C 核心共用同一份语料期望 |
| D13 | **不支持 OTA**：分区表只有一个 `factory` 应用槽，升级一律 USB 重烧整片镜像 |
| D14 | 数据源类型简化为 **在线 / 本地** 两种，正文格式恒为自动识别；旧类型码升级后按在线读取 |
| D15 | 项目更名为 **ESP32-S3 ProxyInspector**：固件工程 `esp32-s3-proxy-inspector`，内部前缀 `pi_`/`PI_`，持久化与协议标识（NVS / 缓存文件头 / L3 token）同步更换，不保留旧数据兼容 |

完整表格（含用户确认来源）见该文件。

---

## 许可证

本仓库尚未附带 `LICENSE` 文件。在它被添加之前，默认保留所有权利；
如需开源复用，请先补一个许可证（如 MIT / Apache-2.0）。
