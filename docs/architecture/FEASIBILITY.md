# 可行性评估与风险（第一步：A / B / C / E）

> 数据全部来自 2026-12-24 用公开节点源做的**真实只读统计**（约 2.3 万条节点行）。
> 复现方法见文末。

## A. 可行性结论（一句话版）

**可行，但必须重新定义“本机能检测”。** 真实节点源里约 **62%** 的节点是 REALITY / xhttp / gRPC / Vision Flow，这些在本机既不稳定也不值得做；
剩下约 **38%（约 1.4 万条去重配置）** 落在 VLESS+TCP/WS(±TLS)、Trojan+TCP/WS+TLS、VMess AEAD+TCP/WS(±TLS)、Hysteria2 上——**这是本机可真实检测的合理范围**，
配合云端检测 + 端点级去重，可以在 ESP32-S3 上跑出有意义、可持续更新的有效节点库。

## B. 硬件资源与协议兼容性

### B.1 已核实的硬件事实

| 项目 | 事实 | 对设计的影响 |
|---|---|---|
| Flash | 16MB；开发板命名中的 R8N16 = 8MB PSRAM + 16MB Flash | 分区：factory 应用槽 7MB（不支持 OTA） + LittleFS 及余量 |
| PSRAM | 8MB **Octal** SPI PSRAM | 必须 `CONFIG_SPIRAM_MODE_OCT=y`，启动时用 `esp_psram_get_size()` 实测 |
| 内部 SRAM | 512KB | **TLS 带宽缓冲必须从堆分配**（无法静态占用 16–32KB 连续缓冲）；每个 TLS 会话约 40–64KB 带宽 + 握手峰值 ~30KB |
| Wi-Fi | 只支持 2.4GHz | 5G-only 环境下设备不可用（文档需说明） |
| 连接数 | `lwip` 默认 10 个 socket，httpd 自己至少吃 2 个 | 下载 + 检测 + 上传 + 本地 web 需最少 8–10 个空闲 socket → `CONFIG_LWIP_MAX_SOCKETS=16` |
| TLS 证书 | 只能拿到 **DER 证书**（`esp_tls_get_peer_common_name` / `esp_tls_get_peer_cert_der`），没有 X.509 解析器 → 无法做 CN/SAN 匹配 | 证书校验只能做“链校验 + 记录证书是否存在/是否自签”，严格的 **证书↔SNI 匹配本机做不到**（进一步支持 D4 的默认跳过策略） |
| 测试目标 | CN 网络下 `www.gstatic.com` / `www.google.com` 不可靠 | 默认测试目标 `connectivitycheck.gstatic.com` / `www.cloudflare.com` / `www.baidu.com`，**后台可配轮换** |

### B.2 内存预算（每类任务实测前的设计上限）

| 任务 | 峰值估算 | 备注 |
|---|---|---|
| HTTP 下载一个数据源 | 4–8KB 流式缓冲 + 8–16KB TLS | 流式下载，不整体入内存；超 `max_download_size` 立即中止 |
| 解析一批 100 节点 | PSRAM 40–80KB | 节点结构体在 PSRAM |
| VLESS/Trojan 检测会话 | 内部 SRAM ~90–140KB | TLS 上下文 + 带宽缓冲（从堆）+ 代理连接 |
| VMess 检测会话 | 内部 SRAM ~100–150KB | 额外 AES-128-GCM（硬件加速） |
| Hysteria2（QUIC）会话 | 内部 SRAM ~150–220KB（预估） | 自研 QUIC 栈，需要单独压力测试 |
| 本地 Web（httpd）+ 心跳 | ~30KB | 必须与检测共存 |

并发 2 时（后台可调至 2）最差叠加需留出 ≥100KB 内部 SRAM 余量 → **默认并发 1，只有实测余量足够才允许改 2**。

## C. 四种协议路线与风险

### C.1 真实数据分布（3 个公开源，2.3 万条）

| 分类 | 占比 | 本机策略 |
|---|---|---|
| `ss://` | 单源内 ~28% | AEAD 方法（`aes-128/256-gcm`、`2022-blake3-aes-128/256-gcm`）**本机支持**（L3，见 `ss.h`）；流密码、`chacha20-ietf-poly1305`、多用户 2022、插件一律 UNSUPPORTED（不进 INVALID） |
| VLESS + REALITY（多数带 Vision Flow） | ~22%（最单一最大类别） | **UNSUPPORTED（需云端检测）**。REALITY 需 uTLS 浏览器指纹 + X25519 握手，mbedTLS 不支持伪 ClientHello |
| VLESS + WS/WS+TLS / TCP/TCP+TLS | ~10% + 少量 | **本机支持**（L3） |
| VLESS + xhttp / gRPC / httpupgrade | ~8% | 本机 UNSUPPORTED；gRPC 可列入云端评测清单 |
| Trojan + TCP/WS + TLS | ~3.5% | **本机支持**（L3） |
| VMess AEAD + TCP/WS (±TLS) | ~7% | **本机支持**（L3，需自实现 AEAD 头） |
| VMess aid≠0 / kcp / grpc | <1% | 识别后 UNSUPPORTED（旧 non-AEAD 不实现） |
| Hysteria2 | ~1% | 自研最小 QUIC，时间盒评估（见下） |

### C.2 VLESS

- **走线**：`esp_tls`（真实 SNI，`skip_cn_verify` 默认开）→ `[TLS] [WS 握手 Upgrade]` → VLESS 请求头（version 0 / UUID / 命令 0x01 / 端口 / atyp+地址）→ 读响应头（version/status）→ 发送 `GET /generate_204 HTTP/1.1` 经代理 → 校验响应。
- **风险**：① TCP-only VLESS 的服务器 / 端口里大量是**被墙的裸端口**（真实源里端口集中在少数 IP 的高位端口）→ 命中率低是数据决定的，不是代码错；② REALITY/Flow/xhttp/gRPC 必须严格识别为 UNSUPPORTED；③ 部分服务器要求 `allowed_users` 精确匹配 UUID。
- **结论**：模式清单：`tcp / ws / ws+tls / tcp+tls`；`tls` 时 `security=tls`，`encryption=none` 才支持。

### C.3 Trojan

- **走线**：`esp_tls`（SNI 默认 = 节点 host）→ 发送 `password(hex SHA224) CRLF cmd(0x01) CRLF atype addr port CRLF CRLF` → 读响应（通常服务端不回应，靠代理请求结果判断）→ 经代理发 HTTP 请求校验。
- **风险**：认证失败与目标不可达**都表现为连接被关闭** → 必须用“经代理请求结果 + 再测一次直连对照”区分 `AUTH_FAILED`（节点端口本身可达但代理无响应）与 `REMOTE_ERROR`；Trojan 普遍带自签证书 → 依赖 D4。
- **结论**：模式清单：`tls+tcp / tls+ws`；`reality` 不本机支持。

### C.4 VMess

- **走线**：标准 AEAD（VDLX/VMess AES-128-GCM）请求头，`esp_aes_gcm` 硬件加速；`KDF`= HMAC-SHA256 自实现（mbedTLS 有原语）；传输 `tcp / ws`，TLS 由 `esp_tls` 承担；响应头为 AEAD，随后是明文 HTTP 响应。
- **风险**：① 协议头实现细节多（时间戳容差 ±30s、aid 兼容、length 字段），需要精确的单测向量对照 PC 端 mihomo 的结果；② 旧 non-AEAD VMess 不实现（明确标 UNSUPPORTED）；③ 时钟必须通过 SNTP 同步，否则 headers 被拒。
- **结论**：模式清单：`tcp / tcp+tls / ws / ws+tls`，**仅 aid=0 的 AEAD**。
- **实现现状（已对齐）**：`ni_checker_exec.c` 的 `check_vmess` 接收 `ws_rx_t *`，AEAD 帧的每一次
  写走 `ws_send`、每一次读走 `ws_read`，与 VLESS/Trojan 共用同一套 WS 帧封装/解包（帧边界与
  协议边界无关，`ws_rx_t` 跨请求与响应全程持有状态）；`ni_exec_supported()` 由原来的仅
  `NI_TRANSPORT_NONE` 放宽为 `NONE | WS`。`chacha20-poly1305` 与 `alterId > 0` 仍为 UNSUPPORTED。

### C.5 Hysteria2

- **事实**：ESP-IDF 无 QUIC，需要自研最小 QUIC v1（INITIAL 握手 + 1-RTT 数据）或用第三方库（如 `ngtcp2`/`quiche`，C 实现但体积大、无官方 ESP-IDF 移植）。
- **决策**（用户确认）：自研最小 QUIC 栈尝试，**时间盒 2 天**；附带的额外研发项：Hysteria2 的 QUIC 流使用 **HTTP/3 式 framing**（需最小 QPACK 开发），Hysteria2 还定义了自定义 HTTP/3 设置帧 `SETTINGS_HYSTERIA_AUTH` 与 UDP 拥塞控制（BBR）。自研范围：QUIC v1 握手 + TLS 1.3（mbedTLS）+ H3 HEADERS 最小实现 + Hysteria2 认证 → 经 `CONNECT` 请求 TLS 测试站点。
- **风险**：QUIC 调用 `mbedtls_ssl_set_secret` 之外的 TLS 1.3 keylog 接口——`mbedtls_ssl_get_record_secret` 需 3.6+，可能不可用 → 优先用 `esp_tls` 的底层 `esp_tls_get_ssl_context()` 拿 `mbedtls_ssl_context`；若不支持，标记为**不可实现，转云端**。
- **结论**：默认标 `CLOUD_REQUIRED`；时间盒到期未通过 L3 → 永久标记“需云端检测”，不宣称完成。
- **D7 收口结论（已完成）**：时间盒到期，本机实现**不可行**，永久转云端检测。判据：
  1. QUIC 必须拿到 TLS 1.3 的握手/RTT 密钥，而该能力依赖 `mbedtls_ssl_get_record_secret`（3.6+），
     IDF 构建未暴露；`esp_tls_get_ssl_context()` 只能拿到 `mbedtls_ssl_context`，没有密钥导出接口。
  2. 即便密钥可得，仍需 QUIC v1 帧/握手 + H3 HEADERS + 最小 QPACK + `SETTINGS_HYSTERIA_AUTH` + BBR，
     远超时间盒且无法在主机侧验证。
  3. 因此 `node.c::classify()` 对 Hysteria2 **永久**返回 `UNSUPPORTED`、reason `quic (cloud required)`，
     由 `cloud.h` 的云端结果回填链路（`ni_cloud_parse_results`）补充状态；绝不返回 INVALID/CONFIG_ERROR。

## E. 阶段计划、依赖与验收计划

> 每个阶段产出：代码 + 真实测试结果（在自己的环境能跑的范围内）+ 构建/烧录说明。
> 因用户要求不安装工具链（D9），固件 `idf.py build` 由用户在装好 IDF 后执行；我会在每阶段末尾给出确切命令与预期输出。

| 阶段 | 内容 | 依赖 | 验收（可执行） |
|---|---|---|---|
| **1** 硬件与基础系统 | IDF 工程骨架、分区表、sdkconfig、硬件自检、Wi-Fi 管理、状态机（**上电必 IDLE**）、手动启动/停止、LittleFS 挂载与崩溃恢复 | — | 状态机主机测试；上电进入 IDLE 的日志/接口；Flash/PSRAM 实测报告 |
| **2** 采集与解析 | 数据源管理（本地后台配置）、流式下载、TXT/Base64/JSON/YAML、四种 URI 解析、统一节点模型、指纹、端点级去重、分批与断点 | 1 | 用真实源做解析/分类覆盖率报告（不联网部直连）；主机单测 |
| **3** VLESS + Trojan | 实际握手 + 认证 + L3 代理访问、延迟、失败分类、复检；测试目标轮换；端点级去重 | 2 | 对真实源抽样：报告每个失败原因计数、L3 通过节点清单、内存峰值 |
| **4** 云端 API 对接 | API 客户端（HTTPS + Token）、数据源拉取、批量上传、断网暂存、幂等、补传；**API 契约文档 + 建表 SQL + 参考 Worker** | 1,3 | 契约单测（请求/响应/重试/幂等）；用参考服务联调一次（可选联网） |
| **5** VMess + Hysteria2 | 按 C.4 / C.5 | 3 | VMess 真实命中报告；Hysteria2 时间盒结论（支持/转云端） |
| **5.5** 端到端质量闸门 | 基线命中率（拿真实可通节点的期望命中率做基准）、失效检测、配置指纹记忆、端点级去重、测试目标健康检查 | 2,3,4 | 质量报告：命中率、污染率、端到端最小闭环 |
| **6** 交付固化 | 本地 Web 后台（深色 UI + 实时状态）、文档（烧录/部署/API/协议兼容性/已知限制/测试报告）| 全部 | 全量回归 + 72h 长跑脚本/监控项 |

### E.1 排期（按工作量估算，单线程）

| 阶段 | 估时 |
|---|---|
| 1 | 1–2 天 |
| 2 | 2–3 天 |
| 3 | 3–4 天 |
| 4 | 2–3 天 |
| 5 | 3–5 天（Hysteria2 时间盒 2 天） |
| 5.5 | 1–2 天 |
| 6 | 2–3 天 |
| **合计** | **14–22 天** |

## F. 质量闸门（阶段 5.5 的具体指标）

1. **命中率**：随机抽 300 个本机支持类节点，报告 L1/L2/L3 通过数与失败原因分布；拒绝只看“跑通一次”。
2. **失效检测**（最难的一条）：给每个节点额外跑一次**直连对照请求**（不经代理，用相同 URL 和相同超时）。对照直连成功 + 代理失败 ⇒ 至少是 `REMOTE_ERROR`，**不可判 INVALID**；对照直连失败 ⇒ 标记 `INCONCLUSIVE_DIRECT(network)`，也不判 INVALID。这是把“脏数据拒绝入库”落地的唯一可靠办法。
3. **基线校验**：用我们自己能确认的正常代理（例如 v2ray-node-library 里已确认可用的节点 / 用户本机代理）跑同一检测器，必须稳定 PASS。
4. **配置指纹记忆**：同一配置重复失败 3 次进入 `DEAD_CACHE`（简单 LRU 不落 Flash），保留窗口前不再检测，避免 1 万条脏节点每轮都消耗完整超时。
5. **测试目标轮换**：3 个目标按成功率加权轮换，避免单一目标被墙导致全库误判。
6. **端点级去重**：同一 `IP:端口` 已有有效节点、且本轮已测过该端点时，新配置记录其复用端点结果（状态字段 `ENDPOINT_REUSED`），不整轮全跑。

## 复现统计的方法

```bash
# 下载 3 个公开源（只读），统计协议与传输分布
curl -sSL https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/All_Configs_Sub.txt | base64 -d > nodes.txt
curl -sSL https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes >> nodes.txt
# 统计脚本见 scripts/analyze_corpus.mjs（阶段 2 交付，离线可跑）
```
