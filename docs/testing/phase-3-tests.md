# 阶段 3 测试记录：VLESS / Trojan 本机检测器

本文件记录阶段 3（`p3`）在主机上可复现的测试结果，以及需要 ESP-IDF / 实板才能
完成的部分。结构沿用 `phase-2-tests.md`。

## 1. 运行方式

```bash
sh tools/host_test.sh              # 自动找 cc / gcc / clang
CC=/path/to/gcc sh tools/host_test.sh
```

- 工具链：w64devkit GCC（仅临时目录，不写入仓库）
- 编译选项：`-std=c11 -O1 -Wall -Wextra -Werror`
- 新增于阶段 3 的测试源码：`test_check.c`、`test_sched.c`、`test_vless.c`、
  `test_trojan.c`、`test_l3.c`
- 被测源码：`firmware/components/nodeinsp_core/src/{check,sched,vless,trojan,l3}.c`
  （纯 C，无 ESP-IDF 依赖）

当前结果（14 个套件，全部通过）：

```
test_cache: 98 checks, 0 failures
check: 126 checks, 0 failures
collect: 46 checks, 0 failures
corpus: 103 checks, 0 failures
fetch: 73 checks, 0 failures
json: 29 checks, 0 failures
l3: 158 checks, 0 failures
node: 96 checks, 0 failures
sched: 61 checks, 0 failures
state_machine: 90 checks, 0 failures
subparse: 126 checks, 0 failures
trojan: 191 checks, 0 failures
vless: 79 checks, 0 failures
```

## 2. 模块划分（为什么这样切）

阶段 3 的全部协议逻辑都是**纯 C、零分配**，放在 `nodeinsp_core` 里；设备层
（`firmware/main`）只负责 I/O：

| 层 | 位置 | 职责 |
|---|---|---|
| 判定策略 | `sched.c/.h` | 选谁检测、并发上限、超时看门狗、复检退避 |
| 结果分类 | `check.c/.h` | 把一次传输结果映射为 PRD §6.3 的统一状态 |
| 协议帧 | `vless.c/.h`、`trojan.c/.h` | 生成字节，不碰 socket |
| L3 判定 | `l3.c/.h` | 测试请求内容 + 响应解析 + 通过判据 |
| 传输 | `firmware/main/ni_tls.c/.h` | TCP 连接、TLS 握手、SNI、证书摘要、预算收发 |

好处：帧格式与「什么算通过」可以在主机上逐字节验证，板上只剩网络不确定性。

## 3. 各套件覆盖的契约

| 套件 | 契约 |
|---|---|
| `test_check` | `ni_result_t` → `ni_check_state_t` 一一映射；`UNSUPPORTED` / `CONFIG_ERROR` 永不落入 `INVALID`；设备侧失败（离线 / OOM）不计入节点失败计数；超时与复检间隔被 clamp 到允许区间；失败阈值前节点停在 `RETEST`，不会一次超时就删除 |
| `test_sched` | 并发 clamp 1..2；离线时不认领任何节点（`BLOCKED_OFFLINE`）；优先级 → 到期的复检 → FIFO → 指纹的稳定选择顺序；看门狗把超期 in-flight 节点交回；空队列返回 `EMPTY` |
| `test_vless` | 请求头逐字节：version / UUID / addon_len=0 / cmd / port 大端 / atype 自动选择（IPv4、域名、IPv6）；非法 UUID、端口 0、超长 host 一律拒绝且不写半截；响应头长度计算；WS 升级请求与 `Sec-WebSocket-Accept` 校验；WS 帧掩码 |
| `test_trojan` | `hex(SHA224(password))` 对已知向量逐一比对；SOCKS5 序号（IPv4=1、域名=3、IPv6=4）与 VLESS 编号不同这一点被单独锁定；响应头长度；空密码拒绝 |
| `test_l3` | 只在「2xx + 正文含 `nodeinsp-ok` + 正文完整」时判 OK；分块编码与 Content-Length 两种长度语义；token 跨 recv 边界仍能匹配；captive portal 的 200、3xx、407、5xx 分别归类；头部超限、非 HTTP 响应判 `PROTOCOL_ERROR`；超预算判 `TIMEOUT` 而不是 OK |

## 4. 关键判定（锁定在测试里，不是口头承诺）

1. **L3 才算 VALID。** 只完成握手（L2）的节点停在 `RETEST`/失败分类，无法进入
   有效节点库（PRD §6.2）。
2. **UNCERTAIN 不等于 DEAD。** 设备自身离线或内存不足时，`ni_check_apply()`
   不推进失败计数，节点状态保持不变（PRD §6.3）。
3. **UNSUPPORTED / CONFIG_ERROR 是终态。** 不对无法检测的模式反复重试
   （PRD §6.5）。
4. **一次超时不删除节点。** 连续失败达到 `NI_CHECK_FAIL_THRESHOLD`（3）才转
   `INVALID`；此前保持在 `RETEST` 与退避队列中。

## 5. 设备侧传输层（`ni_tls.c`）

按已确认的路线（D：直接用 mbedTLS，而非 `esp_tls`）实现：

- 非阻塞 `connect()` + `select()` 实现连接超时；成功恢复为阻塞读并设
  `SO_RCVTIMEO` / `SO_SNDTIMEO`。
- SNI 发送 `sni`（为空时用 host）；`verify=false` 时 `MBEDTLS_SSL_VERIFY_NONE`，
  但**仍然**记录对端证书的 subject / issuer / 自签名标志，写进检测记录。
- 握手与读写共用 `started_ms + budget_ms` 预算，超预算返回超时而不是挂住
  `WANT_READ` 循环。
- CA：IDF 的证书包只以 esp-tls attach 函数暴露，不提供 PEM 符号，因此设备使用
  可选的 pinned PEM（`ni_tls_ca_pem`，weak 符号，默认 NULL）。没有 CA 时验证状态
  记 `skipped`，与 D4 的默认策略一致，不把设备自身缺 CA 记成节点故障。

## 6. 尚未验证（需 IDF 环境或实板）

- `idf.py build`（本机没有 ESP-IDF；见 `phase-1-build.md` 的构建步骤）。
- `ni_tls.c` 的真实握手：需在板上对已知可用的 VLESS/Trojan 节点跑一次
  L1→L3，并在 `/api` 检测历史里看到 `reach=proxy`。
- `ni_tls_ca_pem` 未被填充时 `verify=true` 的行为：预期该配置下所有 TLS 节点
  都不能通过验证，属于配置错误而非节点错误，需在板上确认 UI 的提示。
- 检测器的板上内存峰值：一次检查预期占用为 mbedTLS 上下文 + 16 KB 记录缓冲，
  需用 `heap_caps_get_largest_free_block()` 在检测前后采样确认。

## 7. 板上验收步骤（阶段 3 交付）

1. 烧录后确认设备停在 `IDLE`（`GET /api/state`），不自动采集或检测。
2. 在本地页面或云端配置中放入**一个**已知可用的 VLESS（TCP+TLS）节点与**一个**
   Trojan（TLS）节点，手动 `POST /api/control/start`。
3. 预期检测历史出现 `state=VALID, level=3, reach=proxy, latency>0`；对应节点进入
   有效节点库。
4. 换成一个端口关闭的地址，预期 `CONNECT_ERROR`，且节点进入 `RETEST` 而非直接
   `INVALID`；连续 3 次后转 `INVALID`。
5. 换成一个密码错误的 Trojan，预期 `AUTH_FAILED`（不是 `INVALID` 以外的含糊值，
   也不应为 `UNSUPPORTED`）。
6. 断开 Wi-Fi 后再触发检测，预期 `result=DEVICE_OFFLINE`，节点失败计数**不变**。
7. 检测期间观察串口：不出现明文密码 / UUID（日志只应有指纹与掩码）。
