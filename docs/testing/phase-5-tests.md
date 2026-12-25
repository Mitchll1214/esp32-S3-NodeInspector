# 阶段 5 测试记录：VMess AEAD + Hysteria2 云端转交

本文件记录阶段 5（`p5`）在主机上可复现的测试结果，以及需要在真机/云端才能
验证的部分。结构沿用 `phase-3-tests.md`。

## 1. 运行方式

```bash
sh tools/host_test.sh              # 自动找 cc / gcc / clang
CC=/path/to/gcc sh tools/host_test.sh
```

- 工具链：w64devkit GCC（仅写入临时目录，不落仓库）
- 编译选项：`-std=c11 -O1 -Wall -Wextra -Werror`
- 新增于阶段 5 的测试源码：`test_vmess.c`，以及 `test_cloud.c` 里的
  `test_parse_results`
- 被测源码：`firmware/components/nodeinsp_core/src/{vmess,cloud}.c`

当前结果（17 个套件，全部通过，共 1829 个断言）：

```
test_cache: 98 checks, 0 failures
check: 126 checks, 0 failures
cloud: 451 checks, 0 failures
collect: 46 checks, 0 failures
corpus: 30 entries, 30 candidates, 30 ignored, ok=8 unsup=8 cfg_err=8 not_target=6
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
vmess: 136 checks, 0 failures
```

## 2. VMess：AEAD 帧层钉在哪几条向量上

`vmess.c` 是本阶段唯一新增的大块密码学代码，所以测试不是"跑通就行"，而是逐层
钉住原始算法向量：

| 层 | 锚点 | 作用 |
| --- | --- | --- |
| AES-128 分组 | FIPS-197 C.1 | 先证明分组密码本身对，后面的失败一定是帧层 |
| AES-128-CFB128 | SP 800-38A F.3.13 / F.3.14 | 固定 4 个块的加密与解密，抓 "只对第一个块对" 的错误 |
| AES-128-GCM | NIST SP 800-38D Test Case 1/2/3 | Test Case 3 带 20 B AAD 与 60 B 明文，是唯一能抓 GHASH 非整块错的向量 |
| GHASH GF(2^128) | 公开的 H/X 乘积向量 | 单独钉乘法，归约常数或移位方向写错只在这里暴露 |
| VMess KDF | 自洽性质（确定性、路径影响输出、salt 影响输出） | 防"有人顺手改标签字符串" |

### 2.1 `ni_aes_cfb128_fields` 的方向参数（本阶段修掉的真实缺陷）

VMess AEAD 头分两段加密：2 字节长度用 length key/IV，其后的请求头用 header
key/IV，两段是**互相独立**的 CFB 流。原实现把两段都硬编码 `encrypt=true`，
于是：

- 构造（加密）方向永远正确，所以真机上未必立刻暴露；
- 测试要"解回明文看布局"时必然失真，12 条断言全挂在明文头偏移上。

根因是 CFB 的寄存器要喂**密文**：加密时密文是输出，解密时密文是输入。函数现在
签名是

```c
bool ni_aes_cfb128_fields(const uint8_t *hdr_key, const uint8_t hdr_iv[16],
                          const uint8_t *len_key, const uint8_t len_iv[16],
                          uint8_t *head, size_t head_len, uint8_t *body, size_t body_len,
                          bool encrypt);
```

返回 `bool` 是为了让参数非法时可被 `NI_CHECK` 断言，而不是静默不动缓冲区。

### 2.2 帧布局断言

`test_build_request` 解回明文后逐字段核对：

```
version(1)=1  body_iv(16)  body_key(16)  response_v(1)=1  option(1)=0
padding_len(1)  security(1)  reserved(1)=0  command(1)  port(2)
atype(1)  address  padding(padlen)
```

另外还钉住：同输入同输出（可复现）、不同 seq 改变 auth id（防重放）、不同
security 改变帧、`chacha20`（0x04）与非法参数被拒绝。

## 3. Hysteria2：本机 UNSUPPORTED，转云端

设备不做 QUIC，这一点在解析层就定了，不靠检测器"跑一遍再失败"：

- `node.c` 的 `parse_hysteria2` 接受 `hysteria2://` 与 `hy2://`，填 server /
  credential / sni / obfs，`transport = QUIC`；
- `classify()` 对 QUIC 直接给 `NI_NODE_UNSUPPORTED`，reason
  `quic (cloud required)`；
- `ni_exec_supported()` 对 Hysteria2 返回 false，检测器不会为它开 socket。

云端回填链路（本阶段补齐）：

```
cloud_task  ──(results_next)──> GET /api/v1/device/checks
   │                                   │
   │                         ni_cloud_parse_results()
   │                                   │
   └── merge_cloud_result() ──> ni_check_apply + ni_store_node_put
                                ni_checker_history_add(via=cloud)
```

设计要点：

- `ni_cloud_result_from_name()` 把服务器报的状态名映射回 `ni_result_t`；
  **认不出的名字一律 `NI_RESULT_REMOTE_ERROR`**，绝不读作成功。
- `ni_cloud_parse_results()` 只合并 `via:"cloud"` 的行：设备自己产生的结果若被
  回灌一次，会被重复计一次成功/失败。
- 没有可用 `fingerprint` 的行直接跳过。
- `results` 是空数组 → 返回 0（"没有可合并的"）；整个体畸形 → 返回 -1，两者
  语义必须能区分。
- 拉取走独立的 `results_next` 节拍（首轮 +45 s，之后同 `sync_interval_s`，下限
  600 s），因为云端任务可能还没跑完，拉太勤没有意义。

`test_parse_results` 覆盖：via 过滤、缺 fingerprint 跳过、非对象行跳过、
`max` 截断、空数组 vs 畸形体、未知状态名不读作成功、`NULL` 与空串输入。

## 4. 只有真机能验证的部分

下面这些在主机上无法完成，必须在 ESP32-S3-R8N16 上跑：

| 项 | 怎么验 |
| --- | --- |
| TLS 握手到真实节点 | 串口日志 `ni_tls` / `ni_exec` 的 `reach` 到 `tls` |
| VLESS / Trojan / VMess 真实 L3 | 节点状态变 `VALID`，`http_status` 非 0 |
| RAM / PSRAM 占用 | `idf.py size`，以及运行时的 heap 心跳 |
| Hysteria2 云端回填 | 设备上传节点后云端 `cloud_check_tasks` 有行，结果回来后节点脱离 UNSUPPORTED |
| OTA | 用 `nodeinspector-ota.bin` 升级，重启后版本号变化 |
| 掉电恢复 | 拔电重启，`nodes.dat` / `seen.dat` / 队列仍在 |

## 5. 已知边界

- VMess 只实现 `alterId = 0`（AEAD）、chacha20-poly1305 与 WS 传输均判
  UNSUPPORTED，不伪装支持。
- Hysteria2 的 QUIC 参数（obfs、up/down 带宽）只解析保存，本机不使用；云端
  检测器需要自己重新从 URI 取。
- 云端回填只在 `api_base_url` 配置且在线时发生；离线期间节点保持
  UNSUPPORTED，这是有意为之——一个本机没测过的模式不该显示成失败。
