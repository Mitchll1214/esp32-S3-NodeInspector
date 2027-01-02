# 阶段 2 测试记录：采集与解析

本文件记录阶段 2（`p2`）在主机上可复现的测试结果。需要 ESP-IDF / 实板的部分见文末
「尚未验证」。

## 1. 运行方式

```bash
sh tools/host_test.sh              # 自动找 cc / gcc / clang
CC=/path/to/gcc sh tools/host_test.sh
```

- 工具链：w64devkit GCC 16.2.0（仅本次会话临时目录，不写入仓库，不安装到系统）
- 编译选项：`-std=c11 -O1 -Wall -Wextra -Werror`
- 产物：`$TMPDIR/proxyinsp_host_test/`，仓库保持干净
- 测试源码：`firmware/components/proxyinsp_core/test/test_*.c`
- 被测源码：`firmware/components/proxyinsp_core/src/*.c`（纯 C，无 ESP-IDF 依赖）

当前结果（8 个套件，561 项断言，全部通过）：

```
test_cache: 98 checks, 0 failures
collect: 46 checks, 0 failures
corpus: 103 checks, 0 failures
fetch: 73 checks, 0 failures
json: 29 checks, 0 failures
node: 96 checks, 0 failures
state_machine: 90 checks, 0 failures
subparse: 126 checks, 0 failures
```

## 2. 各套件覆盖的契约

| 套件 | 契约 |
|---|---|
| `test_json` | 有界 JSON 解析（池 + arena），超限返回失败而不是越界 |
| `test_node` | 四协议解析进同一 `pi_node_t`；「识别但不可检测」必须 `UNSUPPORTED` 而不是 `CONFIG_ERROR`；`ss://` 等为 `NOT_TARGET`，永不进检测队列 |
| `test_subparse` | AUTO 自动识别 TXT/BASE64/JSON/YAML；分块边界不改变结果；README/markdown/HTML 正文被忽略；各状态桶之和恒等于 `candidates` |
| `test_collect` | 只有 `PI_NODE_OK` 进入 sink；`known` 备忘抑制未变更的重复入库、放行变更后的配置；单行被拒不影响后续条目 |
| `test_fetch` | ETag / Last-Modified / 内容哈希的增量判定；退避与重试；单源失败隔离 |
| `test_cache`（`cache.c`） | LittleFS 之上的节点缓存、去重表、断点读写 |
| `test_state_machine` | 上电必 IDLE；断电不恢复 RUNNING；停止超时兜底；错误恢复不自动运行 |
| `test_corpus` | 真实语料逐条分类比对（见下节） |

## 3. 真实语料覆盖率（`tests/corpus/`）

`nodes.txt` 是手工裁剪的订阅形状语料（UUID / 密码为合成值，主机用保留域名与
TEST-NET 网段，解析后不可解析、不可连通）。`corpus_expected.json` 记录每一行的
期望分类，`test_corpus.c` 用**真实解析路径**（容器分类 → URI/VMess 解析）逐行比对。

语料规模：60 行，其中 30 条节点条目、30 行注释/空行/分区标题，另加 2 行故意混入的
正文（`This line is not a node at all.` 与一段 HTML 404 页面）。

30 条条目的分类结果与期望完全一致：

| 协议 | 条目 | OK | UNSUPPORTED | CONFIG_ERROR | NOT_TARGET |
|---|---|---|---|---|---|
| VLESS | 11 | 4 | 4（reality / grpc / xhttp / flow） | 3（bad uuid / bad port / no host） | — |
| Trojan | 4 | 2 | — | 2（无 TLS / 无密码） | — |
| VMess | 6 | 2 | 2（chacha20 / alterId>0） | 2（非法 base64 ×2） | — |
| Hysteria2 | 3 | — | 2（QUIC，需云端） | 1（无密码） | — |
| 其他 | 6 | — | — | — | 6（ss / ssr / tuic / socks5 / socks / http） |

覆盖的 VLESS 模式：TCP+TLS、TCP 明文、WS+TLS、WS 明文（含 `/?ed=2048`
路径参数）。Trojan 覆盖默认 TLS 与显式 `security=tls` + `alpn`。VMess 覆盖
TCP+TLS、WS+TLS（`aes-128-gcm`）。

### 3.1 本轮发现并修复的缺陷

1. **`CONFIG_ERROR` 节点丢失协议归属**（`node.c`）
   `vless://uuid@:443?encryption=none`（主机缺失）在 `parse_uri()` 里就失败，
   而 `n->protocol` 要到之后才赋值，于是这条被记成 `unknown` 而不是 `vless`。
   后果：一个配置错误的 VLESS 节点和「无法识别的协议」在统计上无法区分。
   修复：在调用 `parse_uri()` **之前**先按已匹配的 scheme 写入 `protocol`。
   现在「协议已识别、配置不完整」与「不认识这个 scheme」严格分开。

2. **语料测试的匹配键选错**（`test_corpus.c`）
   原先按 `name`（URI 片段）匹配期望，但解析器对 `CONFIG_ERROR`（片段可能在
   坏 URI 之后够不到）和 `NOT_TARGET`（不再深入解析）故意留空 `name`，导致最
   该检查的那几行反而无法匹配。修复：改为按语料**行序**匹配，与
   `corpus_expected.json` 的排列顺序一一对应。

3. **`ignored` 断言写错**（`test_corpus.c`）
   原断言要求 `st.ignored == 2`，但语料本身有 30 行 `#` 注释/空行/分区标题，
   它们同样属于「忽略」。修复：断言改为「至少 2 行正文被忽略」+
   「`ignored + candidates == 总行数`」，即不丢行、不误吞。

## 4. 已知边界（由测试锁定，不是遗漏）

- `ss://`、`ssr://`、`tuic://`、`socks://`、`http://` 一律 `NOT_TARGET`，
  计数但不进检测队列（PRD §5.1 只要求识别四种目标协议）。
- VLESS REALITY、gRPC、xHTTP、Vision flow，VMess `chacha20` 与
  `alterId > 0`，Hysteria2 全部：`UNSUPPORTED`。这些不是 `INVALID`
  （PRD §6.3），云端检测接入后按协议开关转交。
- VMess 解码缓冲区上限 768 字节；超出视为 `CONFIG_ERROR`。

## 5. 尚未验证（需 IDF 环境或实板）

- `idf.py build` 与实板烧录（见 `docs/testing/phase-1-build.md`、
  `docs/testing/phase-1-board.md`）。
- 设备侧 `pi_fetch` / `pi_collector` 走真实 `esp_http_client` 的下载路径：
  主机只验证了纯 C 的判定逻辑，HTTP 传输层在板上验证。
- 真实 GitHub 订阅的覆盖率：语料是裁剪样本，不代表全部野生态。接入真实数据源
  后应以 `/api/collect/stats` 的统计回填本节。
