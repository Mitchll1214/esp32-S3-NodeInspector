# 云端 API 契约（Node Inspector v1）

固件与云端之间的全部通信都走 HTTPS，统一前缀 `/api/v1/device`。
参考实现见 `cloud/worker/`（Cloudflare Workers + D1），表结构见 `cloud/schema.sql`。

设备侧配置（NVS，Web 后台「云端同步」页可改）：

| 配置项 | 含义 | 默认 |
| --- | --- | --- |
| `api_base_url` | 云端根地址，如 `https://ni.example.workers.dev` | 空 = 云端功能关闭 |
| `api_token` | 设备令牌，放在 `Authorization: Bearer` 头 | 空 |
| `sync_interval_s` | 心跳与拉配置周期（30..86400） | 300 |
| `batch_upload_size` | 单次上传记录数（1..100） | 20 |

> 关闭云端功能：把 `api_base_url` 清空即可，设备会保留内存队列但不再发送。

---

## 通用规则

- **鉴权**：所有接口都要 `Authorization: Bearer <api_token>`；缺失或错误返回 `401`。
  云端只保存 `sha256(token)`，明文令牌不落库、不写日志。
- **请求体上限**：64 KB，超限直接 `413`，不解析。
- **单批记录上限**：100 条，超限 `413`。
- **响应格式**：`{"ok":true,...}` 或 `{"ok":false,"error":"..."}`。
- **幂等**：检测结果以 `(device, seq)` 为主键，网关重放或设备重发同一批不会产生重复行。
- **重试语义**（设备侧 `ni_cloud_classify_status`）：
  - `2xx` → 成功，记录出队；
  - `408/425/429/5xx`、断网、超时 → 暂存，指数退避重试（15s 起，上限 900s，最多 5 次）；
  - 其它 `4xx` → 永久拒绝，记录丢弃（避免毒化行堵住队列）。

---

## 1. `GET /api/v1/device/config`

拉取系统配置 + GitHub 数据源表 + 待执行任务。

**响应**

```json
{
  "ok": true,
  "version": 17,
  "config": {
    "batch_size": 100,
    "check_concurrency": 1,
    "check_timeout_ms": 12000,
    "retest_interval_min": 30,
    "batch_upload_size": 20,
    "sync_interval_s": 300,
    "max_retry": 3,
    "retest_on_fail": true
  },
  "sources": [
    {
      "source_id": 1,
      "name": "list-a",
      "url": "https://raw.githubusercontent.com/.../list.txt",
      "type": "raw",
      "parser": "auto",
      "priority": 0,
      "enabled": true,
      "fetch_interval_s": 3600,
      "max_download": 262144,
      "batch_size": 0
    }
  ],
  "tasks": [{ "id": 12, "kind": "fetch", "target": "3" }]
}
```

字段语义（固件 `ni_cloud_parse_config`）：

- **`config` 里缺哪个键，设备就保留自己的值**。部分响应是合法的，不会把设备清零。
- 数值一律按设备上限钳制（超时 3000..30000 ms、并发 1..2、复检 5..1440 min、上传 1..100、重试 0..5）。
- `"ok": false` 表示服务端拒绝，设备整体丢弃该响应。
- `sources`：**存在即整表替换**；`"sources": []` 表示清空；**没有该键**表示不动设备现有表。
- 单行校验失败（URL 非 http(s)、缺 URL、id 重复）只跳过该行，不致命。
- 同步任务 `tasks` 由设备在后续版本消费；当前固件只记录，不执行。

---

## 2. `POST /api/v1/device/nodes`

上传节点统计（每个节点最新状态，按 `fingerprint` 去重：新记录覆盖队列里同指纹的旧记录）。

**请求**

```json
{
  "device": "ni-one",
  "kind": "nodes",
  "nodes": [
    {
      "fingerprint": "abc12345",
      "protocol": "vless",
      "state": "valid",
      "latency_ms": 123,
      "success": 2,
      "fail": 0,
      "source_id": 1,
      "first_seen": 1730000000,
      "last_seen": 1730000100,
      "last_check": 1730000100,
      "config_crc": "deadbeef",
      "seq": 41
    }
  ]
}
```

**响应**：`{"ok":true,"accepted":1,"rejected":0}`

- `fingerprint` 是节点 URI 的 crc32（8 位十六进制）。**设备从不上传 URI 或凭据。**
- 服务端按 `seq` 做「更新的覆盖更旧的」，乱序到达的旧批次不会把新状态改回去。

---

## 3. `POST /api/v1/device/checks`

上传检测结果（历史，不去重合并）。

**请求**

```json
{
  "device": "ni-one",
  "kind": "checks",
  "checks": [
    {
      "fingerprint": "00110000",
      "protocol": "trojan",
      "checked_at": 1730000200,
      "latency_ms": 88,
      "state": "valid",
      "level": 3,
      "reach": "proxy",
      "via": "device",
      "checker": "trojan/1",
      "reason": "l3 ok",
      "seq": 42
    }
  ]
}
```

`state` 取值（与固件 `ni_check_state_t` 一一对应）：
`pending, checking, valid, retest, invalid, unsupported, config_error, network_error, auth_failed, timeout, tls_error, remote_error`

`level`：1=连通、2=握手/认证、3=真实代理请求通过（只有 L3 才算 `valid`）。
`reach`：`none/dns/tcp/tls/auth/proxy`。
`via`：`device`（本机检测）或 `cloud`（云端检测回填）。

**响应**：`{"ok":true,"accepted":1,"rejected":0}`

---

## 4. `POST /api/v1/device/heartbeat`

上报运行状态（PRD §七「更新设备运行状态」）。不含任何密钥。

**请求**

```json
{
  "device": "ni-one",
  "uptime_s": 3600,
  "fw": "1.0.0",
  "ip": "192.168.1.42",
  "state": "RUNNING",
  "rssi": -62,
  "heap_kb": 210,
  "nodes_total": 1234,
  "nodes_valid": 800,
  "queue": 7,
  "sources": 3,
  "cfg_version": 17
}
```

**响应**：`{"ok":true,"server_time":1730000300}`

---

## 5. `GET /api/v1/device/checks`（阶段 5）

拉取云端检测结果（Hysteria2、REALITY 等本机不适合的模式）。设备按 `via: "cloud"` 合并进本地结果与历史。

```json
{
  "ok": true,
  "results": [
    {
      "fingerprint": "00110000",
      "protocol": "hysteria2",
      "state": "valid",
      "latency_ms": 210,
      "reason": "quic handshake ok",
      "checked_at": 1730000400,
      "via": "cloud"
    }
  ]
}
```

### 设备侧的合并规则（`ni_cloud_parse_results` / `merge_cloud_result`）

| 情况 | 行为 |
| --- | --- |
| `via` 不是 `"cloud"` | 跳过。设备自己产生的结果若回灌一次，会被重复计成功/失败 |
| 没有可用 `fingerprint` | 跳过 |
| 行不是对象 | 跳过，不影响其余行 |
| `fingerprint` 不在本地 `nodes.dat` | 跳过（云端可能还留着已删除节点的旧结果） |
| `state` 认不出 | 记为 `remote_error`，**绝不读作成功** |
| `results` 是空数组 | 返回 0（没有可合并的），不改动本地 |
| 整个响应体畸形 / 无 `results` 键 | 返回 -1，记 `checks rejected`，本地保持原样 |

合并一条结果会写三处：`nodes.dat` 的统计（经 `ni_check_apply`）、检测历史
（`via = cloud`、`checker_version = "cloud/1"`），并保留 `protocol` 供 Web 后台
显示。拉取节拍独立于配置拉取：首轮开机后 +45 s，之后同 `sync_interval_s`，下限
600 s——云端任务可能还没跑完，拉太勤没有意义。

### 服务端行为约定（`cloud/worker/src/index.js` → `handleCloudChecks`）

| 项 | 约定 |
| --- | --- |
| 数据来源 | `cloud_check_tasks`，只取本设备（`device = ?`）的行 |
| 状态过滤 | 仅 `status IN ('done','failed')`；`pending` / `running` 的任务不会出现在响应里，设备下一轮再来取 |
| 时间窗口 | `finished_at > now - 7 天`，更早的结果不再下发 |
| 排序与上限 | `ORDER BY finished_at DESC LIMIT 100`，设备每轮最多合并 100 条 |
| 缺省值 | `result_state` 缺失 → `remote_error`；`result_latency` 缺失 → 0；`result_reason` 缺失 → `""` |
| `via` | 恒为 `"cloud"`，设备据此与本地检测结果区分 |
| 鉴权 | 需 `Authorization: Bearer <token>`，与其他 `/api/v1/device/*` 一致 |

设备侧拿到后按上表规则合并，不比对 `checked_at` 新旧：本设备从不自行检测 QUIC，
`via:"cloud"` 的记录是这类节点唯一的结论来源，任务重跑时会覆盖上一轮的云端判定；
落在同一 `fingerprint` 上的本机 L1/L3 结果照旧按本地节拍刷新，不会被这一路径改写。

### `state` 可取值

`ok` / `valid`、`unsupported`、`config_error`、`dns_error`、`connect_error`、
`network_error`、`device_offline`、`timeout`、`tls_error`、`auth_failed`、
`protocol_error`、`proxy_error`、`remote_error`、`invalid`、`retest`、
`out_of_memory`。其余任何字符串按 `remote_error` 处理。

---

## 6. `GET /health`

无需鉴权，用于连通性自测：`{"ok":true,"service":"nodeinspector-cloud"}`。

---

## 设备首次接入步骤

1. 部署 Worker 并建表（见 `docs/cloud/DEPLOY.md`）。
2. 生成令牌并登记设备（`cloud/worker/scripts/enroll.sh` 或手工 SQL）：
   ```sql
   INSERT INTO devices (name, token_hash, enabled, created_at, cfg_version)
   VALUES ('ni-one', '<sha256 hex of token>', 1, unixepoch(), 0);
   ```
3. Web 后台填写 `api_base_url` 与 `api_token`，保存后点「立即同步」，设备 20 秒内会拉一次配置。
