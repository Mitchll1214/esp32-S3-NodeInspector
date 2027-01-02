# 云端 API 契约（ProxyInspector v2）

固件与云端之间的**通信只有一个方向**：设备 → 云端。**保存与删除共用同一个写入地址**，
设备不拉取任何云端配置或数据——本文档按「你要写的 CF Worker」组织，可以直接照着实现。

- 设备侧配置项见 §1；你只需要在 Web 后台填 1 个 URL 和一个令牌。
- 请求/响应字段逐个见 §3（写入）。
- 现成的参考实现见 `cloud/worker/`（Cloudflare Workers + D1），表结构见 `cloud/schema.sql`；
  想从零写自己的 Worker 时，§6 给了最小可用的代码骨架。

---

## 0. 一句话概括

| 方向 | 谁发起 | 地址 | 作用 |
| --- | --- | --- | --- |
| 写入 | 设备 → 云端 | `api_upload_url`（你自定义） | 一批数据**保存**到云端，可选带上**要删除的旧记录** |
| 读取 | — | — | **不支持**：设备不从云端拉配置/任务/结论 |

保存与删除是**同一个请求**：设备把「这次要写入的」和「这次可以清掉的」一起发过去，
云端在一个事务里先删后写。这样一次 POST 就能完成一轮同步，最省 CF 的请求额度。

---

## 1. 设备侧配置（NVS，Web 后台「配置」页可改）

| 配置项 | 含义 | 默认 | 取值 |
| --- | --- | --- | --- |
| `api_upload_url` | 写入地址，保存/删除都走它 | 空 = 关闭同步 | `http(s)://` 开头，≤254 字符 |
| `api_token` | 设备令牌，放在 `Authorization: Bearer` 头 | 空 | ≤128 字符 |
| `batch_upload_size` | **单次请求的数据条数**（攒够这么多才发） | 20 | 1..100 |
| `upload_min_interval_s` | 两次写入之间的最小间隔，防止刷额度 | 60 | 0..3600，0 = 不限 |
| `sync_interval_s` | 心跳周期 | 300 | 30..86400 |
| `cloud_heartbeat_enabled` | 攒够一批时是否顺带附上心跳（见 §5） | false | true / false |

`api_upload_url` 为空 = 云端功能整体关闭（队列保留在内存里，攒着等配置）。


### 额度保护是怎么算的

设备**只在攒够 `batch_upload_size` 条数据时**才发一次请求（触发式），并且两次之间至少隔
`upload_min_interval_s` 秒。于是：

```
每小时最多请求数 ≈ min( 3600 / upload_min_interval_s , 每小时产生的记录数 / batch_upload_size )
```

按 Cloudflare 免费版 100 000 请求/天估算：

| 场景 | `batch_upload_size` | `upload_min_interval_s` | 日请求上限 |
| --- | --- | --- | --- |
| 小规模、想快点看到数据 | 10 | 60 | ≈ 1440 |
| 常规（推荐） | 50 | 120 | ≈ 720 |
| 大规模、尽量省额度 | 100 | 300 | ≈ 288 |

> 请求成功（HTTP 2xx **且** 响应体 `ok:true`）后，这批发出去的数据才会从本地删除；
> 失败的那批原样留在队列里，指数退避重试，绝不会因为一次 500 就丢数据。

---

## 2. 通用规则

- **鉴权**：唯一地址要 `Authorization: Bearer <api_token>`。缺失或错误返回 `401`。
- **不走 Cookie**：设备是纯 HTTP 客户端，任何依赖浏览器 Cookie / 会话的鉴权都要额外实现 Bearer。
- **请求体上限**：64 KB（100 条记录约 20 KB，留足余量），超限返回 `413`。
- **响应格式**：`{"ok":true,...}` 或 `{"ok":false,"error":"..."}`，**UTF-8 JSON**。
- **超时**：设备 15 秒，超过算网络失败并重试。
- **幂等**：以 `(device, seq)` 为主键，重放同一批不会产生重复行。
- **重试语义**（设备侧 `pi_cloud_classify_status`）：
  - `2xx` + `ok:true` → 成功，本地删除；
  - `2xx` + `ok:false` → **按永久拒绝处理**：设备删掉这批（避免一条毒数据堵死队列），
    并在 Web 后台「最近状态」里显示 `rejected`；
  - `408/425/429/5xx`、断网、超时 → 保留重试（15 s 起指数退避，上限 900 s，最多 5 次）；
  - 其它 `4xx` → 永久拒绝，丢弃这批。
- **CORS**：设备不是浏览器，不需要 `Access-Control-Allow-Origin`；但请返回
  `Content-Type: application/json`。

---

## 3. 写入地址（`api_upload_url`）——保存 + 删除

### 请求

```
POST <api_upload_url>
Authorization: Bearer <api_token>
Content-Type: application/json
Accept: application/json
```

```json
{
  "v": 2,
  "device": "pi-one",
  "seq": 41,
  "kind": "checks",
  "count": 10,
  "records": [
    {
      "seq": 31,
      "fingerprint": "00110000",
      "protocol": "socks5",
      "state": "valid",
      "latency_ms": 88,
      "level": 3,
      "reach": "proxy",
      "via": "device",
      "checker": "socks5/1",
      "reason": "l3 ok",
      "checked_at": 1730000200
    },
    {
      "seq": 32,
      "fingerprint": "abc12345",
      "protocol": "http",
      "state": "valid",
      "latency_ms": 123,
      "success": 2,
      "fail": 0,
      "source_id": 1,
      "first_seen": 1730000000,
      "last_seen": 1730000100,
      "last_check": 1730000100,
      "config_crc": "deadbeef",
      "checked_at": 1730000250
    }
  ],
  "delete": [
    { "fingerprint": "abc12345", "before": 1729999000 }
  ]
}
```

### 顶层字段（你一定要读的）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `v` | int | 协议版本，恒为 `2`。以后不兼容变更会变成 3，你可以直接拒绝 |
| `device` | string | 设备名，即 `devices.name` |
| `seq` | int | **单次请求**的序号，1 起单调递增，和 `records[].seq` 不是一回事 |
| `kind` | string | `checks`（检测记录）或 `nodes`（代理最新出口状态）。**一次请求只有一个 kind** |
| `count` | int | `records` 的长度，方便你先校验再解析 |
| `records` | array | 本批**要保存**的数据，1..100 条 |
| `delete` | array | 本批**要删除**的旧记录，可以缺省或为空数组 |

### `delete[]` 的语义（清掉云端旧备份）

设备本地只保留最近的一段时间，被淘汰的历史记录要同时从云端清掉，否则云端会越堆越大。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `fingerprint` | string | 8 位十六进制（代理条目指纹，出口地址 + 协议参数的 crc32） |
| `before` | int | unix 秒。**删除该代理 `checked_at < before` 的旧记录** |

处理方式建议（顺序很重要）：**先执行 `delete`，再 upsert `records`**。
这样即使同一条记录同时出现在两边，也是新的留下。

`delete` 只对 `checks`（历史表）生效；`nodes` 是「每代理一行」的最新状态表，永远用更新覆盖，
不需要删除通知——设备删掉的代理会通过 `records` 里的 `state:"invalid"` 或你侧的超时任务清理。

### `records[]` 字段

**`kind == "checks"`（一条完成的检测）**

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `seq` | int | 设备侧记录序号，**(device, seq) 主键**，重放幂等 |
| `fingerprint` | string | 8 位十六进制，代理指纹；**设备从不上传代理地址或凭据** |
| `protocol` | string | `http` / `https` / `socks4` / `socks4a` / `socks5` / `other` |
| `state` | string | 见下方取值表 |
| `latency_ms` | int | 本次耗时，0 = 未知 |
| `level` | int | 1 = 连通、2 = 握手/认证通过、3 = 经代理真实请求通过（**只有 L3 才是 `valid`**） |
| `reach` | string | `none` / `dns` / `tcp` / `tls` / `auth` / `proxy` |
| `via` | string | `device`（本机检测）或 `cloud`（云端回填的结果） |
| `checker` | string | 检测器版本，如 `socks5/1`、`cloud/1` |
| `reason` | string | 失败原因或成功说明，≤47 字符，日志安全，**不含密钥** |
| `checked_at` | int | unix 秒；上面示例里同时也给了 `checkedAt` 别名，以 `checked_at` 为准 |

`state` 取值（与固件 `pi_check_state_t` 一一对应）：
`pending, checking, valid, retest, invalid, unsupported, config_error, network_error,
auth_failed, timeout, tls_error, remote_error`

**`kind == "nodes"`（该代理最新出口状态，一个指纹一行）**

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `seq` | int | 同上，幂等键 |
| `fingerprint` | string | 8 位十六进制 |
| `protocol` | string | 同上 |
| `state` | string | 同上 |
| `latency_ms` | int | 最近一次成功耗时 |
| `success` | int | 累计成功次数 |
| `fail` | int | 累计失败次数 |
| `source_id` | int | 来源表 id，0 = 未知 |
| `first_seen` | int | unix 秒 |
| `last_seen` | int | unix 秒 |
| `last_check` | int | unix 秒 |
| `config_crc` | string | 配置指纹（8 位十六进制），用于判断代理配置是否变过 |
| `checked_at` | int | 等价于 `last_check`，方便统一排序 |

### 响应

```json
{ "ok": true, "accepted": 10, "rejected": 0, "deleted": 1, "server_time": 1730000300 }
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `ok` | ✅ | `true` 才代表保存成功，设备据此删除本地数据 |
| `accepted` | 建议 | 实际写入条数，设备只用来显示，不做校验 |
| `rejected` | 建议 | 校验失败被丢弃的条数 |
| `deleted` | 可选 | `delete` 实际删除的条数 |
| `server_time` | 可选 | unix 秒，设备可用于校时 |
| `error` | `ok:false` 时必填 | 人类可读的失败原因 |

**部分失败怎么办**：如果只有几条非法，请**返回 `200 + ok:true`** 并在 `rejected` 里报数，
把非法行跳过。`ok:false` 会让设备丢掉整批——只在你确实要整批拒绝时用。

## 5. 设备心跳（可选，默认关闭）

把 `cloud_heartbeat_enabled` 打开后，设备每 `max(sync_interval_s, 60)` 秒向
**写入地址**（`api_upload_url`）额外 POST 一次心跳。心率与数据批是**分开的请求**，
所以它确实会占额度——默认关闭，不想要就别开。

```json
{
  "device": "pi-one",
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

不含任何密钥（无令牌、无 Wi-Fi 密码、无代理地址或凭据）。

---

## 6. 最小可用的 CF Worker 骨架

从零写自己的 Worker 时，下面这份骨架可以直接改成你的 D1 逻辑。
（完整参考见 `cloud/worker/src/index.js`，需要建表 SQL 见 `cloud/schema.sql`。）

```js
const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json;charset=utf-8" },
  });

async function sha256Hex(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    // 1) 鉴权：设备只发 Bearer，没有 Cookie
    const auth = req.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!token) return json(401, { ok: false, error: "missing token" });
    const hash = await sha256Hex(token);
    const dev = await env.DB.prepare(
      "SELECT name FROM devices WHERE token_hash = ? AND enabled = 1"
    ).bind(hash).first();
    if (!dev) return json(401, { ok: false, error: "bad token" });

    if (req.method === "POST") {
      // 2) 写入：保存 + 删除
      if (req.headers.get("content-length") > 64 * 1024) {
        return json(413, { ok: false, error: "body too large" });
      }
      const body = await req.json();
      if (body.v !== 2) return json(400, { ok: false, error: "unsupported v" });
      if (!Array.isArray(body.records) || body.records.length === 0 ||
          body.records.length > 100) {
        return json(413, { ok: false, error: "records must be 1..100" });
      }
      if (body.count !== body.records.length) {
        return json(400, { ok: false, error: "count mismatch" });
      }

      const stmts = [];
      // 先删后写：同一批里旧记录先清掉，新的留下
      for (const d of body.delete ?? []) {
        stmts.push(
          env.DB.prepare(
            "DELETE FROM node_checks WHERE device = ? AND fingerprint = ? AND checked_at < ?"
          ).bind(body.device, String(d.fingerprint), d.before | 0)
        );
      }
      for (const r of body.records) {
        stmts.push(
          body.kind === "nodes"
            ? env.DB.prepare(
                `INSERT INTO nodes (device, fingerprint, protocol, state, latency_ms,
                   success_count, fail_count, source_id, first_seen, last_seen,
                   last_check, config_crc, seq, updated_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,unixepoch())
                 ON CONFLICT(device, fingerprint) DO UPDATE SET
                   protocol=excluded.protocol, state=excluded.state,
                   latency_ms=excluded.latency_ms, success_count=excluded.success_count,
                   fail_count=excluded.fail_count, source_id=excluded.source_id,
                   first_seen=excluded.first_seen, last_seen=excluded.last_seen,
                   last_check=excluded.last_check, config_crc=excluded.config_crc,
                   seq=excluded.seq, updated_at=excluded.updated_at`
              ).bind(body.device, r.fingerprint, r.protocol, r.state,
                     r.latency_ms | 0, r.success | 0, r.fail | 0, r.source_id | 0,
                     r.first_seen | 0, r.last_seen | 0, r.last_check | 0,
                     r.config_crc ?? "", r.seq | 0)
            : env.DB.prepare(
                `INSERT OR IGNORE INTO node_checks
                   (device, fingerprint, protocol, checked_at, latency_ms, state,
                    level, reach, via, checker, reason, seq, received_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,unixepoch())`
              ).bind(body.device, r.fingerprint, r.protocol, r.checked_at | 0,
                     r.latency_ms | 0, r.state, r.level | 0, r.reach ?? "none",
                     r.via ?? "device", r.checker ?? "", r.reason ?? "", r.seq | 0)
        );
      }
      stmts.push(
        env.DB.prepare(
          "INSERT INTO sync_logs (device, kind, records, at) VALUES (?,?,?,unixepoch())"
        ).bind(body.device, body.kind, body.records.length)
      );

      await env.DB.batch(stmts); // 事务语义
      return json(200, {
        ok: true,
        accepted: body.records.length,
        rejected: 0,
        deleted: (body.delete ?? []).length,
        server_time: Math.floor(Date.now() / 1000),
      });
    }

    return json(404, { ok: false, error: "not found" });

  },
};
```

对应的 `wrangler.toml` 绑定（D1）与建表 SQL 见 `cloud/schema.sql`；别忘了给
`devices` 表插入一行 `token_hash = sha256(你的令牌)`（`cloud/worker/scripts/enroll.sh` 或手工 SQL）。

---

## 7. 设备首次接入步骤

1. 部署 Worker（自己的或 `cloud/worker/` 参考实现），拿到写入地址：
   - 写入：`https://<你的域名>/api/ingest`
2. 在 `devices` 表登记设备：
   ```sql
   INSERT INTO devices (name, token_hash, enabled, created_at, cfg_version)
   VALUES ('pi-one', '<sha256 hex of token>', 1, unixepoch(), 0);
   ```
3. Web 后台「配置」页填写写入地址与令牌（写入地址填你的保存/删除端点），
   `batch_upload_size` 按额度选 10 / 50 / 100，保存后点「立即同步」刷新队列。
4. 回到「配置」页看**最近状态**：`ok checks=10` 表示保存成功并已删本地 10 条；
   `retry` 会显示 HTTP 码，数据仍在队列里等重试。

---

## 8. 与 v1 的差异（迁移说明）

| v1 | v2 |
| --- | --- |
| `api_base_url` + 固定路径 `/api/v1/device/{nodes,checks,config,heartbeat}` | `api_upload_url` 自定义 |
| 代理状态与检测分开两个 POST | 一个写入地址，`kind` 区分；**一次只发一种 kind** |
| 达阈值必发 | 阈值 + 最小间隔双闸门（`upload_min_interval_s`） |
| 2xx 即成功 | 2xx **且** `ok:true` 才算成功，失败批次一律保留 |
| 无删除通道 | `delete[]` 通知云端清掉被淘汰的历史 |
| 上传请求体 `{"device","kind","nodes"/"checks"}` | 改为 `{"v","device","seq","kind","count","records","delete"}` |
| 心跳与数据一起/独立 POST `/heartbeat` | 心跳默认**关闭**；开启后向写入地址单独 POST（占额度） |
| 可拉取云端配置下发参数 | **不再拉取**：���数只在设备 Web 后台配置；`max_retry` 次连续失败即删除本地代理条目 |

旧的 `api_base_url` 字段保留兼容：填了它而 `api_upload_url` 为空时，设备自动拼出
`<base>/api/v1/device/upload`（写入）。

