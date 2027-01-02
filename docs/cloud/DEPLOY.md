# 云端部署（Cloudflare Workers + D1 参考实现）

这套后端是 `cloud/worker/` 下的一个 Worker + 一个 D1 数据库，零依赖、无框架。
它实现 `/docs/api/CLOUD_API.md` 里的全部接口，够固件跑通阶段 4 的同步。

> 也可以用 Supabase / PostgreSQL / MySQL 自建同名接口；固件只认 HTTP 契约，
> 换后端不影响固件。这里给 Workers + D1 是因为它有免费额度、无服务器、HTTPS 开箱可用。

---

## 1. 前置

- Node.js ≥ 18（本机已有 v22）
- Cloudflare 账号
- 已登录：`npx wrangler login`

## 2. 建库并写入表结构

```bash
cd cloud/worker
npm install
npx wrangler d1 create proxyinspector
# 输出里会有一行 database_id，复制到 wrangler.toml 的 database_id =
npx wrangler d1 execute proxyinspector --file=../schema.sql --remote
```

`schema.sql` 会建出 PRD §七 要求的全部表，并写入四条协议配置的初始行：

| 表 | 作用 |
| --- | --- |
| `devices` | 设备登记、令牌哈希、最近心跳状态 |
| `system_configs` | 下发设备的配置（可空字段 = 不动设备） |
| `github_sources` | 数据源表（设备整表替换） |
| `protocol_configs` | 协议开关：本机检测 / 云端检测 / 模式 / 超时 |
| `nodes` | 每条代理最新出口统计（按 device+fingerprint） |
| `node_checks` | 检测历史（`(device, seq)` 主键 = 幂等） |
| `sync_logs` | 同步审计（只记条数与状态，不记 body） |
| `collection_tasks` | 下发给设备的采集/检测任务 |
| `cloud_check_tasks` | 云端检测任务（阶段 5，凭据加密存放、完成即清） |

## 3. 部署 Worker

```bash
npx wrangler deploy
# 得到 https://proxyinspector-cloud.<你的账号>.workers.dev
```

自检：

```bash
curl https://proxyinspector-cloud.<账号>.workers.dev/health
# {"ok":true,"service":"proxyinspector-cloud"}
```

## 4. 登记设备

```bash
./scripts/enroll.sh pi-one '一个至少24字符的随机令牌'
```

脚本只把 `sha256(令牌)` 写进数据库。然后在设备 Web 后台「云端同步」里填：

- `api_base_url` = `https://proxyinspector-cloud.<账号>.workers.dev`
- `api_token` = 上面那个令牌

保存后点「立即同步」。设备开机 20 秒后会先拉一次配置，之后按 `sync_interval_s` 周期拉取。

## 5. 给设备下发配置与数据源

```sql
-- 配置：只写你想改的字段，其余留 NULL（设备保留自己的值）
INSERT INTO system_configs (device, version, batch_size, check_timeout_ms, sync_interval_s, updated_at)
VALUES ('pi-one', 1, 100, 12000, 300, unixepoch())
ON CONFLICT(device) DO UPDATE SET
  version = system_configs.version + 1,
  batch_size = excluded.batch_size,
  check_timeout_ms = excluded.check_timeout_ms,
  sync_interval_s = excluded.sync_interval_s,
  updated_at = unixepoch();

-- 数据源：同一设备全表替换
INSERT INTO github_sources
  (device, source_id, name, url, type, parser, priority, enabled, fetch_interval_s, max_download, updated_at)
VALUES
  ('pi-one', 1, 'list-a', 'https://raw.githubusercontent.com/<user>/<repo>/main/list.txt', 'online', 'auto', 0, 1, 3600, 262144, unixepoch()),
  ('pi-one', 2, 'sub-b',  'https://example.com/sub/base64.txt', 'online', 'auto', 1, 1, 7200, 262144, unixepoch());
```

> 每次修改 `system_configs` 记得 `version = version + 1`，方便在设备 `/api/cloud` 里核对。

## 6. 查数据

```bash
npx wrangler d1 execute proxyinspector --command "SELECT device, state, COUNT(*) n FROM nodes GROUP BY device, state" --remote
npx wrangler d1 execute proxyinspector --command "SELECT device, kind, records, at FROM sync_logs ORDER BY id DESC LIMIT 20" --remote
npx wrangler d1 execute proxyinspector --command "SELECT name, state, firmware, nodes_valid, last_seen FROM devices" --remote
```

## 7. 保留期

`wrangler.toml` 里配了每天 03:17 UTC 的 cron，`scheduled()` 会按
`DATA_RETENTION_DAYS`（默认 30 天）删 `node_checks`，7 天前删 `sync_logs`，
7 天前的云端检测任务也一并清理。改保留期只改 `[vars]`。

## 8. 本地调试

```bash
npx wrangler d1 execute proxyinspector --file=../schema.sql --local
wrangler dev --local
# 本地时可在 wrangler.toml 的 [vars] 里临时加 ALLOW_ANON = "1" 免鉴权联调，
# 生产环境不要设这个变量。
```

## 9. 安全清单

- [x] 全链路 HTTPS，设备端走 IDF 证书 bundle 校验，没有「跳过校验」开关
- [x] 令牌只在 `Authorization` 头里，服务端只存哈希
- [x] 请求体 64 KB 上限、单批 100 条上限、所有数值钳制
- [x] 日志只记方法/主机/状态码/条数，不记 body、不记令牌
- [x] 云端检测任务的凭据加密存放，任务结束即清（`cloud_check_tasks.payload_enc`）
- [ ] 生产部署请把 `devices.enabled` 与按设备的速率限制配上你自己的策略
