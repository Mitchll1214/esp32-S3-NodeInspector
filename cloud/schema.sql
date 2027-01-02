-- ProxyInspector — Cloudflare D1 schema (reference backend).
--
-- Apply with:
--   npx wrangler d1 execute proxyinspector --file=cloud/schema.sql --remote
--
-- Design notes that the firmware depends on (see docs/api/CLOUD_API.md):
--   * records are keyed by (device, seq) so a replayed batch is idempotent
--   * a fingerprint is a crc32 of the proxy entry (endpoint + protocol
--     parameters): never a raw URI, never a
--     credential. The device never uploads a secret.
--   * nothing here stores a token in plain text except the device row's hash
--
-- Retention: node_checks is the only table that grows without bound. Delete
-- with the SQL at the bottom (a scheduled Worker does the same with
-- DATA_RETENTION_DAYS).

PRAGMA foreign_keys = ON;

/* ------------------------------------------------------------------------- */
/* Devices                                                                    */
/* ------------------------------------------------------------------------- */

CREATE TABLE IF NOT EXISTS devices (
    name           TEXT PRIMARY KEY,          -- device_name from the config
    token_hash     TEXT NOT NULL,             -- sha256(api_token), hex
    enabled        INTEGER NOT NULL DEFAULT 1,
    firmware       TEXT,                      -- last heartbeat fw version
    ip             TEXT,
    state          TEXT,                      -- IDLE / RUNNING / STOPPED ...
    rssi           INTEGER,
    heap_kb        INTEGER,
    uptime_s       INTEGER,
    nodes_total    INTEGER,
    nodes_valid    INTEGER,
    queue_len      INTEGER,
    source_count   INTEGER,
    cfg_version    INTEGER NOT NULL DEFAULT 0,
    last_seen      INTEGER,                   -- unix seconds
    created_at     INTEGER NOT NULL,
    note           TEXT
);

/* ------------------------------------------------------------------------- */
/* Configuration pushed to the device                                         */
/* ------------------------------------------------------------------------- */

CREATE TABLE IF NOT EXISTS system_configs (
    device         TEXT PRIMARY KEY REFERENCES devices(name) ON DELETE CASCADE,
    version        INTEGER NOT NULL DEFAULT 1,
    batch_size     INTEGER,                   -- NULL = device default
    check_concurrency INTEGER,
    check_timeout_ms  INTEGER,
    retest_interval_min INTEGER,
    batch_upload_size INTEGER,
    sync_interval_s   INTEGER,
    max_retry         INTEGER,
    retest_on_fail    INTEGER,
    updated_at     INTEGER NOT NULL
);

/* GitHub / subscription sources (§4.3). The device replaces its whole table
 * with the rows of one device, so `enabled = 0` hides a source without
 * deleting its history. */
CREATE TABLE IF NOT EXISTS github_sources (
    device         TEXT NOT NULL REFERENCES devices(name) ON DELETE CASCADE,
    source_id      INTEGER NOT NULL,          -- 1..65535, unique per device
    name           TEXT NOT NULL DEFAULT '',
    url            TEXT NOT NULL,
    type           TEXT NOT NULL DEFAULT 'online',   -- 'online' | 'local'
    parser         TEXT NOT NULL DEFAULT 'auto',
    priority       INTEGER NOT NULL DEFAULT 0,
    enabled        INTEGER NOT NULL DEFAULT 1,
    fetch_interval_s INTEGER NOT NULL DEFAULT 3600,
    max_download   INTEGER NOT NULL DEFAULT 262144,
    batch_size     INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (device, source_id)
);

/* Per-protocol switches (§4.2 of the PRD): a protocol can be enabled, checked
 * on the device, checked in the cloud, or both. `modes` is a JSON array of the
 * mode names this device may check (empty = all it supports). */
CREATE TABLE IF NOT EXISTS protocol_configs (
    protocol       TEXT PRIMARY KEY,          -- vless / trojan / vmess / hysteria2
    enabled        INTEGER NOT NULL DEFAULT 1,
    device_check   INTEGER NOT NULL DEFAULT 1,
    cloud_check    INTEGER NOT NULL DEFAULT 0,
    modes          TEXT NOT NULL DEFAULT '[]',
    timeout_ms     INTEGER NOT NULL DEFAULT 12000,
    memory_budget  INTEGER NOT NULL DEFAULT 0,
    version        TEXT NOT NULL DEFAULT '1',
    updated_at     INTEGER NOT NULL
);

/* ------------------------------------------------------------------------- */
/* Nodes and checks                                                           */
/* ------------------------------------------------------------------------- */

/* Latest egress state of one proxy entry, as reported by its device. One row
 * per (device, fingerprint): the same proxy seen by two devices is two rows,
 * which is what makes "this device reaches that egress IP, that one cannot"
 * visible. */
CREATE TABLE IF NOT EXISTS nodes (
    device         TEXT NOT NULL REFERENCES devices(name) ON DELETE CASCADE,
    fingerprint    TEXT NOT NULL,              -- 8 hex chars (crc32)
    protocol       TEXT NOT NULL,
    state          TEXT NOT NULL,              -- valid / retest / invalid ...
    latency_ms     INTEGER NOT NULL DEFAULT 0,
    success_count  INTEGER NOT NULL DEFAULT 0,
    fail_count     INTEGER NOT NULL DEFAULT 0,
    source_id      INTEGER NOT NULL DEFAULT 0,
    first_seen     INTEGER NOT NULL DEFAULT 0,
    last_seen      INTEGER NOT NULL DEFAULT 0,
    last_check     INTEGER NOT NULL DEFAULT 0,
    config_crc     TEXT,
    seq            INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (device, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_nodes_state ON nodes(state);
CREATE INDEX IF NOT EXISTS idx_nodes_check ON nodes(last_check);

/* One row per completed egress check. `seq` is the device's monotonic record id: the
 * primary key therefore makes a replayed batch a no-op (server idempotency). */
CREATE TABLE IF NOT EXISTS node_checks (
    device         TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    protocol       TEXT NOT NULL,
    checked_at     INTEGER NOT NULL,
    latency_ms     INTEGER NOT NULL DEFAULT 0,
    state          TEXT NOT NULL,
    level          INTEGER NOT NULL DEFAULT 0,
    reach          TEXT NOT NULL DEFAULT 'none',
    via            TEXT NOT NULL DEFAULT 'device',
    checker        TEXT NOT NULL DEFAULT '',
    reason         TEXT NOT NULL DEFAULT '',
    seq            INTEGER NOT NULL,
    received_at    INTEGER NOT NULL,
    PRIMARY KEY (device, seq)
);
CREATE INDEX IF NOT EXISTS idx_checks_at ON node_checks(checked_at);
CREATE INDEX IF NOT EXISTS idx_checks_fp ON node_checks(fingerprint);

/* ------------------------------------------------------------------------- */
/* Sync audit and cloud checks                                                */
/* ------------------------------------------------------------------------- */

/* One row per accepted upload batch. Used by the back office to answer "did
 * the device report" and by the retention job. Bodies are never stored. */
CREATE TABLE IF NOT EXISTS sync_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    device         TEXT NOT NULL,
    kind           TEXT NOT NULL,             -- nodes / checks / heartbeat / config
    records        INTEGER NOT NULL DEFAULT 0,
    http_status    INTEGER NOT NULL DEFAULT 200,
    ip             TEXT,
    at             INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_device ON sync_logs(device, at);

/* Cloud-side checks (§八). Separate table on purpose: the PRD requires the
 * cloud checker not to be coupled with the database service, so a row here is
 * a *request*, and the credentials it needs are encrypted by the checker
 * (ENCRYPTION_KEY) and cleared when the task finishes. */
CREATE TABLE IF NOT EXISTS cloud_check_tasks (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    device         TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    protocol       TEXT NOT NULL,
    mode           TEXT NOT NULL DEFAULT '',
    payload_enc    TEXT,                      -- AES-GCM, cleared on completion
    status         TEXT NOT NULL DEFAULT 'queued', -- queued/running/done/failed
    attempts       INTEGER NOT NULL DEFAULT 0,
    result_state   TEXT,
    result_latency INTEGER,
    result_reason  TEXT,
    requested_at   INTEGER NOT NULL,
    started_at     INTEGER,
    finished_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cloud_tasks_status ON cloud_check_tasks(status);

/* Collection tasks (§七 "查询检测任务", §9 状态管理): what the device should
 * do next, e.g. "fetch source 3 now" or "full re-check pass". Kept simple:
 * the device polls it during the config pull. */
CREATE TABLE IF NOT EXISTS collection_tasks (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    device         TEXT NOT NULL,
    kind           TEXT NOT NULL,             -- fetch / check_all / check_one
    target         TEXT,                      -- source id / fingerprint
    status         TEXT NOT NULL DEFAULT 'queued',
    created_at     INTEGER NOT NULL,
    delivered_at   INTEGER,
    finished_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tasks_device ON collection_tasks(device, status);

/* ------------------------------------------------------------------------- */
/* Bootstrap                                                                  */
/* ------------------------------------------------------------------------- */

INSERT OR IGNORE INTO protocol_configs
    (protocol, enabled, device_check, cloud_check, modes, timeout_ms,
     memory_budget, version, updated_at)
VALUES
    ('vless',     1, 1, 0, '["tcp","ws","tls"]',        12000, 0, '1', unixepoch()),
    ('trojan',    1, 1, 0, '["tls"]',                   12000, 0, '1', unixepoch()),
    ('vmess',     1, 1, 0, '["aead"]',                  15000, 0, '1', unixepoch()),
    ('hysteria2', 1, 0, 1, '["quic"]',                  20000, 0, '1', unixepoch());

/* ------------------------------------------------------------------------- */
/* Retention (run by the scheduled handler with DATA_RETENTION_DAYS)          */
/* ------------------------------------------------------------------------- */
-- DELETE FROM node_checks  WHERE checked_at  < unixepoch() - 30*86400;
-- DELETE FROM sync_logs    WHERE at          < unixepoch() - 7*86400;
-- DELETE FROM cloud_check_tasks WHERE COALESCE(finished_at, requested_at)
--                     < unixepoch() - 7*86400 AND status IN ('done','failed');
