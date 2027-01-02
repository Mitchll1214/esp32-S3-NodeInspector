/**
 * ProxyInspector — Cloudflare Worker reference backend.
 *
 * This is a *reference* implementation of the cloud API the firmware talks
 * to (docs/api/CLOUD_API.md). It is deliberately small and dependency-free:
 * one Worker, one D1 database, no framework. Deploy it with wrangler and the
 * device can be pointed at it with:
 *
 *   api_base_url = https://<worker>.<account>.workers.dev
 *   api_token    = <one of the tokens you hashed into `devices`>
 *
 * Endpoints (all under /api/v1/device, all require a bearer token except
 * /health):
 *
 *   GET  config        configuration + source table for this device
 *   POST nodes         node statistics batch        (idempotent per seq)
 *   POST checks        check result batch           (idempotent per seq)
 *   POST heartbeat     device running state
 *   GET  checks        cloud-side check results (stage 5, Hysteria2)
 *
 * Security rules this file follows (§八, §12 of the PRD):
 *   - the token is never logged and never stored in plain text (sha256 only)
 *   - a request body larger than MAX_BODY is refused before it is parsed
 *   - every batch is bounded and every field is validated/clamped
 *   - nothing returns a credential; the config response carries no secret
 */

const MAX_BODY = 64 * 1024;
const MAX_BATCH = 100;

/* ------------------------------------------------------------------------- */
/* helpers                                                                    */
/* ------------------------------------------------------------------------- */

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json;charset=utf-8" },
  });

const bad = (status, message) => json(status, { ok: false, error: message });

/** SHA-256 hex of a string, using the Workers WebCrypto API. */
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time-ish comparison for the token hash. Both sides are hex of the
 *  same length, so a length check plus an xor fold is enough here. */
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

const clampInt = (v, lo, hi, fallback = lo) => {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(hi, Math.max(lo, Math.trunc(n)));
};

const str = (v, max) =>
  typeof v === "string" ? v.slice(0, max) : "";

const now = () => Math.floor(Date.now() / 1000);

/** Read a JSON body with a hard size cap. Returns null on oversize/invalid. */
async function readJson(request) {
  const len = Number(request.headers.get("content-length") || 0);
  if (len > MAX_BODY) return null;
  const text = await request.text();
  if (text.length > MAX_BODY) return null;
  try {
    const v = JSON.parse(text);
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}

/** Bearer token -> device row, or null. `env.ALLOW_ANON` is for local tests
 *  only; production must leave it unset so every call is authenticated. */
async function authenticate(request, env) {
  const hdr = request.headers.get("authorization") || "";
  const m = /^Bearer\s+(.+)$/i.exec(hdr.trim());
  if (!m) {
    if (env.ALLOW_ANON === "1") {
      return { name: "anonymous", enabled: 1 };
    }
    return null;
  }
  const hash = await sha256Hex(m[1]);
  const row = await env.DB.prepare(
    "SELECT name, enabled FROM devices WHERE token_hash = ?1",
  )
    .bind(hash)
    .first();
  if (!row || !row.enabled) return null;
  return row;
}

/** Log one accepted upload. Bodies are never stored. */
async function logSync(env, device, kind, records, status, request) {
  await env.DB.prepare(
    "INSERT INTO sync_logs (device, kind, records, http_status, ip, at) VALUES (?1,?2,?3,?4,?5,?6)",
  )
    .bind(
      device,
      kind,
      records,
      status,
      request.headers.get("cf-connecting-ip") || "",
      now(),
    )
    .run();
}

/* ------------------------------------------------------------------------- */
/* GET /config                                                                */
/* ------------------------------------------------------------------------- */

async function handleConfig(env, device, request) {
  const cfg = await env.DB.prepare(
    "SELECT * FROM system_configs WHERE device = ?1",
  )
    .bind(device)
    .first();

  const { results: sources } = await env.DB.prepare(
    "SELECT * FROM github_sources WHERE device = ?1 AND enabled = 1 ORDER BY priority, source_id",
  )
    .bind(device)
    .all();

  /* Only the fields that are non-NULL are sent: an absent key tells the
   * device "keep your own value", so a half-filled row is safe to push. */
  const config = {};
  if (cfg) {
    if (cfg.batch_size != null) config.batch_size = cfg.batch_size;
    if (cfg.check_concurrency != null) config.check_concurrency = cfg.check_concurrency;
    if (cfg.check_timeout_ms != null) config.check_timeout_ms = cfg.check_timeout_ms;
    if (cfg.retest_interval_min != null) config.retest_interval_min = cfg.retest_interval_min;
    if (cfg.batch_upload_size != null) config.batch_upload_size = cfg.batch_upload_size;
    if (cfg.sync_interval_s != null) config.sync_interval_s = cfg.sync_interval_s;
    if (cfg.max_retry != null) config.max_retry = cfg.max_retry;
    if (cfg.retest_on_fail != null) config.retest_on_fail = !!cfg.retest_on_fail;
  }

  /* Queued collection tasks are delivered once, then marked delivered. */
  const { results: tasks } = await env.DB.prepare(
    "SELECT id, kind, target FROM collection_tasks WHERE device = ?1 AND status = 'queued' ORDER BY id LIMIT 8",
  )
    .bind(device)
    .all();
  if (tasks.length) {
    const stmt = env.DB.prepare(
      "UPDATE collection_tasks SET status = 'delivered', delivered_at = ?1 WHERE id = ?2",
    );
    await env.DB.batch(tasks.map((t) => stmt.bind(now(), t.id)));
  }

  await logSync(env, device, "config", sources.length, 200, request);

  return json(200, {
    ok: true,
    version: cfg ? cfg.version : 0,
    config,
    sources: sources.map((s) => ({
      source_id: s.source_id,
      name: s.name,
      url: s.url,
      type: s.type,
      parser: s.parser,
      priority: s.priority,
      enabled: !!s.enabled,
      fetch_interval_s: s.fetch_interval_s,
      max_download: s.max_download,
      batch_size: s.batch_size,
    })),
    tasks,
  });
}

/* ------------------------------------------------------------------------- */
/* POST /nodes                                                                */
/* ------------------------------------------------------------------------- */

const NODE_STATES = new Set([
  "pending",
  "checking",
  "valid",
  "retest",
  "invalid",
  "unsupported",
  "config_error",
  "network_error",
  "auth_failed",
  "timeout",
  "tls_error",
  "remote_error",
]);

async function handleNodes(env, device, request) {
  const body = await readJson(request);
  if (!body || !Array.isArray(body.nodes)) return bad(400, "expected {nodes:[...]}");
  if (body.nodes.length > MAX_BATCH) return bad(413, `at most ${MAX_BATCH} records`);

  const ts = now();
  let accepted = 0;
  const stmt = env.DB.prepare(
    `INSERT INTO nodes (device, fingerprint, protocol, state, latency_ms,
                        success_count, fail_count, source_id, first_seen,
                        last_seen, last_check, config_crc, seq, updated_at)
     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
     ON CONFLICT(device, fingerprint) DO UPDATE SET
        protocol = excluded.protocol,
        state = excluded.state,
        latency_ms = excluded.latency_ms,
        success_count = excluded.success_count,
        fail_count = excluded.fail_count,
        source_id = excluded.source_id,
        last_seen = excluded.last_seen,
        last_check = excluded.last_check,
        config_crc = excluded.config_crc,
        seq = excluded.seq,
        updated_at = excluded.updated_at
     WHERE excluded.seq >= nodes.seq`,
  );

  const batch = [];
  for (const r of body.nodes) {
    if (!r || typeof r !== "object") continue;
    const fp = str(r.fingerprint, 8);
    if (!/^[0-9a-fA-F]{1,8}$/.test(fp)) continue;
    const state = str(r.state, 24);
    if (!NODE_STATES.has(state)) continue;
    batch.push(
      stmt.bind(
        device,
        fp.toLowerCase(),
        str(r.protocol, 16) || "unknown",
        state,
        clampInt(r.latency_ms, 0, 600000, 0),
        clampInt(r.success, 0, 1000000, 0),
        clampInt(r.fail, 0, 1000000, 0),
        clampInt(r.source_id, 0, 65535, 0),
        clampInt(r.first_seen, 0, 4102444800, 0),
        clampInt(r.last_seen, 0, 4102444800, 0),
        clampInt(r.last_check, 0, 4102444800, 0),
        str(r.config_crc, 8),
        clampInt(r.seq, 0, 2 ** 31, 0),
        ts,
      ),
    );
    accepted++;
  }
  if (batch.length) await env.DB.batch(batch);
  await logSync(env, device, "nodes", accepted, 200, request);
  return json(200, { ok: true, accepted, rejected: body.nodes.length - accepted });
}

/* ------------------------------------------------------------------------- */
/* POST /checks                                                               */
/* ------------------------------------------------------------------------- */

async function handleChecks(env, device, request) {
  const body = await readJson(request);
  if (!body || !Array.isArray(body.checks)) return bad(400, "expected {checks:[...]}");
  if (body.checks.length > MAX_BATCH) return bad(413, `at most ${MAX_BATCH} records`);

  const ts = now();
  let accepted = 0;
  /* OR IGNORE: (device, seq) is the primary key, so a batch the device could
   * not confirm (it died before reading the response) is replayed harmlessly. */
  const stmt = env.DB.prepare(
    `INSERT OR IGNORE INTO node_checks
       (device, fingerprint, protocol, checked_at, latency_ms, state, level,
        reach, via, checker, reason, seq, received_at)
     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)`,
  );

  const batch = [];
  for (const r of body.checks) {
    if (!r || typeof r !== "object") continue;
    const fp = str(r.fingerprint, 8);
    if (!/^[0-9a-fA-F]{1,8}$/.test(fp)) continue;
    const state = str(r.state, 24);
    if (!NODE_STATES.has(state)) continue;
    const seq = clampInt(r.seq, 0, 2 ** 31, 0);
    if (seq === 0) continue; /* seq is the idempotency key: it must exist */
    batch.push(
      stmt.bind(
        device,
        fp.toLowerCase(),
        str(r.protocol, 16) || "unknown",
        clampInt(r.checked_at, 0, 4102444800, ts),
        clampInt(r.latency_ms, 0, 600000, 0),
        state,
        clampInt(r.level, 0, 4, 0),
        str(r.reach, 16) || "none",
        str(r.via, 16) || "device",
        str(r.checker, 32),
        str(r.reason, 64),
        seq,
        ts,
      ),
    );
    accepted++;
  }
  if (batch.length) await env.DB.batch(batch);
  await logSync(env, device, "checks", accepted, 200, request);
  return json(200, { ok: true, accepted, rejected: body.checks.length - accepted });
}

/* ------------------------------------------------------------------------- */
/* POST /heartbeat                                                            */
/* ------------------------------------------------------------------------- */

async function handleHeartbeat(env, device, request) {
  const b = await readJson(request);
  if (!b) return bad(400, "expected a JSON object");
  await env.DB.prepare(
    `UPDATE devices SET firmware=?2, ip=?3, state=?4, rssi=?5, heap_kb=?6,
            uptime_s=?7, nodes_total=?8, nodes_valid=?9, queue_len=?10,
            source_count=?11, cfg_version=?12, last_seen=?13
      WHERE name=?1`,
  )
    .bind(
      device,
      str(b.fw, 32),
      str(b.ip, 48),
      str(b.state, 16),
      clampInt(b.rssi, -150, 0, 0),
      clampInt(b.heap_kb, 0, 1e6, 0),
      clampInt(b.uptime_s, 0, 2 ** 31, 0),
      clampInt(b.nodes_total, 0, 1e7, 0),
      clampInt(b.nodes_valid, 0, 1e7, 0),
      clampInt(b.queue, 0, 65535, 0),
      clampInt(b.sources, 0, 65535, 0),
      clampInt(b.cfg_version, 0, 2 ** 31, 0),
      now(),
    )
    .run();
  await logSync(env, device, "heartbeat", 1, 200, request);
  return json(200, { ok: true, server_time: now() });
}

/* ------------------------------------------------------------------------- */
/* GET /checks — cloud-side results (stage 5)                                 */
/* ------------------------------------------------------------------------- */

async function handleCloudChecks(env, device) {
  const { results } = await env.DB.prepare(
    `SELECT fingerprint, protocol, result_state, result_latency, result_reason,
            finished_at
       FROM cloud_check_tasks
      WHERE device = ?1 AND status IN ('done','failed')
        AND finished_at > ?2
      ORDER BY finished_at DESC LIMIT 100`,
  )
    .bind(device, now() - 7 * 86400)
    .all();
  return json(200, {
    ok: true,
    results: results.map((r) => ({
      fingerprint: r.fingerprint,
      protocol: r.protocol,
      state: r.result_state || "remote_error",
      latency_ms: r.result_latency || 0,
      reason: r.result_reason || "",
      checked_at: r.finished_at || 0,
      via: "cloud",
    })),
  });
}

/* ------------------------------------------------------------------------- */
/* router                                                                     */
/* ------------------------------------------------------------------------- */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "");

    if (path === "/health") {
      return json(200, { ok: true, service: "proxyinspector-cloud" });
    }

    const m = /^\/api\/v1\/device\/([a-z_]+)$/.exec(path);
    if (!m) return bad(404, "not found");
    const action = m[1];

    const dev = await authenticate(request, env);
    if (!dev) {
      /* No detail: an unauthorised caller learns nothing about which part
       * failed (token vs device vs disabled). */
      return bad(401, "unauthorized");
    }

    try {
      switch (action) {
        case "config":
          if (request.method !== "GET") return bad(405, "GET only");
          return await handleConfig(env, dev.name, request);
        case "nodes":
          if (request.method !== "POST") return bad(405, "POST only");
          return await handleNodes(env, dev.name, request);
        case "checks":
          if (request.method === "GET") return await handleCloudChecks(env, dev.name);
          if (request.method !== "POST") return bad(405, "GET or POST");
          return await handleChecks(env, dev.name, request);
        case "heartbeat":
          if (request.method !== "POST") return bad(405, "POST only");
          return await handleHeartbeat(env, dev.name, request);
        default:
          return bad(404, "unknown action");
      }
    } catch (err) {
      /* Never echo the error text to the device (it may contain SQL), and
       * never log the body or the token. */
      console.error("cloud error", action, err && err.message);
      return bad(500, "server error");
    }
  },

  /** Scheduled retention: keeps node_checks and sync_logs bounded. */
  async scheduled(_event, env) {
    const days = clampInt(env.DATA_RETENTION_DAYS, 1, 3650, 30);
    const cutoff = now() - days * 86400;
    await env.DB.batch([
      env.DB.prepare("DELETE FROM node_checks WHERE checked_at < ?1").bind(cutoff),
      env.DB.prepare("DELETE FROM sync_logs WHERE at < ?1").bind(now() - 7 * 86400),
      env.DB.prepare(
        "DELETE FROM cloud_check_tasks WHERE status IN ('done','failed') AND COALESCE(finished_at, requested_at) < ?1",
      ).bind(now() - 7 * 86400),
    ]);
  },
};
