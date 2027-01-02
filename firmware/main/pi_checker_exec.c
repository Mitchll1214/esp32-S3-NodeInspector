/*
 * ProxyInspector — proxy check executor.
 *
 * See pi_checker_exec.h for the contract. This file is the I/O half of a
 * check: it owns the TCP/TLS session to the proxy and the one HTTP exchange
 * through the tunnel. Everything that decides *what to send* and *what an
 * answer means* comes from proxyinsp_core (pi_handshake_build,
 * pi_handshake_judge, pi_l3_*, pi_exit_judge), so every protocol path is
 * exercised on the host before it reaches a board.
 */
#include "pi_checker_exec.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"

#include "pi_tls.h"
#include "proxyinsp/l3.h"

static const char *TAG = "pi_exec";

/* Largest handshake reply we buffer. One status line plus headers is far
 * under this; a proxy that floods past it is not one we can use. */
#define PI_EXEC_HANDSHAKE_MAX 1024
#define PI_EXEC_READ_CHUNK 512
/* Reads spent on the probe exchange. Bounded so a peer that drips one byte at
 * a time still ends inside the proxy's timeout budget. */
#define PI_EXEC_READS_MAX 64
/* Reads spent waiting for a handshake reply (each bounded by the session's IO
 * timeout, so a silent peer costs one timeout instead of a busy loop). */
#define PI_EXEC_HANDSHAKE_READS 8
/* Room for a full handshake request: SOCKS5 credentials + CONNECT over a
 * 64-byte host and path fit here with margin (pi_handshake_build refuses
 * rather than truncates, so this is a cap, not a promise). */
#define PI_EXEC_REQ_MAX 512

/* Plan bits, as returned by pi_plan_bits() (proxyinsp/ffi.h). */
#define PI_PLAN_TLS_TO_PROXY 0x01u
#define PI_PLAN_AUTH 0x02u

/* Step codes (Step in rust/proxyinsp-core/src/handshake.rs). */
#define PI_STEP_NONE 0u
#define PI_STEP_OPENED 1u

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (cap == 0) {
        return;
    }
    snprintf(dst, cap, "%s", src != NULL ? src : "");
}

/* Translate a pi_tls_open() failure reason into a result. The transport layer
 * reports short, stable strings so this stays a lookup, not a parser. */
static pi_result_t result_from_tls_err(const char *err)
{
    if (err == NULL || err[0] == '\0') {
        return PI_RESULT_CONNECT_ERROR;
    }
    if (strcmp(err, "dns") == 0) {
        return PI_RESULT_DNS_ERROR;
    }
    if (strcmp(err, "tcp_timeout") == 0) {
        return PI_RESULT_TIMEOUT;
    }
    if (strcmp(err, "tcp_refused") == 0 || strcmp(err, "tcp_error") == 0) {
        return PI_RESULT_CONNECT_ERROR;
    }
    if (strcmp(err, "oom") == 0) {
        return PI_RESULT_TOO_MANY;
    }
    if (strcmp(err, "config") == 0) {
        return PI_RESULT_CONFIG_ERROR;
    }
    if (strcmp(err, "tls_verify") == 0) {
        /* The peer completed a TLS handshake but its chain is not trusted:
         * the proxy is alive and carries TLS, so this is not a handshake
         * error. */
        return PI_RESULT_TLS_UNTRUSTED;
    }
    if (strcmp(err, "tls_handshake") == 0 || strcmp(err, "tls_config") == 0) {
        return PI_RESULT_TLS_ERROR;
    }
    return PI_RESULT_CONNECT_ERROR;
}

/* The proxy's address as typed on its line, NUL-terminated. pi_proxy_t carries
 * it without IPv6 brackets; brackets belong to the CONNECT authority, which
 * pi_handshake_build adds itself. */
static void proxy_host_text(const pi_proxy_t *p, char *buf, size_t cap)
{
    const size_t n = p->host.len < sizeof(p->host.buf) - 1u ? p->host.len
                                                            : sizeof(p->host.buf) - 1u;
    memcpy(buf, p->host.buf, n);
    buf[n] = '\0';
}

/* --- handshake replies ---------------------------------------------------- */

/* One handshake reply being assembled. The raw bytes are kept because the
 * judge is a pure function over "everything read so far, plus EOF or not":
 * calling it again with a longer buffer is exactly its contract, and that
 * keeps the device free of one state machine per protocol. */
typedef struct {
    uint8_t buf[PI_EXEC_HANDSHAKE_MAX];
    size_t used;
    uint8_t kind;
    uint8_t stage;
    bool auth;
    uint8_t step;
    uint8_t code;
    bool settled;
} reply_t;

static void reply_init(reply_t *r, const pi_proxy_t *p, uint8_t stage)
{
    memset(r, 0, sizeof(*r));
    r->kind = p->kind;
    r->stage = stage;
    r->auth = (pi_plan_bits(p) & PI_PLAN_AUTH) != 0;
}

static void reply_judge(reply_t *r, bool eof)
{
    if (r->settled) {
        return;
    }
    if (r->used > 0) {
        r->settled = pi_handshake_judge(r->kind, r->stage, r->auth, r->buf, r->used,
                                        eof, &r->step, &r->code);
    }
    if (!r->settled && (r->used >= sizeof(r->buf) || eof)) {
        /* Too many bytes without a verdict, or the peer closed mid-reply:
         * either way no verdict will come. */
        r->settled = true;
        r->step = PI_STEP_NONE;
    }
}

/* Read a reply until it settles. Returns 1 when settled, 0 when the peer went
 * silent (nothing arrived in PI_EXEC_HANDSHAKE_READS reads), -1 on error. */
static int reply_read(pi_tls_t *t, reply_t *r)
{
    for (int i = 0; i < PI_EXEC_HANDSHAKE_READS && !r->settled; i++) {
        const int n = pi_tls_read(t, r->buf + r->used, sizeof(r->buf) - r->used);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            reply_judge(r, true);
            break;
        }
        r->used += (size_t)n;
        reply_judge(r, false);
    }
    return r->settled ? 1 : 0;
}

/* --- probe exchange ------------------------------------------------------- */

/* Send the L3 probe through the tunnel and judge the reply with pi_l3_t.
 * `ttfb_ms` is the tunnel's own round trip — the number a user reads as
 * "proxy latency", since DNS, TCP and TLS are already done. */
static pi_result_t probe_run(pi_tls_t *t, const pi_l3_target_t *target,
                             const char *req_id, pi_exec_out_t *out)
{
    uint8_t req[PI_L3_REQ_MAX];
    const size_t req_len = pi_l3_build_request_for(target, req_id, req, sizeof(req));
    if (req_len == 0) {
        return PI_RESULT_CONFIG_ERROR;
    }
    if (pi_tls_write_all(t, req, req_len) != (int)req_len) {
        return PI_RESULT_PROXY_ERROR;
    }
    const uint32_t sent_ms = now_ms();

    pi_l3_t verdict;
    pi_l3_init(&verdict);
    uint8_t buf[PI_EXEC_READ_CHUNK];
    bool peer_closed = false;
    bool settled = false;
    bool first_byte = false;
    uint32_t total = 0;

    for (int i = 0; i < PI_EXEC_READS_MAX && !settled; i++) {
        const int n = pi_tls_read(t, buf, sizeof(buf));
        if (n <= 0) {
            /* 0: orderly end (the probe asks for Connection: close); < 0: the
             * tunnel died mid-reply. Either way nothing more is coming. */
            peer_closed = true;
            break;
        }
        if (!first_byte) {
            first_byte = true;
            out->ttfb_ms = now_ms() - sent_ms;
        }
        total += (uint32_t)n;
        settled = pi_l3_feed(&verdict, buf, (size_t)n);
    }

    if (total > 0xFFFFu) {
        total = 0xFFFFu;
    }
    out->l3_bytes = (uint16_t)total;
    if (verdict.status > 0 && verdict.status < 600) {
        out->http_status = (uint8_t)(verdict.status / 100);
    }
    const bool too_large = !settled && !peer_closed;
    const pi_result_t r = pi_l3_verdict(&verdict, peer_closed, too_large);
    out->reach = r == PI_RESULT_OK ? PI_REACH_PROXY : PI_REACH_AUTH;
    return r;
}

/* --- handshake ------------------------------------------------------------ */

/* A reason that outlives the value it describes: the reply/step codes are
 * formatted here, not into a stack buffer the caller then prints. */
static const char *step_reason(char *buf, size_t cap, uint8_t step, uint8_t code)
{
    snprintf(buf, cap, "step %u/%u", (unsigned)step, (unsigned)code);
    return buf;
}

/* One session's handshake, from the first bytes to an open tunnel. On
 * success the tunnel is open on `t` and the caller probes through it. */
static pi_result_t handshake_open(pi_tls_t *t, const pi_proxy_t *p,
                                  const pi_l3_target_t *target,
                                  pi_exec_out_t *out, const char **why)
{
    char reason[24];
    const uint8_t plan = pi_plan_bits(p);
    const char *h = target->host;
    const char *path = target->path;

    uint8_t req[PI_EXEC_REQ_MAX];
    uint8_t step = PI_STEP_NONE;
    size_t n = pi_handshake_build(*p, (const uint8_t *)h, strlen(h), 80,
                                  (const uint8_t *)path, strlen(path), 0, req,
                                  sizeof(req), &step);
    if (n == 0) {
        *why = step != PI_STEP_NONE ? step_reason(reason, sizeof(reason), step, 0)
                                    : "handshake";
        return step != PI_STEP_NONE ? PI_RESULT_UNSUPPORTED : PI_RESULT_CONFIG_ERROR;
    }
    if (pi_tls_write_all(t, req, n) != (int)n) {
        *why = "proxy write";
        return PI_RESULT_PROXY_ERROR;
    }

    reply_t reply;
    reply_init(&reply, p, 0);
    const int got = reply_read(t, &reply);
    if (got < 0) {
        *why = "proxy read";
        return PI_RESULT_PROXY_ERROR;
    }
    if (got == 0) {
        /* A proxy that accepts the connection and never answers is not
         * reachable for traffic, but it is not proven dead either: report the
         * deadline, which is the retryable "try again later" verdict. */
        *why = "proxy silent";
        return PI_RESULT_TIMEOUT;
    }
    if (reply.step == PI_STEP_NONE) {
        *why = "proxy reply";
        return PI_RESULT_PROTOCOL_ERROR;
    }
    if (reply.step != PI_STEP_OPENED) {
        /* AuthFailed and Protocol both end here; the judge's step is what
         * tells them apart, and the code ("407", "0xFF") goes in the reason. */
        *why = step_reason(reason, sizeof(reason), reply.step, reply.code);
        return (pi_result_t)pi_step_outcome(reply.step);
    }
    out->reach = PI_REACH_AUTH;

    if (p->kind != PI_KIND_SOCKS5) {
        return PI_RESULT_OK; /* HTTP CONNECT and SOCKS4* answer once */
    }

    /* SOCKS5: the greeting is answered. Send the credentials (when the server
     * chose RFC 1929) and CONNECT in one write — pi_handshake_build stage 1
     * lays both out — then read the auth reply (if a credential was offered)
     * followed by the CONNECT reply. */
    const size_t m = pi_handshake_build(*p, (const uint8_t *)h, strlen(h), 80,
                                        (const uint8_t *)path, strlen(path), 1, req,
                                        sizeof(req), &step);
    if (m == 0 || pi_tls_write_all(t, req, m) != (int)m) {
        *why = "socks5 connect";
        return PI_RESULT_PROXY_ERROR;
    }
    if ((plan & PI_PLAN_AUTH) != 0) {
        reply_t auth;
        reply_init(&auth, p, 1);
        const int a = reply_read(t, &auth);
        if (a < 0) {
            *why = "proxy read";
            return PI_RESULT_PROXY_ERROR;
        }
        if (a == 0 || auth.step == PI_STEP_NONE) {
            *why = a == 0 ? "socks5 silent" : "socks5 auth reply";
            return a == 0 ? PI_RESULT_TIMEOUT : PI_RESULT_PROTOCOL_ERROR;
        }
        if (auth.step != PI_STEP_OPENED) {
            *why = step_reason(reason, sizeof(reason), auth.step, auth.code);
            return (pi_result_t)pi_step_outcome(auth.step);
        }
    }
    reply_t conn;
    reply_init(&conn, p, 2);
    const int c = reply_read(t, &conn);
    if (c < 0) {
        *why = "proxy read";
        return PI_RESULT_PROXY_ERROR;
    }
    if (c == 0 || conn.step == PI_STEP_NONE) {
        *why = c == 0 ? "socks5 silent" : "socks5 reply";
        return c == 0 ? PI_RESULT_TIMEOUT : PI_RESULT_PROTOCOL_ERROR;
    }
    if (conn.step != PI_STEP_OPENED) {
        *why = step_reason(reason, sizeof(reason), conn.step, conn.code);
        return (pi_result_t)pi_step_outcome(conn.step);
    }
    return PI_RESULT_OK;
}

/* --- one check ------------------------------------------------------------ */

static void fill_base(pi_exec_out_t *out)
{
    memset(out, 0, sizeof(*out));
    out->result = PI_RESULT_UNSUPPORTED;
    out->reach = PI_REACH_NONE;
    copy_str(out->reason, sizeof(out->reason), "unsupported");
}

/* The attempt is done: `latency_ms` is the tunnel's round trip when a reply
 * byte arrived, else the wall time of the attempt. `total_ms` always carries
 * the wall time, so a diagnostic view can separate DNS+TCP+TLS cost. */
static void settle_timing(pi_exec_out_t *out, uint32_t started_ms)
{
    const uint32_t total = now_ms() - started_ms;
    out->total_ms = total;
    out->latency_ms = out->ttfb_ms > 0 ? out->ttfb_ms : total;
}

/* One complete attempt against a single probe target: connect (TCP/TLS), open
 * the tunnel, send the probe and judge the reply. `l3_failed` is set only when
 * the tunnel opened but the probe did not prove it — the one case where trying
 * another built-in target can still turn the verdict into OK. */
static pi_result_t attempt_target(const pi_proxy_t *proxy,
                                  const pi_l3_target_t *target,
                                  const char *req_id, uint32_t timeout_ms,
                                  pi_exec_out_t *out, bool *l3_failed)
{
    fill_base(out);
    copy_str(out->checker_version, sizeof(out->checker_version), "proxy/1");
    const uint32_t started = now_ms();
    char host[sizeof(proxy->host.buf) + 1];
    proxy_host_text(proxy, host, sizeof(host));

    const bool tls = (pi_plan_bits(proxy) & PI_PLAN_TLS_TO_PROXY) != 0;
    const char *err = NULL;
    /* Chain verification is on for https:// proxies. A chain that does not
     * check out is not a dead proxy: pi_tls_open() says "tls_verify" and that
     * maps to TLS_UNTRUSTED (handshake proven, chain untrusted). */
    pi_tls_t *t = tls ? pi_tls_open(host, proxy->port, host, true, timeout_ms, &err)
                      : pi_tls_open_plain(host, proxy->port, timeout_ms, &err);
    if (t == NULL) {
        out->result = result_from_tls_err(err);
        copy_str(out->reason, sizeof(out->reason), err != NULL ? err : "connect");
        settle_timing(out, started);
        return out->result;
    }
    out->tls = tls;
    out->tls_verify = (uint8_t)t->verify_state;
    out->reach = tls ? PI_REACH_TLS : PI_REACH_TCP;

    const char *why = "ok";
    pi_result_t r = handshake_open(t, proxy, target, out, &why);
    if (r == PI_RESULT_OK) {
        /* The tunnel is open on this same connection: send the probe through
         * it. A proxy that opens a tunnel but does not forward traffic is
         * exactly what L3 exists to catch. */
        r = probe_run(t, target, req_id, out);
        if (r != PI_RESULT_OK) {
            why = "probe";
            if (l3_failed != NULL) {
                *l3_failed = true;
            }
        }
    }
    pi_tls_close(t);

    out->result = r;
    copy_str(out->reason, sizeof(out->reason), why);
    settle_timing(out, started);
    ESP_LOGD(TAG, "%s://%s:%u -> %s (%s, %u ms lat / %u ms total, reach %s)",
             pi_kind_name(proxy->kind), host, (unsigned)proxy->port, pi_result_name(r),
             out->reason, (unsigned)out->latency_ms, (unsigned)out->total_ms,
             pi_check_reach_name(out->reach));
    return r;
}

void pi_exec_check_parsed(const pi_proxy_t *proxy, const pi_l3_target_t *target,
                          const char *req_id, bool online, uint32_t timeout_ms,
                          pi_exec_out_t *out)
{
    if (out == NULL) {
        return;
    }
    fill_base(out);
    if (proxy == NULL) {
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "no proxy");
        return;
    }
    copy_str(out->checker_version, sizeof(out->checker_version), "proxy/1");
    if (proxy->status == 1u) {
        /* ProxyStatus::Unsupported (proxy.rs): a line this device cannot
         * check says nothing about the proxy, so it is not a config error. */
        out->result = PI_RESULT_UNSUPPORTED;
        copy_str(out->reason, sizeof(out->reason), "proxy type");
        return;
    }
    if (proxy->status != 0u) {
        /* ConfigError / NotTarget / BadAddress: the line itself is unusable. */
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "proxy line");
        return;
    }
    if (!online) {
        /* The device has no network: this says nothing about the proxy. */
        out->result = PI_RESULT_DEVICE_OFFLINE;
        copy_str(out->reason, sizeof(out->reason), "device offline");
        return;
    }

    /* No explicit target: walk the built-in 204 endpoints in priority order
     * and stop at the first one that proves the tunnel. One endpoint being
     * blocked or down on the exit's network must not make a healthy proxy
     * look dead. An explicit target is a single attempt, as before. */
    const int count = target != NULL ? 1 : pi_l3_target_count();
    if (count <= 0) {
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "probe target");
        return;
    }
    const uint32_t deadline = now_ms() + timeout_ms;
    pi_result_t last = PI_RESULT_CONFIG_ERROR;
    bool tried = false;
    for (int i = 0; i < count; i++) {
        pi_l3_target_t local;
        const pi_l3_target_t *tp = target;
        if (tp == NULL) {
            if (!pi_l3_target_at(i, &local)) {
                break;
            }
            tp = &local;
        }
        uint32_t remaining = 0;
        if ((int32_t)(deadline - now_ms()) > 0) {
            remaining = deadline - now_ms();
        }
        if (i > 0 && remaining < 1000u) {
            break; /* no budget left for another attempt */
        }
        if (remaining < 1000u) {
            remaining = 1000u;
        }
        bool l3_failed = false;
        last = attempt_target(proxy, tp, req_id, remaining, out, &l3_failed);
        tried = true;
        if (last == PI_RESULT_OK) {
            return;
        }
        if (!l3_failed) {
            /* A proxy-level failure (connect, handshake, auth): another
             * target cannot change the verdict. */
            return;
        }
    }
    if (!tried) {
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "probe target");
        return;
    }
    out->result = last;
}

/* The check loop still hands us a parsed node, but a proxy line is not a
 * node: pi_node_parse_line() reports socks/http/... as NOT_TARGET and keeps
 * the scheme only for logging, while the proxy needs the scheme to pick its
 * handshake. So the URI text — not the node struct — is what we parse here,
 * through the same pi_proxy_load() the ingest side uses. */
void pi_exec_check(const char *uri, size_t uri_len, bool online, uint32_t timeout_ms,
                   pi_exec_out_t *out)
{
    if (out == NULL) {
        return;
    }
    fill_base(out);
    if (uri == NULL || uri_len == 0) {
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "no line");
        return;
    }
    pi_proxy_t proxy;
    memset(&proxy, 0, sizeof(proxy));
    if (!pi_proxy_load((const uint8_t *)uri, uri_len, PI_KIND_UNKNOWN, &proxy)) {
        /* Only an unreadable pointer lands here; a line that parses but is
         * unusable comes back with proxy.status saying why. */
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "line");
        return;
    }
    pi_exec_check_parsed(&proxy, NULL, NULL, online, timeout_ms, out);
}

bool pi_exec_check_line(const char *line, size_t line_len, uint8_t default_kind,
                        const pi_l3_target_t *target, const char *req_id,
                        bool online, uint32_t timeout_ms, pi_exec_out_t *out)
{
    if (out == NULL) {
        return false;
    }
    if (line == NULL || line_len == 0) {
        fill_base(out);
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "line");
        return false;
    }
    /* pi_proxy_load() fills the whole Proxy — host, credential, kind and
     * status — because the ladder needs the address it must connect to.
     * Building one from pi_proxy_parse's packed word would leave the host
     * empty and connect nowhere. */
    pi_proxy_t proxy;
    memset(&proxy, 0, sizeof(proxy));
    if (!pi_proxy_load((const uint8_t *)line, line_len, default_kind, &proxy)) {
        fill_base(out);
        out->result = PI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "line");
        return false;
    }
    pi_exec_check_parsed(&proxy, target, req_id, online, timeout_ms, out);
    return true;
}

/* --- tunnel GET (二次信息更新 step 1) ------------------------------------ */

/* Reads spent on the echo exchange. The echo replies are tiny (<1 KiB); the
 * bound only exists so a peer that drips bytes still ends inside the budget. */
#define PI_TUNNEL_READS_MAX 32

/* Split headers from body at the first blank line and memmove the body to the
 * front. Returns the body length, or (size_t)-1 when no separator was seen. */
static size_t tunnel_body_split(char *body, size_t used)
{
    for (size_t i = 0; i + 3 < used; i++) {
        if (body[i] == '\r' && body[i + 1] == '\n' &&
            body[i + 2] == '\r' && body[i + 3] == '\n') {
            const size_t blen = used - (i + 4);
            memmove(body, body + i + 4, blen);
            body[blen] = '\0';
            return blen;
        }
        /* Be tolerant of a bare-LF server. */
        if (body[i] == '\n' && body[i + 1] == '\n') {
            const size_t blen = used - (i + 2);
            memmove(body, body + i + 2, blen);
            body[blen] = '\0';
            return blen;
        }
    }
    return (size_t)-1;
}

bool pi_exec_tunnel_http_line(const char *line, size_t line_len,
                              const char *host, const char *path,
                              uint32_t timeout_ms,
                              char *body, size_t body_cap, size_t *body_len)
{
    if (body_len != NULL) {
        *body_len = 0;
    }
    if (line == NULL || line_len == 0 || host == NULL || host[0] == '\0' ||
        path == NULL || path[0] == '\0' || body == NULL || body_cap < 128) {
        return false;
    }
    pi_proxy_t proxy;
    memset(&proxy, 0, sizeof(proxy));
    if (!pi_proxy_load((const uint8_t *)line, line_len, PI_KIND_UNKNOWN, &proxy) ||
        !pi_proxy_status_ok(proxy.status)) {
        return false;
    }

    /* CONNECT target: the echo host on port 80 (handshake_open builds the
     * authority from this struct and always tunnels to port 80). */
    pi_l3_target_t tgt;
    memset(&tgt, 0, sizeof(tgt));
    copy_str(tgt.host, sizeof(tgt.host), host);
    copy_str(tgt.path, sizeof(tgt.path), path);
    tgt.proof = PI_L3_PROOF_NO_CONTENT;

    char host_text[sizeof(proxy.host.buf) + 1];
    proxy_host_text(&proxy, host_text, sizeof(host_text));
    const bool tls = (pi_plan_bits(&proxy) & PI_PLAN_TLS_TO_PROXY) != 0;
    const char *err = NULL;
    pi_tls_t *t = tls ? pi_tls_open(host_text, proxy.port, host_text, true,
                                     timeout_ms, &err)
                       : pi_tls_open_plain(host_text, proxy.port, timeout_ms, &err);
    if (t == NULL) {
        return false;
    }

    bool ok = false;
    pi_exec_out_t scratch;
    memset(&scratch, 0, sizeof(scratch));
    const char *why = NULL;
    if (handshake_open(t, &proxy, &tgt, &scratch, &why) == PI_RESULT_OK) {
        char req[224];
        const int n = snprintf(req, sizeof(req),
                              "GET %s HTTP/1.1\r\nHost: %s\r\n"
                              "User-Agent: proxyinsp/1\r\nAccept: */*\r\n"
                              "Connection: close\r\n\r\n",
                              path, host);
        if (n > 0 && (size_t)n < sizeof(req) &&
            pi_tls_write_all(t, req, (size_t)n) == n) {
            size_t used = 0;
            for (int i = 0; i < PI_TUNNEL_READS_MAX && used < body_cap; i++) {
                const int r = pi_tls_read(t, body + used, body_cap - used);
                if (r <= 0) {
                    break; /* closed, or the tunnel died mid-reply */
                }
                used += (size_t)r;
            }
            if (used >= body_cap) {
                used = body_cap - 1; /* keep room for the NUL below */
            }
            body[used] = '\0';
            const size_t blen = tunnel_body_split(body, used);
            if (blen != (size_t)-1) {
                if (body_len != NULL) {
                    *body_len = blen;
                }
                ok = true;
            }
        }
    }
    pi_tls_close(t);
    return ok;
}
