/*
 * Node Inspector — protocol check executor (stage 3.5).
 *
 * See ni_checker_exec.h for the contract. This file is deliberately thin: it
 * builds the ladder out of ni_tls (I/O), the nodeinsp_core framers (bytes) and
 * ni_l3 (verdict), and translates every failure into the one vocabulary the
 * rest of the device understands (ni_result_t).
 */
#include "ni_checker_exec.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "ni_tls.h"
#include "nodeinsp/l3.h"
#include "nodeinsp/trojan.h"
#include "nodeinsp/vless.h"

static const char *TAG = "ni_exec";

/* Largest reply header we read from a node before payload (VLESS/Trojan/WS). */
#define NI_EXEC_HDR_MAX 1024
#define NI_EXEC_READ_CHUNK 1024
/* Reads spent on the L3 exchange before giving up. Bounded so a peer that
 * drips one byte at a time still ends inside the node's timeout budget. */
#define NI_EXEC_READS_MAX 64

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

/* Translate a ni_tls_open() failure reason into a result. The transport layer
 * reports short, stable strings so this stays a lookup and not a parser. */
static ni_result_t result_from_tls_err(const char *err)
{
    if (err == NULL || err[0] == '\0') {
        return NI_RESULT_CONNECT_ERROR;
    }
    if (strcmp(err, "dns") == 0) {
        return NI_RESULT_DNS_ERROR;
    }
    if (strcmp(err, "tcp_timeout") == 0) {
        return NI_RESULT_TIMEOUT;
    }
    if (strcmp(err, "tcp_refused") == 0 || strcmp(err, "tcp_error") == 0) {
        return NI_RESULT_CONNECT_ERROR;
    }
    if (strcmp(err, "oom") == 0) {
        return NI_RESULT_TOO_MANY;
    }
    if (strcmp(err, "config") == 0) {
        return NI_RESULT_CONFIG_ERROR;
    }
    if (strcmp(err, "tls_verify") == 0 || strcmp(err, "tls_handshake") == 0 ||
        strcmp(err, "tls_config") == 0) {
        return NI_RESULT_TLS_ERROR;
    }
    return NI_RESULT_CONNECT_ERROR;
}

/* ------------------------------------------------------------------------- */
/* WebSocket (only what VLESS needs: one upgrade, then one masked frame)      */
/* ------------------------------------------------------------------------- */

static bool ws_upgrade(ni_tls_t *t, const ni_node_t *n, char *resp, size_t cap)
{
    /* The Host header is the ws host when the URI specified one; otherwise
     * the server address. The port is included only when it is not 443/80. */
    char host[96];
    const char *h = n->ws_host[0] != '\0' ? n->ws_host : n->server;
    if (n->port != 0 && n->port != 443 && n->port != 80) {
        snprintf(host, sizeof(host), "%s:%u", h, (unsigned)n->port);
    } else {
        snprintf(host, sizeof(host), "%s", h);
    }

    uint8_t rnd[16];
    esp_fill_random(rnd, sizeof(rnd));
    char key[NI_VLESS_WS_KEY_MAX];
    static const char B64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t k = 0;
    for (size_t i = 0; i + 2 < sizeof(rnd) && k + 4 < sizeof(key); i += 3) {
        const uint32_t v = ((uint32_t)rnd[i] << 16) | ((uint32_t)rnd[i + 1] << 8) |
                           rnd[i + 2];
        key[k++] = B64[(v >> 18) & 0x3f];
        key[k++] = B64[(v >> 12) & 0x3f];
        key[k++] = B64[(v >> 6) & 0x3f];
        key[k++] = B64[v & 0x3f];
    }
    key[k] = '\0';

    uint8_t req[NI_VLESS_WS_REQ_MAX];
    const size_t req_len = ni_vless_ws_request(host, n->ws_path, key, req, sizeof(req));
    if (req_len == 0) {
        return false;
    }
    if (ni_tls_write_all(t, req, req_len) != (int)req_len) {
        return false;
    }

    /* Read until the end of the header block (bounded), then verify 101 and
     * the accept value. Bytes after the header (a 1-RTT frame) are kept. */
    size_t used = 0;
    for (;;) {
        if (used >= cap - 1u) {
            return false;
        }
        const int r = ni_tls_read(t, resp + used, cap - 1u - used);
        if (r <= 0) {
            return false;
        }
        used += (size_t)r;
        resp[used] = '\0';
        if (strstr(resp, "\r\n\r\n") != NULL) {
            break;
        }
    }
    return ni_vless_ws_accept_ok(resp, used, key);
}

/* One masked binary frame carrying `payload`; the server's reply frames are
 * read by the L3 reader and never parsed as frames — the payload of a binary
 * frame starts with the HTTP status line, which is all the verdict needs. */
static bool ws_send(ni_tls_t *t, const uint8_t *payload, size_t len)
{
    uint8_t mask[4];
    uint8_t frame[2 + 4 + 125];
    esp_fill_random(mask, sizeof(mask));
    const size_t n = ni_vless_ws_frame(payload, len, mask, frame, sizeof(frame));
    if (n == 0) {
        return false;
    }
    return ni_tls_write_all(t, frame, n) == (int)n;
}

/* ------------------------------------------------------------------------- */
/* Return true once the server WS frame header has been consumed (payload
 * continues inline). The masked bit must be clear: a server frame is never
 * masked, and a masked one means we are not talking to a real WS endpoint. */
static bool ws_read_frame_header(ni_tls_t *t)
{
    uint8_t h[2];
    size_t got = 0;
    while (got < sizeof(h)) {
        const int r = ni_tls_read(t, h + got, sizeof(h) - got);
        if (r <= 0) {
            return false;
        }
        got += (size_t)r;
    }
    if ((h[1] & 0x80u) != 0) {
        return false;
    }
    const uint8_t len7 = (uint8_t)(h[1] & 0x7Fu);
    if (len7 < 126u) {
        return true; /* payload follows directly */
    }
    /* Extended length: drain it. 126 -> 2 bytes, 127 -> 8 bytes. */
    uint8_t ext[8];
    const size_t ext_len = (len7 == 126u) ? 2u : 8u;
    size_t drained = 0;
    while (drained < ext_len) {
        const int r = ni_tls_read(t, ext + drained, ext_len - drained);
        if (r <= 0) {
            return false;
        }
        drained += (size_t)r;
    }
    return true;
}

/* L3: drive the probe through the tunnel and let ni_l3_t judge              */
/* ------------------------------------------------------------------------- */

static ni_result_t l3_run(ni_tls_t *t, bool ws, const char *req_id,
                          ni_exec_out_t *out)
{
    uint8_t req[NI_L3_REQ_MAX];
    const size_t req_len = ni_l3_build_request(req_id, req, sizeof(req));
    if (req_len == 0) {
        return NI_RESULT_TOO_MANY;
    }
    const bool sent = ws ? ws_send(t, req, req_len)
                         : ni_tls_write_all(t, req, req_len) == (int)req_len;
    if (!sent) {
        return NI_RESULT_PROXY_ERROR;
    }

    ni_l3_t verdict;
    ni_l3_init(&verdict);
    uint8_t buf[NI_EXEC_READ_CHUNK];
    bool peer_closed = false;
    bool settled = false;
    uint32_t total = 0;

    for (int i = 0; i < NI_EXEC_READS_MAX && !settled; i++) {
        const int r = ni_tls_read(t, buf, sizeof(buf));
        if (r == 0) {
            peer_closed = true;
            break;
        }
        if (r < 0) {
            /* Read failure: either the peer dropped us or the budget ran
             * out. The verdict decides which it was for the node. */
            peer_closed = true;
            break;
        }
        total += (uint32_t)r;
        settled = ni_l3_feed(&verdict, buf, (size_t)r);
    }

    if (total > 0xFFFFu) {
        total = 0xFFFFu;
    }
    out->l3_bytes = (uint16_t)total;
    if (verdict.status > 0 && verdict.status < 600) {
        out->http_status = (uint8_t)(verdict.status / 100);
    }
    out->reach = settled || ni_l3_is_valid(&verdict, peer_closed) ? NI_REACH_PROXY
                                                                  : NI_REACH_AUTH;
    return ni_l3_verdict(&verdict, peer_closed, !settled && !peer_closed);
}

/* ------------------------------------------------------------------------- */
/* Protocol ladders                                                          */
/* ------------------------------------------------------------------------- */

/* Read the VLESS reply header: version(1) + addon_len(1) + addon bytes.
 *
 * The header is the first thing a VLESS server sends on a fresh stream, before
 * any tunnelled bytes, and it is exactly what ni_vless_response_need() sizes.
 * On a WS node the server's WS frames wrap these bytes, so the header can only
 * be read after a frame is unwrapped; `frame_skip` asks for that.
 *
 * Returns false when the peer did not speak VLESS (bad version) or the read
 * failed. The caller treats that as PROTOCOL_ERROR: a node that accepts the
 * request header but does not answer like a VLESS server is not usable. */
static bool vless_read_reply_header(ni_tls_t *t, bool frame_skip)
{
    if (frame_skip && !ws_read_frame_header(t)) {
        /* No frame yet: the server may forward the probe and answer inside a
         * single frame that our L3 reader can still parse once it is unwrapped
         * — but without the header we cannot separate header from payload, so
         * this is a protocol failure, not a silent pass. */
        return false;
    }
    uint8_t hdr[2];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        const int r = ni_tls_read(t, hdr + got, sizeof(hdr) - got);
        if (r <= 0) {
            return false;
        }
        got += (size_t)r;
    }
    const size_t need = ni_vless_response_need(hdr, got);
    if (need == 0) {
        return false; /* not a VLESS server */
    }
    if (need > sizeof(hdr)) {
        /* addon bytes follow: drain them, bounded (addon_len is one byte). */
        uint8_t addon[255];
        const size_t addon_len = need - got;
        size_t drained = 0;
        while (drained < addon_len) {
            const int a = ni_tls_read(t, addon, addon_len - drained);
            if (a <= 0) {
                return false;
            }
            drained += (size_t)a;
        }
    }
    return true;
}

static ni_result_t check_vless(const ni_node_t *n, ni_tls_t *t, bool ws,
                               ni_exec_out_t *out, const char **why)
{
    uint8_t hdr[NI_VLESS_HEADER_MAX];
    ni_l3_target_t target;
    if (!ni_l3_default_target(&target)) {
        *why = "l3 target";
        return NI_RESULT_TOO_MANY;
    }
    size_t hdr_len = 0;
    if (!ni_vless_build_header(n->credential, target.host, 80, hdr, sizeof(hdr),
                               &hdr_len)) {
        *why = "vless header";
        return NI_RESULT_CONFIG_ERROR;
    }
    if (hdr_len > 125u) {
        /* Would need an extended WS frame; a target host never gets here. */
        if (ws) {
            *why = "vless frame";
            return NI_RESULT_UNSUPPORTED;
        }
    }

    if (ws) {
        if (!ws_send(t, hdr, hdr_len)) {
            *why = "ws send";
            return NI_RESULT_PROXY_ERROR;
        }
    } else if (ni_tls_write_all(t, hdr, hdr_len) != (int)hdr_len) {
        *why = "vless send";
        return NI_RESULT_PROXY_ERROR;
    }

    out->reach = NI_REACH_AUTH;
    /* The reply header is the first thing a VLESS server sends, before any
     * tunnelled byte. On a WS node those bytes arrive inside a server frame,
     * so the frame header is consumed first and the header is read after it. */
    if (!vless_read_reply_header(t, ws)) {
        *why = "vless reply";
        return NI_RESULT_PROTOCOL_ERROR;
    }
    return l3_run(t, false, NULL, out);
}

static ni_result_t check_trojan(const ni_node_t *n, ni_tls_t *t, bool ws,
                                ni_exec_out_t *out, const char **why)
{
    ni_l3_target_t target;
    if (!ni_l3_default_target(&target)) {
        *why = "l3 target";
        return NI_RESULT_TOO_MANY;
    }
    uint8_t hdr[NI_TROJAN_HEADER_MAX];
    size_t hdr_len = 0;
    if (!ni_trojan_build_header(n->credential, target.host, 80, hdr, sizeof(hdr),
                                &hdr_len)) {
        *why = "trojan header";
        return NI_RESULT_CONFIG_ERROR;
    }
    /* The Trojan request header is the first tunnel payload, so on a WS node it
     * travels inside a masked binary frame like any other tunnelled byte. */
    if (ws) {
        if (hdr_len > 125u) {
            *why = "trojan frame";
            return NI_RESULT_UNSUPPORTED;
        }
        if (!ws_send(t, hdr, hdr_len)) {
            *why = "ws send";
            return NI_RESULT_PROXY_ERROR;
        }
    } else if (ni_tls_write_all(t, hdr, hdr_len) != (int)hdr_len) {
        *why = "trojan send";
        return NI_RESULT_PROXY_ERROR;
    }
    /* Trojan servers do not acknowledge the request header; a wrong password
     * shows up as a closed connection during the L3 exchange. */
    out->reach = NI_REACH_AUTH;
    const ni_result_t r = l3_run(t, ws, NULL, out);
    if (r == NI_RESULT_PROXY_ERROR || r == NI_RESULT_TIMEOUT) {
        /* Trojan's only failure signal is the connection closing. That is the
         * documented "auth failed or tunnel refused" shape, and it is a node
         * fault either way, so it is reported as AUTH_FAILED when no HTTP
         * byte ever arrived. */
        if (out->http_status == 0) {
            *why = "trojan close";
            return NI_RESULT_AUTH_FAILED;
        }
    }
    return r;
}

/* ------------------------------------------------------------------------- */

bool ni_exec_supported(const ni_node_t *n)
{
    if (n == NULL) {
        return false;
    }
    switch (n->protocol) {
    case NI_PROTO_VLESS:
        /* TCP and WS, each with or without TLS. REALITY/flow/gRPC are already
         * UNSUPPORTED at parse time, so the security field is TLS or NONE. */
        if (n->security == NI_SECURITY_REALITY) {
            return false;
        }
        return n->transport == NI_TRANSPORT_NONE || n->transport == NI_TRANSPORT_WS;
    case NI_PROTO_TROJAN:
        if (n->security == NI_SECURITY_REALITY) {
            return false;
        }
        return n->transport == NI_TRANSPORT_NONE || n->transport == NI_TRANSPORT_WS;
    default:
        return false;
    }
}

static void fill_base(ni_exec_out_t *out)
{
    memset(out, 0, sizeof(*out));
    out->result = NI_RESULT_UNSUPPORTED;
    out->reach = NI_REACH_NONE;
    copy_str(out->checker_version, sizeof(out->checker_version), "none/0");
    copy_str(out->reason, sizeof(out->reason), "unsupported");
}

void ni_exec_check(const ni_node_t *node, bool online, uint32_t timeout_ms,
                   ni_exec_out_t *out)
{
    if (out == NULL) {
        return;
    }
    fill_base(out);
    if (node == NULL) {
        out->result = NI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "no node");
        return;
    }
    if (node->status != NI_NODE_OK) {
        out->result = (node->status == NI_NODE_UNSUPPORTED) ? NI_RESULT_UNSUPPORTED
                                                            : NI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason),
                 node->reason[0] != '\0' ? node->reason : "parse");
        return;
    }
    copy_str(out->checker_version, sizeof(out->checker_version),
             node->protocol == NI_PROTO_VLESS ? "vless/1"
                                              : node->protocol == NI_PROTO_TROJAN ? "trojan/1"
                                                                                  : "none/0");
    if (!ni_exec_supported(node)) {
        out->result = NI_RESULT_UNSUPPORTED;
        copy_str(out->reason, sizeof(out->reason), "mode");
        return;
    }
    if (!online) {
        /* The device has no network: this says nothing about the node. */
        out->result = NI_RESULT_DEVICE_OFFLINE;
        copy_str(out->reason, sizeof(out->reason), "device offline");
        return;
    }

    const bool want_tls = node->security == NI_SECURITY_TLS;
    const bool want_ws = node->transport == NI_TRANSPORT_WS;
    const uint32_t started = now_ms();
    const char *sni = node->sni[0] != '\0' ? node->sni
                                           : (want_ws && node->ws_host[0] != '\0' ? node->ws_host
                                                                                 : node->server);
    const char *err = NULL;

    ni_tls_t *t = ni_tls_open(node->server, node->port, sni, false, timeout_ms, &err);
    if (t == NULL) {
        out->result = result_from_tls_err(err);
        copy_str(out->reason, sizeof(out->reason), err != NULL ? err : "connect");
        out->latency_ms = now_ms() - started;
        return;
    }
    out->tls = want_tls;
    if (want_tls) {
        out->tls_verify = (uint8_t)t->verify_state;
        out->reach = NI_REACH_TLS;
    } else {
        out->tls_verify = (uint8_t)NI_TLS_VERIFY_SKIPPED;
        out->reach = NI_REACH_TCP;
    }

    const char *why = "ok";
    ni_result_t r;
    if (want_ws) {
        char ws_resp[NI_EXEC_HDR_MAX];
        if (!ws_upgrade(t, node, ws_resp, sizeof(ws_resp))) {
            out->result = NI_RESULT_PROTOCOL_ERROR;
            copy_str(out->reason, sizeof(out->reason), "ws upgrade");
            out->latency_ms = now_ms() - started;
            ni_tls_close(t);
            return;
        }
    }
    if (node->protocol == NI_PROTO_VLESS) {
        r = check_vless(node, t, want_ws, out, &why);
    } else if (node->protocol == NI_PROTO_TROJAN) {
        r = check_trojan(node, t, want_ws, out, &why);
    } else {
        r = NI_RESULT_UNSUPPORTED;
        why = "protocol";
    }

    out->result = r;
    copy_str(out->reason, sizeof(out->reason), why);
    out->latency_ms = now_ms() - started;
    if (r != NI_RESULT_OK && out->reach > NI_REACH_AUTH) {
        /* A failed L3 did not prove forwarding: report the level reached. */
        out->reach = NI_REACH_AUTH;
    }
    if (r == NI_RESULT_OK) {
        out->reach = NI_REACH_PROXY;
    }
    ni_tls_close(t);

    char masked[16];
    ni_mask_secret(node->credential, masked, sizeof(masked));
    ESP_LOGD(TAG, "%s %s:%u -> %s (%s, %u ms, reach %s)", ni_protocol_name(node->protocol),
             node->server, (unsigned)node->port, ni_result_name(r), out->reason,
             (unsigned)out->latency_ms, ni_check_reach_name(out->reach));
}

bool ni_exec_check_uri(const char *uri, size_t uri_len, bool online,
                       uint32_t timeout_ms, ni_exec_out_t *out)
{
    if (out == NULL) {
        return false;
    }
    ni_node_t node;
    if (uri == NULL || uri_len == 0 ||
        ni_node_parse_line(uri, uri_len, &node) != NI_NODE_OK) {
        fill_base(out);
        out->result = NI_RESULT_CONFIG_ERROR;
        copy_str(out->reason, sizeof(out->reason), "uri");
        return false;
    }
    ni_exec_check(&node, online, timeout_ms, out);
    return true;
}
