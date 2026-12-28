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
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "ni_tls.h"
#include "nodeinsp/l3.h"
#include "nodeinsp/ss.h"
#include "nodeinsp/trojan.h"
#include "nodeinsp/vless.h"
#include "nodeinsp/vmess.h"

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
    if (strcmp(err, "tls_verify") == 0) {
        /* The peer completed a TLS handshake but its chain is not trusted:
         * the node is alive and carries TLS, so this is not a handshake error. */
        return NI_RESULT_TLS_UNTRUSTED;
    }
    if (strcmp(err, "tls_handshake") == 0 || strcmp(err, "tls_config") == 0) {
        return NI_RESULT_TLS_ERROR;
    }
    return NI_RESULT_CONNECT_ERROR;
}

/* ------------------------------------------------------------------------- */
/* WebSocket (only what VLESS needs: one upgrade, then one masked frame)      */
/* ------------------------------------------------------------------------- */

/* Server-frame unwrapping state. Declared before ws_upgrade, which needs it to
 * hand out bytes the 101 handshake read swallowed past the header terminator;
 * the reader below uses the same struct. `pending` holds those bytes: they are
 * tunnel stream data and must be handed out before the transport is touched
 * again, or the frame sync is lost. */
#define NI_WS_PENDING_MAX 128u
typedef struct {
    uint32_t frame_left; /* payload bytes remaining in the current frame */
    bool need_hdr;       /* next read must consume a frame header */
    uint8_t pending[NI_WS_PENDING_MAX];
    size_t pending_len;
} ws_rx_t;

static bool ws_upgrade(ni_tls_t *t, const ni_node_t *n, char *resp, size_t cap,
                       ws_rx_t *rx)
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
     * the accept value. Bytes after the header (the first frame and its
     * header) are kept in `rx`: they are tunnel stream data and must be handed
     * out before the transport is touched again, or the frame sync is lost. */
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
    if (rx != NULL) {
        const char *eoh = strstr(resp, "\r\n\r\n") + 4;
        const size_t tail = (size_t)(resp + used - eoh);
        if (tail > 0) {
            if (tail > NI_WS_PENDING_MAX) {
                return false; /* a first frame this small a reader does not want */
            }
            memcpy(rx->pending, eoh, tail);
            rx->pending_len = tail;
        }
    }
    return ni_vless_ws_accept_ok(resp, used, key);
}

/* One masked binary frame per <=125-byte slice; larger payloads are split
 * across frames (RFC 6455 allows any framing of a stream — the tunnel sees
 * the reassembled bytes). The server's reply frames are unwrapped by ws_rx_t
 * below. */
static bool ws_send(ni_tls_t *t, const uint8_t *payload, size_t len)
{
    uint8_t frame[2 + 4 + 125];
    size_t off = 0;
    while (off < len) {
        const size_t chunk = len - off > 125u ? 125u : len - off;
        uint8_t mask[4];
        esp_fill_random(mask, sizeof(mask));
        const size_t n = ni_vless_ws_frame(payload + off, chunk, mask, frame,
                                           sizeof(frame));
        if (n == 0) {
            return false;
        }
        if (ni_tls_write_all(t, frame, n) != (int)n) {
            return false;
        }
        off += chunk;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* ------------------------------------------------------------------------- */
/* Server-frame unwrapping (receive side)                                    */
/* ------------------------------------------------------------------------- */

/* Unwrapping the server's WS frames across reads. The tunnelled bytes (VLESS
 * reply, then the L3 HTTP response) arrive as the payload of binary frames;
 * frame boundaries have nothing to do with protocol boundaries, so the reader
 * keeps `frame_left` payload bytes pending and fetches a new frame header
 * whenever it hits zero. (The struct itself is declared above, next to
 * ws_upgrade, which also fills `pending`.) */
static void ws_rx_init(ws_rx_t *rx)
{
    rx->frame_left = 0;
    rx->need_hdr = true;
    rx->pending_len = 0;
}

/* Read exactly n tunnel-stream bytes: pending (bytes the 101-handshake read
 * swallowed past the header terminator) first, then the raw transport. All
 * frame-header and payload reads go through this so the frame sync survives a
 * handshake that swallowed the first frame's first bytes. */
static bool read_exact(ni_tls_t *t, ws_rx_t *rx, uint8_t *dst, size_t n)
{
    size_t got = 0;
    while (got < n) {
        size_t r = 0;
        if (rx != NULL && rx->pending_len > 0) {
            r = rx->pending_len < n - got ? rx->pending_len : n - got;
            memcpy(dst + got, rx->pending, r);
            memmove(rx->pending, rx->pending + r, rx->pending_len - r);
            rx->pending_len -= r;
        } else {
            const int b = ni_tls_read(t, dst + got, n - got);
            if (b <= 0) {
                return false;
            }
            r = (size_t)b;
        }
        got += r;
    }
    return true;
}

/* Unwrap server frame headers until a data frame is pending. Control frames
 * (close / ping / pong) carry no tunnel data: close ends the stream, ping and
 * pong are drained and skipped. Returns false on a read failure, a close
 * frame, or a frame no real WS server sends (masked server frame, absurd
 * length, endless control-frame run). */
static bool ws_rx_next_frame(ni_tls_t *t, ws_rx_t *rx)
{
    for (int frames = 0; frames < 16; frames++) {
        uint8_t h[2];
        if (!read_exact(t, rx, h, sizeof(h))) {
            return false;
        }
        /* The masked bit must be clear: a server frame is never masked, and a
         * masked one means we are not talking to a real WS endpoint. */
        if ((h[1] & 0x80u) != 0) {
            return false;
        }
        const uint8_t opcode = h[0] & 0x0Fu;
        uint64_t len = h[1] & 0x7Fu;
        if (len == 126u) {
            uint8_t e[2];
            if (!read_exact(t, rx, e, sizeof(e))) {
                return false;
            }
            len = ((uint64_t)e[0] << 8) | e[1];
        } else if (len == 127u) {
            uint8_t e[8];
            if (!read_exact(t, rx, e, sizeof(e))) {
                return false;
            }
            len = 0;
            for (int i = 0; i < 8; i++) {
                len = (len << 8) | e[i];
            }
            if (len > 0x00FFFFFFu) {
                return false; /* a 16 MB "frame": not a tunnel we want to read */
            }
        }
        if (opcode == 0x8u) {
            return false; /* close: the tunnel is over */
        }
        if (opcode == 0x9u || opcode == 0xAu) {
            /* ping / pong: no tunnel data, drain and keep reading headers. */
            uint8_t discard[64];
            while (len > 0) {
                const size_t take = len > sizeof(discard) ? sizeof(discard) : (size_t)len;
                if (!read_exact(t, rx, discard, take)) {
                    return false;
                }
                len -= take;
            }
            continue;
        }
        rx->frame_left = (uint32_t)len;
        rx->need_hdr = false;
        return true;
    }
    return false;
}

/* Read up to cap tunnelled bytes through the WS framing layer. Returns the
 * byte count (>0), 0 on orderly end (close frame or transport EOF with
 * nothing pending), -1 on a framing/read error. `rx` may be NULL for a
 * plain (non-WS) stream, which makes this the single read path for both. */
static int ws_read(ni_tls_t *t, ws_rx_t *rx, uint8_t *buf, size_t cap)
{
    if (rx == NULL) {
        return ni_tls_read(t, buf, cap);
    }
    size_t out = 0;
    /* Hand out swallowed post-handshake bytes before any new transport read:
     * they precede everything still in flight. */
    if (rx->pending_len > 0) {
        const size_t take = rx->pending_len < cap ? rx->pending_len : cap;
        memcpy(buf, rx->pending, take);
        memmove(rx->pending, rx->pending + take, rx->pending_len - take);
        rx->pending_len -= take;
        out = take;
        if (out == cap) {
            return (int)out;
        }
    }
    while (out < cap) {
        if (rx->need_hdr) {
            if (!ws_rx_next_frame(t, rx)) {
                return out > 0 ? (int)out : -1;
            }
            if (rx->frame_left == 0) {
                /* Zero-length data frame: nothing to hand out, keep going. */
                rx->need_hdr = true;
            }
            continue;
        }
        const size_t want = cap - out > rx->frame_left ? rx->frame_left
                                                       : cap - out;
        const int r = ni_tls_read(t, buf + out, want);
        if (r == 0) {
            return out > 0 ? (int)out : 0;
        }
        if (r < 0) {
            return out > 0 ? (int)out : -1;
        }
        out += (size_t)r;
        rx->frame_left -= (size_t)r;
        if (rx->frame_left == 0) {
            rx->need_hdr = true;
        }
    }
    return (int)out;
}

/* Read exactly n tunnelled bytes through the framing layer. */
static bool ws_read_exact(ni_tls_t *t, ws_rx_t *rx, uint8_t *dst, size_t n)
{
    size_t got = 0;
    while (got < n) {
        const int r = rx != NULL ? ws_read(t, rx, dst + got, n - got)
                                 : ni_tls_read(t, dst + got, n - got);
        if (r <= 0) {
            return false;
        }
        got += (size_t)r;
    }
    return true;
}

/* L3: drive the probe through the tunnel and let ni_l3_t judge              */
/* ------------------------------------------------------------------------- */

static ni_result_t l3_run(ni_tls_t *t, ws_rx_t *rx, const char *req_id,
                          ni_exec_out_t *out)
{
    uint8_t req[NI_L3_REQ_MAX];
    const size_t req_len = ni_l3_build_request(req_id, req, sizeof(req));
    if (req_len == 0) {
        return NI_RESULT_TOO_MANY;
    }
    const bool sent = rx != NULL
                          ? ws_send(t, req, req_len)
                          : ni_tls_write_all(t, req, req_len) == (int)req_len;
    if (!sent) {
        return NI_RESULT_PROXY_ERROR;
    }
    /* TTFB is measured from the moment the request is on the wire: DNS, TCP,
     * TLS and the WS upgrade are already done, so this is the tunnel's own
     * round trip and the number a user means by "node latency". */
    const uint32_t sent_ms = now_ms();

    ni_l3_t verdict;
    ni_l3_init(&verdict);
    uint8_t buf[NI_EXEC_READ_CHUNK];
    bool peer_closed = false;
    bool settled = false;
    bool first_byte = false;
    uint32_t total = 0;

    for (int i = 0; i < NI_EXEC_READS_MAX && !settled; i++) {
        const int r = ws_read(t, rx, buf, sizeof(buf));
        if (r <= 0) {
            /* 0: orderly end of stream; < 0: read or WS framing failure.
             * Either way the peer is gone as far as this check is concerned. */
            peer_closed = true;
            break;
        }
        if (!first_byte) {
            first_byte = true;
            out->ttfb_ms = now_ms() - sent_ms;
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
static bool vless_read_reply_header(ni_tls_t *t, ws_rx_t *rx)
{
    if (rx != NULL && !ws_rx_next_frame(t, rx)) {
        /* No frame yet: the server may forward the probe and answer inside a
         * single frame that our L3 reader can still parse once it is unwrapped
         * — but without the header we cannot separate header from payload, so
         * this is a protocol failure, not a silent pass. */
        return false;
    }
    uint8_t hdr[2];
    if (!ws_read_exact(t, rx, hdr, sizeof(hdr))) {
        return false;
    }
    const size_t need = ni_vless_response_need(hdr, sizeof(hdr));
    if (need == 0) {
        return false; /* not a VLESS server */
    }
    if (need > sizeof(hdr)) {
        /* addon bytes follow: drain them, bounded (addon_len is one byte). */
        uint8_t addon[255];
        const size_t addon_len = need - sizeof(hdr);
        return ws_read_exact(t, rx, addon, addon_len);
    }
    return true;
}

static ni_result_t check_vless(const ni_node_t *n, ni_tls_t *t, ws_rx_t *wsrx,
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
    if (wsrx != NULL) {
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
     * tunnelled byte. On a WS node those bytes arrive inside a server frame
     * (or in the bytes the handshake read already swallowed), so the unwrap
     * state carried in `wsrx` — shared with the L3 exchange below — decides
     * where the header starts. */
    if (!vless_read_reply_header(t, wsrx)) {
        *why = "vless reply";
        return NI_RESULT_PROTOCOL_ERROR;
    }
    return l3_run(t, wsrx, NULL, out);
}

static ni_result_t check_trojan(const ni_node_t *n, ni_tls_t *t,
                                ws_rx_t *wsrx, ni_exec_out_t *out,
                                const char **why)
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
    if (wsrx != NULL) {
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
    /* WS frames wrap the whole L3 exchange (request and response); the unwrap
     * state in `wsrx` spans the send above and the read below. */
    const ni_result_t r = l3_run(t, wsrx, NULL, out);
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
/* VMess AEAD                                                                */
/* ------------------------------------------------------------------------- */

/* Read the VMess response header: response_v(1) + option(1) + command(1) +
 * command_len(1) + command body. A server that did not accept the request
 * (wrong UUID, alterId mismatch, rejected request) closes instead of replying,
 * so a short read here is reported as an auth failure rather than a timeout. */
static bool vmess_read_response(ni_tls_t *t, ws_rx_t *wsrx,
                                const ni_vmess_conn_t *conn,
                                ni_vmess_stream_t *stream, const char **why)
{
    uint8_t hdr[NI_VMESS_RESP_HDR_MIN + 255u];
    size_t got = 0;
    while (got < NI_VMESS_RESP_HDR_MIN) {
        const int r = ws_read(t, wsrx, hdr + got, NI_VMESS_RESP_HDR_MIN - got);
        if (r <= 0) {
            *why = "vmess reply";
            return false;
        }
        got += (size_t)r;
    }
    const int need = ni_vmess_response_need(hdr, got);
    if (need < 0) {
        *why = "vmess version";
        return false;
    }
    const size_t total = NI_VMESS_RESP_HDR_MIN + (size_t)hdr[3];
    while (got < total && got < sizeof(hdr)) {
        const int r = ws_read(t, wsrx, hdr + got, total - got);
        if (r <= 0) {
            *why = "vmess reply";
            return false;
        }
        got += (size_t)r;
    }
    if (!ni_vmess_open_response(hdr, got, conn, stream)) {
        *why = "vmess reply";
        return false;
    }
    return true;
}

/* One tunnelled chunk, read and opened. `frame` must hold NI_VMESS_OVERHEAD +
 * NI_VMESS_CHUNK_MAX bytes; the caller owns it so nothing here is large on the
 * stack of the check task. `wsrx` is NULL on a plain stream and carries the
 * frame-unwrap state on a WS node: VMess bytes are tunnelled data like any
 * other, so they must be reassembled before the AEAD frame is parsed. */
static int vmess_read_chunk(ni_tls_t *t, ws_rx_t *wsrx, const ni_vmess_stream_t *s,
                            uint16_t counter, uint8_t *frame, size_t frame_cap,
                            uint8_t *plain, size_t plain_cap)
{
    size_t got = 0;
    while (got < NI_VMESS_OVERHEAD) {
        const int r = ws_read(t, wsrx, frame + got, NI_VMESS_OVERHEAD - got);
        if (r <= 0) {
            return r == 0 ? 0 : -1;
        }
        got += (size_t)r;
    }
    const size_t len = ((size_t)frame[0] << 8) | frame[1];
    if (len + NI_VMESS_OVERHEAD > frame_cap) {
        return -1; /* not a frame this device produced or understands */
    }
    while (got < len + NI_VMESS_OVERHEAD) {
        const int r = ws_read(t, wsrx, frame + got, len + NI_VMESS_OVERHEAD - got);
        if (r <= 0) {
            return r == 0 ? 0 : -1;
        }
        got += (size_t)r;
    }
    return ni_vmess_open_stream_chunk(s, counter, frame, got, plain, plain_cap);
}

/* The AES-128-GCM tables this module needs are ~1 KB of constants plus a 16-B
 * buffer for the whole frame; allocating them keeps the check task's stack the
 * same size it was before VMess existed. */
static ni_result_t check_vmess(const ni_node_t *n, ni_tls_t *t, ws_rx_t *wsrx,
                               ni_exec_out_t *out, const char **why)
{
    ni_l3_target_t target;
    if (!ni_l3_default_target(&target)) {
        *why = "l3 target";
        return NI_RESULT_TOO_MANY;
    }

    uint8_t *frame = malloc(NI_VMESS_OPEN_MAX);
    uint8_t *chunk = malloc(NI_VMESS_OVERHEAD + NI_VMESS_CHUNK_MAX);
    uint8_t *plain = malloc(NI_VMESS_CHUNK_MAX);
    uint8_t *req = malloc(NI_L3_REQ_MAX);
    if (frame == NULL || chunk == NULL || plain == NULL || req == NULL) {
        free(frame);
        free(chunk);
        free(plain);
        free(req);
        *why = "vmess oom";
        return NI_RESULT_TOO_MANY;
    }

    ni_result_t res = NI_RESULT_PROTOCOL_ERROR;
    uint8_t rnd[16];
    esp_fill_random(rnd, sizeof(rnd));

    ni_vmess_req_t vr;
    memset(&vr, 0, sizeof(vr));
    vr.uuid = n->credential;
    vr.host = target.host;
    vr.port = 80;
    /* "auto" is what nearly every node asks for; it means AES-128-GCM for the
     * request payload, which is the only encrypted mode this device speaks. */
    vr.security = (n->vmess_cipher == 3) ? NI_VMESS_SEC_NONE : NI_VMESS_SEC_AES128GCM;
    vr.seq = (uint32_t)(now_ms() & 0x7FFFFFFFu) + 1u;

    ni_vmess_conn_t conn;
    size_t frame_len = 0;
    const int64_t now_s = (int64_t)(now_ms() / 1000u);
    if (!ni_vmess_build_request(&vr, now_s, rnd, frame, NI_VMESS_OPEN_MAX, &frame_len,
                                &conn)) {
        *why = "vmess header";
        res = NI_RESULT_CONFIG_ERROR;
        goto done;
    }
    if (wsrx != NULL) {
        if (!ws_send(t, frame, frame_len)) {
            *why = "vmess send";
            res = NI_RESULT_PROXY_ERROR;
            goto done;
        }
    } else if (ni_tls_write_all(t, frame, frame_len) != (int)frame_len) {
        *why = "vmess send";
        res = NI_RESULT_PROXY_ERROR;
        goto done;
    }
    out->reach = NI_REACH_AUTH;

    ni_vmess_stream_t stream;
    if (!vmess_read_response(t, wsrx, &conn, &stream, why)) {
        /* No response header at all is the documented shape of "the server did
         * not accept this UUID", which is a node problem, not a network one. */
        res = NI_RESULT_AUTH_FAILED;
        goto done;
    }

    const size_t req_len = ni_l3_build_request(NULL, req, NI_L3_REQ_MAX);
    if (req_len == 0) {
        *why = "l3 request";
        res = NI_RESULT_TOO_MANY;
        goto done;
    }
    const size_t sealed = ni_vmess_seal_stream_chunk(&stream, 0, req, req_len, chunk,
                                                     NI_VMESS_OVERHEAD + NI_VMESS_CHUNK_MAX);
    if (sealed == 0) {
        *why = "vmess seal";
        res = NI_RESULT_TOO_MANY;
        goto done;
    }
    if (wsrx != NULL) {
        if (!ws_send(t, chunk, sealed)) {
            *why = "vmess send";
            res = NI_RESULT_PROXY_ERROR;
            goto done;
        }
    } else if (ni_tls_write_all(t, chunk, sealed) != (int)sealed) {
        *why = "vmess send";
        res = NI_RESULT_PROXY_ERROR;
        goto done;
    }
    ni_l3_t verdict;
    ni_l3_init(&verdict);
    bool settled = false;
    bool peer_closed = false;
    bool first_byte = false;
    uint32_t total = 0;
    uint16_t counter = 0;
    const uint32_t probe_sent_ms = now_ms();
    for (int i = 0; i < NI_EXEC_READS_MAX && !settled; i++) {
        const int got = vmess_read_chunk(t, wsrx, &stream, counter, chunk,
                                         NI_VMESS_OVERHEAD + NI_VMESS_CHUNK_MAX, plain,
                                         NI_VMESS_CHUNK_MAX);
        if (got <= 0) {
            if (got == 0) {
                peer_closed = true;
            }
            break;
        }
        if (!first_byte) {
            /* Same latency definition as the other protocols: the tunnel's own
             * round trip, measured once the probe is on the wire. */
            first_byte = true;
            out->ttfb_ms = now_ms() - probe_sent_ms;
        }
        counter++;
        total += (uint32_t)got;
        if (ni_l3_feed(&verdict, plain, (size_t)got)) {
            settled = true;
        }
    }

    out->l3_bytes = total > 0xFFFFu ? 0xFFFFu : (uint16_t)total;
    if (verdict.status > 0 && verdict.status < 600) {
        out->http_status = (uint8_t)(verdict.status / 100);
    }
    out->reach = (settled || ni_l3_is_valid(&verdict, peer_closed)) ? NI_REACH_PROXY
                                                                    : NI_REACH_AUTH;
    res = ni_l3_verdict(&verdict, peer_closed, !settled && !peer_closed);
    *why = res == NI_RESULT_OK ? "ok" : "vmess l3";

done:
    free(frame);
    free(chunk);
    free(plain);
    free(req);
    return res;
}

/* ------------------------------------------------------------------------- */
/* Shadowsocks AEAD                                                          */
/* ------------------------------------------------------------------------- */

/* Largest opening frame we can produce: salt + 2022 fixed-header chunk +
 * address/payload chunk (the address block plus the L3 request). */
#define NI_EXEC_SS_OPEN_MAX                                                    \
    (NI_SS_SALT_MAX + (2u + 2u * NI_SS_TAG_LEN + NI_SS_FIXED_MAX) +            \
     (2u + 2u * NI_SS_TAG_LEN + NI_SS_ADDR_MAX + NI_L3_REQ_MAX))

/* Shadowsocks has no handshake: the first bytes on a fresh stream are the
 * client salt plus the AEAD-framed request. Everything the server says back is
 * salt + AEAD chunks, so the reply is unwrapped here and fed to the same L3
 * verdict the other protocols use.
 *
 * Failure shapes:
 *   connection closes before the server salt -> AUTH_FAILED (wrong PSK shape,
 *     or the peer is not a Shadowsocks server: both are the node's problem)
 *   salt arrives but a chunk tag does not verify -> PROTOCOL_ERROR (a peer
 *     speaking something else, or a PSK mismatch caught mid-stream)
 */
static ni_result_t check_ss(const ni_node_t *n, ni_tls_t *t, ws_rx_t *wsrx,
                            ni_exec_out_t *out, const char **why)
{
    const ni_ss_method_t method = ni_ss_method_from_name(n->ss_method, strlen(n->ss_method));
    if (!ni_ss_method_supported(method)) {
        *why = "ss method";
        return NI_RESULT_UNSUPPORTED;
    }
    const size_t method_key_len = ni_ss_method_key_len(method);

    ni_l3_target_t target;
    if (!ni_l3_default_target(&target)) {
        *why = "l3 target";
        return NI_RESULT_TOO_MANY;
    }

    /* The chunk buffers are ~16 KB each and the check task's stack is only
     * 6 KiB: they live on the heap (as in check_vmess), never as stack frames. */
    uint8_t *open = malloc(NI_EXEC_SS_OPEN_MAX);
    uint8_t *frame = malloc(NI_SS_CHUNK_RAW_MAX);
    uint8_t *plain = malloc(NI_SS_CHUNK_MAX);
    uint8_t *req = malloc(NI_L3_REQ_MAX);
    if (open == NULL || frame == NULL || plain == NULL || req == NULL) {
        free(open);
        free(frame);
        free(plain);
        free(req);
        *why = "ss oom";
        return NI_RESULT_TOO_MANY;
    }
    ni_result_t res = NI_RESULT_PROTOCOL_ERROR;
    uint8_t key[NI_SS_KEY_MAX];
    uint8_t rnd[NI_SS_KEY_MAX];
    uint8_t salt[NI_SS_SALT_MAX];
    ni_ss_dir_t down;
    uint32_t held = 0;
    uint32_t total = 0;
    ni_l3_t verdict;
    ni_l3_init(&verdict);

    const size_t req_len = ni_l3_build_request(NULL, req, (size_t)NI_L3_REQ_MAX);
    if (req_len == 0) {
        *why = "l3 request";
        res = NI_RESULT_TOO_MANY;
        goto done;
    }
    size_t key_len = 0;
    if (!ni_ss_key_from_credential(method, n->credential, strlen(n->credential), key,
                                   &key_len)) {
        *why = "ss key";
        res = NI_RESULT_CONFIG_ERROR;
        goto done;
    }
    esp_fill_random(rnd, method_key_len);
    size_t open_len = 0;
    const uint64_t now_s = (uint64_t)(esp_timer_get_time() / 1000000);
    const bool built = ni_ss_build_open(method, key, key_len, target.host, 80, req,
                                        req_len, rnd, now_s, open,
                                        NI_EXEC_SS_OPEN_MAX, &open_len);
    memset(rnd, 0, sizeof(rnd));
    if (!built) {
        *why = "ss header";
        res = NI_RESULT_CONFIG_ERROR;
        goto done;
    }
    if (wsrx != NULL) {
        if (!ws_send(t, open, open_len)) {
            *why = "ws send";
            res = NI_RESULT_PROXY_ERROR;
            goto done;
        }
    } else if (ni_tls_write_all(t, open, open_len) != (int)open_len) {
        *why = "ss send";
        res = NI_RESULT_PROXY_ERROR;
        goto done;
    }
    /* The request was accepted as far as we can tell: AEAD gave the server
     * everything it needs to authenticate us, so the tunnel is authenticated
     * once it answers with its own salt. */
    out->reach = NI_REACH_AUTH;
    const uint32_t sent_ms = now_ms();

    /* Server direction: its own salt, then chunks under HKDF(key, salt). The
     * PSK stays in scope until the direction is set up, then is wiped. */
    if (!ws_read_exact(t, wsrx, salt, key_len)) {
        *why = "ss close";
        res = NI_RESULT_AUTH_FAILED;
        goto done;
    }
    if (!ni_ss_dir_init(&down, method, key, key_len, salt, key_len)) {
        *why = "ss subkey";
        res = NI_RESULT_PROTOCOL_ERROR;
        goto done;
    }

    bool settled = false;
    bool peer_closed = false;
    bool first_byte = false;
    for (int i = 0; i < NI_EXEC_READS_MAX && !settled; i++) {
        if (held == NI_SS_CHUNK_RAW_MAX) {
            /* A chunk longer than the largest legal one: the stream is not
             * Shadowsocks, or it is corrupt. */
            *why = "ss overflow";
            res = NI_RESULT_PROTOCOL_ERROR;
            goto done;
        }
        const size_t room = NI_SS_CHUNK_RAW_MAX - held;
        const int got = ws_read(t, wsrx, frame + held,
                                room > NI_EXEC_READ_CHUNK ? NI_EXEC_READ_CHUNK : room);
        if (got <= 0) {
            if (got == 0) {
                peer_closed = true;
            }
            break;
        }
        held += (uint32_t)got;
        /* Open every whole chunk the buffer holds. ni_ss_open() authenticates
         * the 2-byte length first (its own tag), so it can say "need more"
         * without touching the payload counter until the length verified. */
        for (;;) {
            const int opened = ni_ss_open(method, &down, frame, held, plain,
                                          NI_SS_CHUNK_MAX);
            if (opened < 0) {
                *why = "ss open";
                res = NI_RESULT_PROTOCOL_ERROR;
                goto done;
            }
            if (opened == 0) {
                break; /* not a whole chunk yet */
            }
            if (!first_byte) {
                first_byte = true;
                out->ttfb_ms = now_ms() - sent_ms;
            }
            total += (uint32_t)opened;
            const bool done = ni_l3_feed(&verdict, plain, (size_t)opened);
            /* Consume exactly the chunk that opened: len(2) + len tag(16) +
             * payload + payload tag(16). */
            const uint32_t used = 2u + NI_SS_TAG_LEN + (uint32_t)opened + NI_SS_TAG_LEN;
            if (used >= held) {
                held = 0;
            } else {
                memmove(frame, frame + used, held - used);
                held -= used;
            }
            if (done) {
                settled = true;
                break;
            }
        }
    }

    if (total > 0xFFFFu) {
        total = 0xFFFFu;
    }
    out->l3_bytes = (uint16_t)total;
    if (verdict.status > 0 && verdict.status < 600) {
        out->http_status = (uint8_t)(verdict.status / 100);
    }
    out->reach = (settled || ni_l3_is_valid(&verdict, peer_closed)) ? NI_REACH_PROXY
                                                                    : NI_REACH_AUTH;
    res = ni_l3_verdict(&verdict, peer_closed, !settled && !peer_closed);
    if (res == NI_RESULT_PROXY_ERROR || res == NI_RESULT_TIMEOUT) {
        /* Closed before any HTTP byte: the documented "rejected" shape. */
        if (out->http_status == 0) {
            *why = "ss close";
            res = NI_RESULT_AUTH_FAILED;
        }
    }

done:
    memset(key, 0, sizeof(key));
    free(open);
    free(frame);
    free(plain);
    free(req);
    return res;
}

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
    case NI_PROTO_VMESS:
        /* AEAD (alterId 0) over plain TCP, TLS, and either of those inside a
         * WS upgrade. alterId > 0 is not implemented in the framer, and
         * chacha20 has no implementation in a trimmed IDF build: both are
         * UNSUPPORTED, never INVALID. */
        if (n->security == NI_SECURITY_REALITY || n->alter_id != 0) {
            return false;
        }
        if (n->vmess_cipher == 2) { /* chacha20-poly1305 */
            return false;
        }
        return n->transport == NI_TRANSPORT_NONE || n->transport == NI_TRANSPORT_WS;
    case NI_PROTO_SS:
        /* The parser only yields OK for the AEAD methods ss.c speaks
         * (aes-128/256-gcm, 2022-blake3-aes-128/256-gcm) over plain TCP;
         * everything else is already UNSUPPORTED at parse time. */
        return n->transport == NI_TRANSPORT_NONE &&
               ni_ss_method_supported(ni_ss_method_from_name(
                   n->ss_method, strlen(n->ss_method)));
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

/*
 * Close out the timing of one check.
 *
 * `latency_ms` is the number a user reads as "node latency": the tunnel's own
 * round trip, i.e. request written -> first reply byte. When no reply byte ever
 * arrived there is no tunnel RTT to report, so the whole attempt is the only
 * honest number left. `total_ms` always carries the whole L1..L3 span so a
 * diagnostic view can still see DNS+TCP+TLS+WS cost separately.
 */
static void settle_timing(ni_exec_out_t *out, uint32_t started_ms)
{
    const uint32_t total = now_ms() - started_ms;
    out->total_ms = total;
    out->latency_ms = out->ttfb_ms > 0 ? out->ttfb_ms : total;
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
             node->protocol == NI_PROTO_VLESS      ? "vless/1"
             : node->protocol == NI_PROTO_TROJAN   ? "trojan/1"
             : node->protocol == NI_PROTO_VMESS    ? "vmess/1"
             : node->protocol == NI_PROTO_SS       ? "ss/1"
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

    /* Chain verification is on for every TLS node the URI did not explicitly
     * mark as `allowInsecure`. A node whose chain does not check out is not
     * reported as dead: ni_tls_open() returns "tls_verify", which maps to
     * NI_RESULT_TLS_UNTRUSTED (handshake proven, chain untrusted). */
    const bool verify = want_tls && !node->allow_insecure;

    /* Plain (security=none) nodes carry the tunnel over raw TCP. Running a TLS
     * handshake against them would fail with "tls_handshake" on a perfectly
     * usable node, so the session is opened without a TLS layer and the
     * protocol framing above is identical (ni_tls_read/write branch on it). */
    ni_tls_t *t = want_tls
                      ? ni_tls_open(node->server, node->port, sni, verify,
                                    timeout_ms, &err)
                      : ni_tls_open_plain(node->server, node->port, timeout_ms,
                                          &err);
    if (t == NULL) {
        out->result = result_from_tls_err(err);
        copy_str(out->reason, sizeof(out->reason), err != NULL ? err : "connect");
        settle_timing(out, started);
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
    /* One WS unwrap state for the whole exchange: the handshake may swallow
     * the first frame's bytes (kept in `pending`), and the same frame stream
     * then continues through the reply header and the L3 response. */
    ws_rx_t wsrx_storage;
    ws_rx_init(&wsrx_storage);
    ws_rx_t *wsrx = NULL;
    if (want_ws) {
        char ws_resp[NI_EXEC_HDR_MAX];
        if (!ws_upgrade(t, node, ws_resp, sizeof(ws_resp), &wsrx_storage)) {
            out->result = NI_RESULT_PROTOCOL_ERROR;
            copy_str(out->reason, sizeof(out->reason), "ws upgrade");
            settle_timing(out, started);
            ni_tls_close(t);
            return;
        }
        wsrx = &wsrx_storage;
    }
    if (node->protocol == NI_PROTO_VLESS) {
        r = check_vless(node, t, wsrx, out, &why);
    } else if (node->protocol == NI_PROTO_TROJAN) {
        r = check_trojan(node, t, wsrx, out, &why);
    } else if (node->protocol == NI_PROTO_VMESS) {
        r = check_vmess(node, t, wsrx, out, &why);
    } else if (node->protocol == NI_PROTO_SS) {
        r = check_ss(node, t, wsrx, out, &why);
    } else {
        r = NI_RESULT_UNSUPPORTED;
        why = "protocol";
    }

    out->result = r;
    copy_str(out->reason, sizeof(out->reason), why);
    settle_timing(out, started);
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
    ESP_LOGD(TAG, "%s %s:%u -> %s (%s, %u ms lat / %u ms total, reach %s)",
             ni_protocol_name(node->protocol), node->server, (unsigned)node->port,
             ni_result_name(r), out->reason, (unsigned)out->latency_ms,
             (unsigned)out->total_ms, ni_check_reach_name(out->reach));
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
