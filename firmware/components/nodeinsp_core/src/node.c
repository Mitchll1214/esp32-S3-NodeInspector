#include "nodeinsp/node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* helpers                                                                    */
/* ------------------------------------------------------------------------- */

/* Standard reflected CRC-32 (poly 0xEDB88320). A compile-time table instead
 * of a lazily built one: ni_crc32 is called from several tasks (fetch,
 * checker), and on the S3's two cores a first concurrent call would
 * be a data race on the shared table. */
static const uint32_t s_crc32_table[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du,
};

uint32_t ni_crc32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = s_crc32_table[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

int ni_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap)
{
    size_t written = 0;
    uint32_t acc = 0;
    int bits = 0;
    int pad = 0;
    for (size_t i = 0; i < in_len; i++) {
        const char c = in[i];
        int v;
        if (c >= 'A' && c <= 'Z') {
            v = c - 'A';
        } else if (c >= 'a' && c <= 'z') {
            v = c - 'a' + 26;
        } else if (c >= '0' && c <= '9') {
            v = c - '0' + 52;
        } else if (c == '+' || c == '-') {
            v = 62;
        } else if (c == '/' || c == '_') {
            v = 63;
        } else if (c == '=') {
            pad++;
            continue;
        } else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        } else {
            return -1;
        }
        if (pad > 0) {
            return -1; /* data after padding */
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (written >= out_cap) {
                return -1;
            }
            out[written++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    return (int)written;
}


static bool is_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool ni_uuid_valid(const char *s)
{
    if (s == NULL) {
        return false;
    }
    size_t n = strlen(s);
    if (n != 36) {
        return false;
    }
    for (size_t i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') {
                return false;
            }
        } else if (!is_hex(s[i])) {
            return false;
        }
    }
    return true;
}

static void set_str(char *dst, size_t cap, const char *src, size_t len)
{
    size_t n = len < cap - 1 ? len : cap - 1;
    if (src == NULL) {
        n = 0;
    }
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static void set_reason(ni_node_t *n, const char *why)
{
    set_str(n->reason, sizeof(n->reason), why, strlen(why));
}

static bool ieq_n(const char *a, size_t alen, const char *b)
{
    const size_t blen = strlen(b);
    if (alen != blen) {
        return false;
    }
    for (size_t i = 0; i < alen; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* names                                                                      */
/* ------------------------------------------------------------------------- */

const char *ni_protocol_name(ni_protocol_t p)
{
    switch (p) {
    case NI_PROTO_HTTP: return "http";
    case NI_PROTO_HTTPS: return "https";
    case NI_PROTO_SOCKS4: return "socks4";
    case NI_PROTO_SOCKS4A: return "socks4a";
    case NI_PROTO_SOCKS5: return "socks5";
    case NI_PROTO_OTHER: return "other";
    default: return "unknown";
    }
}

const char *ni_transport_name(ni_transport_t t)
{
    switch (t) {
    case NI_TRANSPORT_WS: return "ws";
    case NI_TRANSPORT_GRPC: return "grpc";
    case NI_TRANSPORT_XHTTP: return "xhttp";
    case NI_TRANSPORT_KCP: return "kcp";
    case NI_TRANSPORT_HTTP_UPGRADE: return "httpupgrade";
    case NI_TRANSPORT_QUIC: return "quic";
    case NI_TRANSPORT_NONE: return "tcp";
    case NI_TRANSPORT_UNKNOWN:
    default: return "unknown";
    }
}

const char *ni_security_name(ni_security_t s)
{
    switch (s) {
    case NI_SECURITY_TLS: return "tls";
    case NI_SECURITY_REALITY: return "reality";
    case NI_SECURITY_NONE: return "none";
    case NI_SECURITY_UNKNOWN:
    default: return "unknown";
    }
}

const char *ni_node_status_name(ni_node_status_t s)
{
    switch (s) {
    case NI_NODE_OK: return "OK";
    case NI_NODE_UNSUPPORTED: return "UNSUPPORTED";
    case NI_NODE_CONFIG_ERROR: return "CONFIG_ERROR";
    case NI_NODE_NOT_TARGET: return "NOT_TARGET";
    case NI_NODE_UNKNOWN_SCHEME: return "UNKNOWN_SCHEME";
    case NI_NODE_DUPLICATE: return "DUPLICATE";
    default: return "?";
    }
}

void ni_mask_secret(const char *secret, char *out, size_t cap)
{
    if (cap == 0) {
        return;
    }
    out[0] = '\0';
    if (secret == NULL || secret[0] == '\0') {
        return;
    }
    /* How many leading chars of the secret to show (bounded by its length:
     * a 2-char secret must not be read past its NUL). */
    const size_t slen = strlen(secret);
    size_t keep = 4;
    if (keep > slen) {
        keep = slen;
    }
    /* Total output length including the mask, capped to 12 and to the buffer.
     * The `cap == 1` case is handled by the early return below, so the
     * subtraction can never underflow. */
    if (cap == 1) {
        return; /* room for the NUL only: print nothing rather than wrap */
    }
    size_t total = keep + 1 < cap ? keep + 1 : cap - 1;
    if (total > 12) {
        total = 12; /* keep log lines short; secrets never fully printed */
    }
    if (total < keep) {
        keep = total; /* tiny buffer: show fewer chars, still NUL-safe */
    }
    memcpy(out, secret, keep);
    for (size_t i = keep; i < total; i++) {
        out[i] = '*';
    }
    out[total] = '\0';
}

/* ------------------------------------------------------------------------- */
/* URI fields                                                                 */
/* ------------------------------------------------------------------------- */

/* A URI query / port view. The authority itself is cut out by
 * uri_authority() + split_hostport(); these two fields are all the query and
 * port helpers need to see. */
typedef struct {
    const char *port;      /* digits only, NULL when absent */
    size_t port_len;
    const char *query;     /* without the leading '?' */
    size_t query_len;
} uri_t;

/* Read the +3-byte UTF-8 in %XX form, else the raw byte. */
static size_t pct_decode(const char *s, size_t len, char *out, size_t cap)
{
    size_t w = 0;
    for (size_t i = 0; i < len && w + 1 < cap; i++) {
        if (s[i] == '%' && i + 2 < len && is_hex(s[i + 1]) && is_hex(s[i + 2])) {
            char hex[3] = {s[i + 1], s[i + 2], 0};
            const int v = (int)strtol(hex, NULL, 16);
            out[w++] = (char)v;
            i += 2;
        } else {
            out[w++] = s[i];
        }
    }
    out[w] = '\0';
    return w;
}

/* Find query parameter `key` (case-sensitive, as clients emit it). */
static bool q_param(const uri_t *u, const char *key, const char **val, size_t *vlen)
{
    const size_t kl = strlen(key);
    const char *p = u->query;
    size_t left = u->query_len;
    while (p != NULL && left > 0) {
        const char *amp = memchr(p, '&', left);
        size_t seg = amp ? (size_t)(amp - p) : left;
        const char *eq = memchr(p, '=', seg);
        const size_t klen = eq ? (size_t)(eq - p) : seg;
        if (klen == kl && ieq_n(p, klen, key)) {
            if (eq != NULL) {
                *val = eq + 1;
                *vlen = seg - klen - 1;
            } else {
                *val = "";
                *vlen = 0;
            }
            return true;
        }
        if (amp == NULL) {
            break;
        }
        left -= seg + 1;
        p = amp + 1;
    }
    return false;
}

static bool q_bool(const uri_t *u, const char *key, bool fallback)
{
    const char *v;
    size_t l;
    if (!q_param(u, key, &v, &l) || l == 0) {
        return fallback;
    }
    return l == 1 && (v[0] == '1' || v[0] == 't' || v[0] == 'T' || v[0] == 'y' ||
                      v[0] == 'Y');
}

static void q_str(const uri_t *u, const char *key, char *dst, size_t cap)
{
    const char *v;
    size_t l;
    dst[0] = '\0';
    if (q_param(u, key, &v, &l)) {
        pct_decode(v, l, dst, cap);
    }
}

static bool parse_port(const uri_t *u, uint16_t def, uint16_t *out)
{
    if (u->port == NULL || u->port_len == 0) {
        *out = def;
        return true;
    }
    if (u->port_len > 5) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < u->port_len; i++) {
        if (u->port[i] < '0' || u->port[i] > '9') {
            return false;
        }
        v = v * 10u + (uint32_t)(u->port[i] - '0');
    }
    if (v == 0 || v > 65535u) {
        return false;
    }
    *out = (uint16_t)v;
    return true;
}

/* ------------------------------------------------------------------------- */
/* transport / security                                                       */
/* ------------------------------------------------------------------------- */

/* Compare a NUL-terminated field with a keyword, ASCII case-insensitively:
 * publishers write "WS" and "Tcp" as often as "ws". */
static bool ieq(const char *s, const char *kw)
{
    return ieq_n(s, strlen(s), kw);
}

/* A transport name this build does not speak maps to NI_TRANSPORT_UNKNOWN and
 * is classified UNSUPPORTED. Folding it into NONE (plain TCP) made a node the
 * device cannot speak look checkable, and it was then checked as raw TCP. */
static ni_transport_t parse_transport(const char *s)
{
    if (ieq(s, "ws")) return NI_TRANSPORT_WS;
    if (ieq(s, "tcp") || ieq(s, "raw")) return NI_TRANSPORT_NONE;
    if (ieq(s, "grpc") || ieq(s, "gun")) return NI_TRANSPORT_GRPC;
    if (ieq(s, "xhttp") || ieq(s, "splithttp")) return NI_TRANSPORT_XHTTP;
    if (ieq(s, "kcp") || ieq(s, "mkcp")) return NI_TRANSPORT_KCP;
    if (ieq(s, "httpupgrade")) return NI_TRANSPORT_HTTP_UPGRADE;
    if (ieq(s, "quic")) return NI_TRANSPORT_QUIC;
    return NI_TRANSPORT_UNKNOWN;
}

/* Same rule for the security layer: an unreadable value is UNKNOWN, never a
 * silent downgrade to NONE (which would check a wrapped node as plaintext). */
static ni_security_t parse_security(const char *s)
{
    if (s[0] == '\0' || ieq(s, "none")) return NI_SECURITY_NONE;
    if (ieq(s, "tls")) return NI_SECURITY_TLS;
    if (ieq(s, "reality")) return NI_SECURITY_REALITY;
    return NI_SECURITY_UNKNOWN;
}

/* Default port, resolved by protocol. */
static uint16_t default_port(ni_protocol_t p, ni_security_t sec)
{
    switch (p) {
    case NI_PROTO_HTTP:
        return sec != NI_SECURITY_NONE ? 443 : 80;
    case NI_PROTO_HTTPS:
        return 443;
    case NI_PROTO_SOCKS4:
    case NI_PROTO_SOCKS4A:
    case NI_PROTO_SOCKS5:
        return 1080;
    default:
        return 0;
    }
}

/* Classify a parsed line against what the device can check. Called with
 * transport/security already parsed. A proxy transport this build does not
 * speak (ws, grpc, ...) is UNSUPPORTED, never folded into plain TCP. */
static ni_node_status_t classify(ni_node_t *n)
{
    if (n->security == NI_SECURITY_REALITY) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "reality");
        return n->status;
    }
    if (n->security == NI_SECURITY_UNKNOWN) {
        /* A layer we cannot name is a layer we cannot speak: checking it as
         * plaintext would report a false verdict. */
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "security unknown");
        return n->status;
    }
    if (n->transport != NI_TRANSPORT_NONE) {
        /* HTTP proxies here go over plain TCP or a TLS tunnel; any other
         * named transport (ws, grpc, xhttp, quic, unknown) is one the device
         * does not speak for a proxy. */
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "transport");
        return n->status;
    }
    n->status = NI_NODE_OK;
    return n->status;
}

static void finalize(ni_node_t *n)
{
    /* Hash every field that changes what goes on the wire, not only the
     * identity subset the v1 layout used. Two nodes that differ just in SNI,
     * ALPN or certificate policy connect differently, so sharing a
     * fingerprint let one inherit the other's verdict (BUG-01). Adding
     * fields changes the value versus a file written by an older build; the
     * seen table then re-parses those nodes once, the intended cost. */
    const uint8_t insecure = (uint8_t)(n->allow_insecure ? 1u : 0u);
    n->endpoint = ni_crc32(n->server, strlen(n->server));
    n->endpoint = ni_crc32(&n->port, sizeof(n->port)) ^ n->endpoint;
    uint32_t fp = ni_crc32(n->server, strlen(n->server));
    const uint8_t tag[3] = {(uint8_t)n->protocol, (uint8_t)n->transport,
                            (uint8_t)n->security};
    fp = ni_crc32(tag, sizeof(tag)) ^ fp;
    fp = ni_crc32(&n->port, sizeof(n->port)) ^ fp;
    fp = ni_crc32(n->credential, strlen(n->credential)) ^ fp;
    fp = ni_crc32(n->sni, strlen(n->sni)) ^ fp;
    fp = ni_crc32(n->alpn, strlen(n->alpn)) ^ fp;
    fp = ni_crc32(&insecure, sizeof(insecure)) ^ fp;
    n->fingerprint = fp ? fp : 1u;
}

/* Derive identity after the protocol fields are known. Parsed-but-rejected
 * nodes still get fingerprints: the dedup table remembers what was already
 * seen so the same broken line is not reprocessed every cycle. */
static ni_node_status_t node_finish(ni_node_status_t st, ni_node_t *n)
{
    n->status = st;
    finalize(n);
    return st;
}

/* ------------------------------------------------------------------------- */
/* scheme detection                                                           */
/* ------------------------------------------------------------------------- */

/* A scheme is "letters, digits, '+' '-' '.'" starting with a letter (RFC 3986).
 * The test is applied to the text *before* the ':' so `198.51.100.7:3128` (a
 * bare endpoint) and `[2001:db8::1]:8080` (a bracketed IPv6 literal) are never
 * mistaken for one. */
static bool scheme_token(const char *s, size_t slen)
{
    if (slen == 0 || slen > 16) {
        return false;
    }
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) {
        return false;
    }
    for (size_t i = 1; i < slen; i++) {
        const char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

/* Scheme → protocol. `false` means "a scheme, but not one this device
 * speaks": the line is counted NOT_TARGET and never checked. */
static bool scheme_protocol(const char *s, size_t slen, ni_protocol_t *out)
{
    if (ieq_n(s, slen, "http")) {
        *out = NI_PROTO_HTTP;
    } else if (ieq_n(s, slen, "https")) {
        *out = NI_PROTO_HTTPS;
    } else if (ieq_n(s, slen, "socks4")) {
        *out = NI_PROTO_SOCKS4;
    } else if (ieq_n(s, slen, "socks4a")) {
        *out = NI_PROTO_SOCKS4A;
    } else if (ieq_n(s, slen, "socks5") || ieq_n(s, slen, "socks5h") ||
               ieq_n(s, slen, "socks")) {
        *out = NI_PROTO_SOCKS5;
    } else {
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* authority                                                                  */
/* ------------------------------------------------------------------------- */

/* Split `host[:port]` out of an authority with the userinfo already removed.
 * A bracketed IPv6 literal keeps its brackets off the stored host. `port`
 * stays NULL when the authority carries none. */
static void split_hostport(const char *auth, size_t alen, const char **host,
                           size_t *host_len, const char **port, size_t *port_len)
{
    *host = auth;
    *host_len = alen;
    *port = NULL;
    *port_len = 0;
    if (alen > 0 && auth[0] == '[') {
        for (size_t i = 1; i < alen; i++) {
            if (auth[i] == ']') {
                *host = auth + 1;
                *host_len = i - 1;
                if (i + 1 < alen && auth[i + 1] == ':') {
                    *port = auth + i + 2;
                    *port_len = alen - i - 2;
                }
                return;
            }
        }
        return; /* no closing bracket: one malformed host, rejected downstream */
    }
    for (size_t i = alen; i > 0; i--) {
        if (auth[i - 1] == ':') {
            *host_len = i - 1;
            *port = auth + i;
            *port_len = alen - i;
            return;
        }
    }
}

/* The authority of a scheme URI: everything after `scheme://`, minus the query
 * and the fragment (the name may legally contain '/' and '?', so the fragment
 * is cut first). `*userinfo` stays NULL when there is no '@'. */
static bool uri_authority(const char *line, size_t len, size_t slen, const char **auth,
                          size_t *alen, const char **userinfo, size_t *ulen)
{
    *userinfo = NULL;
    *ulen = 0;
    const char *rest = line + slen + 3;
    size_t rlen = len - slen - 3;
    for (size_t i = 0; i < rlen; i++) {
        if (rest[i] == '#') {
            rlen = i;
            break;
        }
    }
    for (size_t i = 0; i < rlen; i++) {
        if (rest[i] == '?') {
            rlen = i;
            break;
        }
    }
    /* The *last* '@' separates the userinfo: proxy passwords may contain one. */
    size_t at = rlen;
    for (size_t i = rlen; i > 0; i--) {
        if (rest[i - 1] == '@') {
            at = i - 1;
            break;
        }
    }
    if (at != rlen) {
        *userinfo = rest;
        *ulen = at;
        rest += at + 1;
        rlen -= at + 1;
    }
    *auth = rest;
    *alen = rlen;
    return rlen > 0;
}

/* Store `userinfo` as the credential when the URI carries one. The whole text
 * is one credential, not split at ':': the checker splits user/pass when it
 * answers a 407 or a SOCKS5 auth request. */
static void take_credential(ni_node_t *n, const char *userinfo, size_t ulen)
{
    if (userinfo != NULL && ulen > 0) {
        pct_decode(userinfo, ulen, n->credential, sizeof(n->credential));
    }
}

/* ------------------------------------------------------------------------- */
/* parsing                                                                    */
/* ------------------------------------------------------------------------- */

/* An HTTP / HTTPS / SOCKS proxy URI:
 *
 *   socks5://user:pass@host:1080#name
 *   http://host:8080?tls=1&sni=x.example#name
 *
 * A missing userinfo is legal: HTTP proxies and SOCKS servers may need no
 * auth at all. */
static ni_node_status_t parse_proxy_uri(const char *line, size_t len, size_t slen,
                                        ni_node_t *n, ni_protocol_t kind)
{
    /* The protocol is known even when the authority is unusable: a
     * CONFIG_ERROR node must stay attributable to its protocol. */
    n->protocol = kind;
    const char *auth;
    size_t alen;
    const char *userinfo;
    size_t ulen;
    if (!uri_authority(line, len, slen, &auth, &alen, &userinfo, &ulen)) {
        set_reason(n, "missing host");
        return n->status;
    }
    const char *host;
    size_t host_len;
    const char *port;
    size_t port_len;
    split_hostport(auth, alen, &host, &host_len, &port, &port_len);
    set_str(n->server, sizeof(n->server), host, host_len);
    take_credential(n, userinfo, ulen);
    if (n->server[0] == '\0') {
        set_reason(n, "missing host");
        return n->status;
    }

    /* The query carries the transport and TLS knobs; nothing else in it is
     * identity. It is read through the whole raw line because it sits after
     * the authority that was just cut out. */
    char type[16] = {0};
    char sec[16] = {0};
    char sni[80] = {0};
    char alpn[32] = {0};
    bool tls = false;
    bool insecure = false;
    const char *q = memchr(line, '?', len);
    const char *hash = memchr(line, '#', len);
    if (q != NULL && (hash == NULL || q < hash)) {
        uri_t u = {0};
        u.query = q + 1;
        u.query_len = (size_t)((hash != NULL ? hash : line + len) - (q + 1));
        q_str(&u, "type", type, sizeof(type));
        q_str(&u, "security", sec, sizeof(sec));
        q_str(&u, "sni", sni, sizeof(sni));
        q_str(&u, "alpn", alpn, sizeof(alpn));
        tls = q_bool(&u, "tls", false);
        insecure = q_bool(&u, "allowInsecure", false) || q_bool(&u, "insecure", false);
    }
    n->transport = type[0] != '\0' ? parse_transport(type) : NI_TRANSPORT_NONE;
    /* An explicit `security=` wins; otherwise https:// is a TLS tunnel on its
     * own and `tls=1` asks for one explicitly. */
    n->security = sec[0] != '\0'
                      ? parse_security(sec)
                      : (tls || kind == NI_PROTO_HTTPS ? NI_SECURITY_TLS : NI_SECURITY_NONE);
    set_str(n->sni, sizeof(n->sni), sni, strlen(sni));
    set_str(n->alpn, sizeof(n->alpn), alpn, strlen(alpn));
    n->allow_insecure = insecure;

    uri_t port_u = {0};
    port_u.port = port;
    port_u.port_len = port_len;
    if (!parse_port(&port_u, default_port(kind, n->security), &n->port)) {
        set_reason(n, "bad port");
        return n->status;
    }
    if (hash != NULL) {
        pct_decode(hash + 1, len - (size_t)(hash + 1 - line), n->name, sizeof(n->name));
    }
    return node_finish(classify(n), n);
}

/* A bare `host:port` line: the shape a plain exported proxy list has, with no
 * scheme on any line. Defaults to HTTP because that is what such a list is
 * when the source does not say otherwise (the caller may pass another kind). */
static ni_node_status_t parse_bare(const char *line, size_t len, ni_node_t *n,
                                   ni_protocol_t kind)
{
    n->protocol = kind;
    const char *host;
    size_t host_len;
    const char *port;
    size_t port_len;
    split_hostport(line, len, &host, &host_len, &port, &port_len);
    set_str(n->server, sizeof(n->server), host, host_len);
    if (n->server[0] == '\0' || port_len == 0) {
        set_reason(n, "bad address");
        return n->status;
    }
    uri_t u = {0};
    u.port = port;
    u.port_len = port_len;
    if (!parse_port(&u, 0, &n->port)) {
        set_reason(n, "bad port");
        return n->status;
    }
    n->security = kind == NI_PROTO_HTTPS ? NI_SECURITY_TLS : NI_SECURITY_NONE;
    n->transport = NI_TRANSPORT_NONE;
    return node_finish(classify(n), n);
}
/* A scheme this device does not speak (vless, trojan, ss, hysteria2, ...).
 * The line is counted, never checked: its authority section is not ours to
 * validate. Server/port are still recorded when the shape allows, because
 * endpoint reuse is worth counting even for lines that never reach the queue;
 * they are deliberately *not* classified, since a native protocol carries its
 * own transport and security vocabulary and a verdict here would be a guess. */
static ni_node_status_t parse_other(const char *line, size_t len, size_t slen,
                                    ni_node_t *n)
{
    n->protocol = NI_PROTO_OTHER;
    n->status = NI_NODE_NOT_TARGET;
    snprintf(n->reason, sizeof(n->reason), "%.8s", line);
    const char *auth;
    size_t alen;
    const char *userinfo;
    size_t ulen;
    if (uri_authority(line, len, slen, &auth, &alen, &userinfo, &ulen)) {
        const char *host;
        size_t host_len;
        const char *port;
        size_t port_len;
        split_hostport(auth, alen, &host, &host_len, &port, &port_len);
        set_str(n->server, sizeof(n->server), host, host_len);
        take_credential(n, userinfo, ulen);
        uri_t u = {0};
        u.port = port;
        u.port_len = port_len;
        uint16_t p = 0;
        if (parse_port(&u, 0, &p)) {
            n->port = p;
        }
    }
    const char *hash = memchr(line, '#', len);
    if (hash != NULL) {
        pct_decode(hash + 1, len - (size_t)(hash + 1 - line), n->name, sizeof(n->name));
    }
    finalize(n);
    return n->status;
}

ni_node_status_t ni_node_parse_line(const char *line, size_t len, ni_node_t *out)
{
    if (out == NULL) {
        return NI_NODE_CONFIG_ERROR;
    }
    memset(out, 0, sizeof(*out));
    out->status = NI_NODE_CONFIG_ERROR;
    if (line == NULL) {
        return out->status;
    }
    /* A UTF-8 BOM is tolerated at the very front (Windows-saved lists). The
     * check is on the byte triplet, not on each byte separately, so a line
     * legitimately starting with a Latin-1 character keeps it. */
    if (len >= 3 && (unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB &&
        (unsigned char)line[2] == 0xBF) {
        line += 3;
        len -= 3;
    }
    while (len > 0 && (line[0] == ' ' || line[0] == '\t' || line[0] == '\r' ||
                       line[0] == '\n')) {
        line++;
        len--;
    }
    while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t' ||
                       line[len - 1] == '\r' || line[len - 1] == '\n')) {
        len--;
    }
    if (len == 0 || line[0] == '#') {
        return out->status;
    }

    const char *colon = memchr(line, ':', len);
    if (colon == NULL) {
        /* No ':' at all: not a URI and not a `host:port` endpoint. */
        set_reason(out, "no scheme");
        return out->status;
    }
    const size_t slen = (size_t)(colon - line);
    /* Only a token that can be a scheme, followed by "//", is a URI. Everything
     * else is a bare endpoint: `198.51.100.7:3128` and `[2001:db8::1]:8080`
     * both carry a ':' long before any port. */
    if (!scheme_token(line, slen) || len <= slen + 2 || line[slen + 1] != '/' ||
        line[slen + 2] != '/') {
        return parse_bare(line, len, out, NI_PROTO_HTTP);
    }
    ni_protocol_t kind = NI_PROTO_HTTP;
    if (scheme_protocol(line, slen, &kind)) {
        return parse_proxy_uri(line, len, slen, out, kind);
    }
    return parse_other(line, len, slen, out);
}
