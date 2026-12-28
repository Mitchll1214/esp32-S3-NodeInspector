#include "nodeinsp/node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nodeinsp/ss.h" /* method table + PSK validation for ss:// */

/* ------------------------------------------------------------------------- */
/* helpers                                                                    */
/* ------------------------------------------------------------------------- */

/* Standard reflected CRC-32 (poly 0xEDB88320). A compile-time table instead
 * of a lazily built one: ni_crc32 is called from several tasks (fetch,
 * checker, vmess), and on the S3's two cores a first concurrent call would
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

/* Set from a NUL-terminated string. */
static void set_cstr(char *dst, size_t cap, const char *src)
{
    set_str(dst, cap, src, src ? strlen(src) : 0);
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
    case NI_PROTO_VLESS: return "vless";
    case NI_PROTO_TROJAN: return "trojan";
    case NI_PROTO_VMESS: return "vmess";
    case NI_PROTO_HYSTERIA2: return "hysteria2";
    case NI_PROTO_SS: return "ss";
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

/* "vless://UUID@host:port?query#name" handled generically. The userinfo is
 * everything before the last '@' so passwords may contain '@' in theory
 * (VMess/Trojan users mostly do not). IPv6 targets are unbracketed. */
typedef struct {
    const char *userinfo;
    size_t userinfo_len;
    const char *host;
    size_t host_len;
    const char *port;      /* digits only */
    size_t port_len;
    const char *query;
    size_t query_len;
    const char *frag;
    size_t frag_len;
} uri_t;

static bool parse_uri(const char *s, size_t len, const char *scheme,
                      size_t *scheme_len, uri_t *u)
{
    memset(u, 0, sizeof(*u));
    /* `scheme` is the prefix the caller matched, not a canonical name: hy2://
     * and ss:// have different lengths than their canonical spellings, so the
     * only thing checked here is the "://" that must follow it. */
    const size_t sl = strlen(scheme);
    if (len <= sl + 3 || !ieq_n(s, sl, scheme) ||
        !(s[sl] == ':' && s[sl + 1] == '/' && s[sl + 2] == '/')) {
        return false;
    }
    *scheme_len = sl;
    const char *rest = s + sl + 3;
    size_t rlen = len - sl - 3;

    /* fragment first: the name may contain '/' and '?' */
    for (size_t i = 0; i < rlen; i++) {
        if (rest[i] == '#') {
            u->frag = rest + i + 1;
            u->frag_len = rlen - i - 1;
            rlen = i;
            break;
        }
    }
    for (size_t i = 0; i < rlen; i++) {
        if (rest[i] == '?') {
            u->query = rest + i + 1;
            u->query_len = rlen - i - 1;
            rlen = i;
            break;
        }
    }
    /* authority [userinfo@]host[:port] */
    size_t at = rlen;
    for (size_t i = rlen; i > 0; i--) {
        if (rest[i - 1] == '@') {
            at = i - 1;
            break;
        }
    }
    const char *auth = rest;
    size_t alen = rlen;
    if (at != rlen) {
        /* userinfo can be empty (vmess without id) */
        u->userinfo = rest;
        u->userinfo_len = at;
        auth = rest + at + 1;
        alen = rlen - at - 1;
    }
    if (alen == 0) {
        return false;
    }
    if (auth[0] == '[') {
        size_t close = 0;
        for (size_t i = 1; i < alen; i++) {
            if (auth[i] == ']') {
                close = i;
                break;
            }
        }
        if (close == 0) {
            return false;
        }
        u->host = auth + 1;
        u->host_len = close - 1;
        if (close + 1 < alen && auth[close + 1] == ':') {
            u->port = auth + close + 2;
            u->port_len = alen - close - 2;
        }
    } else {
        size_t colon = alen;
        for (size_t i = alen; i > 0; i--) {
            if (auth[i - 1] == ':') {
                colon = i - 1;
                break;
            }
        }
        u->host = auth;
        u->host_len = colon == alen ? alen : colon;
        if (colon != alen) {
            u->port = auth + colon + 1;
            u->port_len = alen - colon - 1;
        }
    }
    return u->host_len > 0;
}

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
    if (p == NI_PROTO_TROJAN) return 443;
    if (p == NI_PROTO_HYSTERIA2) return 443;
    if (p == NI_PROTO_VLESS || p == NI_PROTO_VMESS) {
        return sec != NI_SECURITY_NONE ? 443 : 80;
    }
    return 0;
}

/* Classify a supported-looking link against what the device can check.
 * Called with transport/security/flow already parsed. */
static ni_node_status_t classify(ni_node_t *n)
{
    if (n->protocol == NI_PROTO_HYSTERIA2) {
        /* D7 timebox closed: the device cannot speak QUIC. Building one needs
         * the TLS 1.3 traffic secrets handed from mbedTLS to the QUIC layer,
         * and the IDF build exposes no such API (FEASIBILITY.md C.5), on top
         * of a QUIC v1 stack, H3/QPACK framing and BBR. Per D7 the mode is
         * therefore permanently cloud-only: the parser still fills every
         * identity field so the node is reported (and can be handed to the
         * cloud worker), but it is never checked here and never INVALID. */
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "quic (cloud required)");
        return n->status;
    }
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
    if (n->transport == NI_TRANSPORT_GRPC || n->transport == NI_TRANSPORT_XHTTP ||
        n->transport == NI_TRANSPORT_KCP) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "transport");
        return n->status;
    }
    if (n->transport == NI_TRANSPORT_QUIC) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "transport quic");
        return n->status;
    }
    if (n->transport == NI_TRANSPORT_UNKNOWN) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "transport unknown");
        return n->status;
    }
    if (n->protocol == NI_PROTO_VLESS && n->vless_flow != 0) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "vless flow");
        return n->status;
    }
    if (n->protocol == NI_PROTO_VMESS) {
        if (n->alter_id != 0) {
            n->status = NI_NODE_UNSUPPORTED;
            set_reason(n, "vmess alterId>0");
            return n->status;
        }
        /* 0 auto, 1 aes-128-gcm, 3 none are supported (see parse_vmess);
         * 2 (chacha20) is not: it needs a software implementation on device. */
        if (n->vmess_cipher == 2) {
            n->status = NI_NODE_UNSUPPORTED;
            set_reason(n, "vmess cipher");
            return n->status;
        }
    }
    if (n->protocol == NI_PROTO_TROJAN && n->security != NI_SECURITY_TLS) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "trojan requires tls");
        return n->status;
    }
    if (n->protocol == NI_PROTO_VLESS && n->security == NI_SECURITY_NONE &&
        n->transport != NI_TRANSPORT_WS) {
        /* VLESS over plain TCP works, but requires the server to speak the
         * raw header with no obfuscation: supported. Nothing to reject. */
    }
    n->status = NI_NODE_OK;
    return n->status;
}

static void finalize(ni_node_t *n)
{
    /* Hash every field that changes what goes on the wire, not only the
     * identity subset the v1 layout used. Two nodes that differ just in SNI,
     * Host, ALPN, certificate policy, flow or cipher connect differently, so
     * sharing a fingerprint let one inherit the other's verdict (BUG-01).
     * Adding fields changes the value versus a file written by an older build;
     * the seen table then re-parses those nodes once, the intended cost. */
    const uint8_t insecure = (uint8_t)(n->allow_insecure ? 1u : 0u);
    n->endpoint = ni_crc32(n->server, strlen(n->server));
    n->endpoint = ni_crc32(&n->port, sizeof(n->port)) ^ n->endpoint;
    uint32_t fp = ni_crc32(n->server, strlen(n->server));
    const uint8_t tag[3] = {(uint8_t)n->protocol, (uint8_t)n->transport,
                            (uint8_t)n->security};
    fp = ni_crc32(tag, sizeof(tag)) ^ fp;
    fp = ni_crc32(&n->port, sizeof(n->port)) ^ fp;
    fp = ni_crc32(n->credential, strlen(n->credential)) ^ fp;
    fp = ni_crc32(n->ws_path, strlen(n->ws_path)) ^ fp;
    fp = ni_crc32(n->ws_host, strlen(n->ws_host)) ^ fp;
    fp = ni_crc32(n->sni, strlen(n->sni)) ^ fp;
    fp = ni_crc32(n->alpn, strlen(n->alpn)) ^ fp;
    fp = ni_crc32(&insecure, sizeof(insecure)) ^ fp;
    fp = ni_crc32(&n->vless_flow, sizeof(n->vless_flow)) ^ fp;
    fp = ni_crc32(n->vless_encryption, strlen(n->vless_encryption)) ^ fp;
    fp = ni_crc32(&n->alter_id, sizeof(n->alter_id)) ^ fp;
    fp = ni_crc32(&n->vmess_cipher, sizeof(n->vmess_cipher)) ^ fp;
    fp = ni_crc32(n->ss_method, strlen(n->ss_method)) ^ fp;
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

static ni_node_status_t parse_vless_like(const char *line, size_t len, ni_node_t *n,
                                         bool is_trojan)
{
    uri_t u;
    size_t sl = 0;
    /* The scheme was already matched by the caller, so the protocol is known
     * even when the authority is unusable (e.g. "vless://uuid@:443"). Record it
     * before parsing: a CONFIG_ERROR node must still be attributable to its
     * protocol, otherwise it is indistinguishable from an unknown scheme. */
    n->protocol = is_trojan ? NI_PROTO_TROJAN : NI_PROTO_VLESS;
    if (!parse_uri(line, len, is_trojan ? "trojan" : "vless", &sl, &u)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "uri");
        return n->status;
    }
    const size_t at = u.userinfo_len;
    set_str(n->server, sizeof(n->server), u.host, u.host_len);
    if (u.port == NULL || u.port_len == 0) {
        /* keep zero for now; fixed below once security is known */
    }
    if (at == 0) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, is_trojan ? "missing password" : "missing uuid");
        return n->status;
    }
    /* Percent-decode the credential: trojan passwords legally contain '@',
     * ':' and '/' (encoded as %40 %3A %2F). The decode only accepts strictly
     * valid hex triplets, so raw credentials are unaffected. */
    pct_decode(u.userinfo, at, n->credential, sizeof(n->credential));
    if (!is_trojan && !ni_uuid_valid(n->credential)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "bad uuid");
        return n->status;
    }
    pct_decode(u.frag, u.frag_len, n->name, sizeof(n->name));

    char sec[16];
    char type[16];
    q_str(&u, "security", sec, sizeof(sec));
    q_str(&u, "type", type, sizeof(type));
    if (sec[0] == '\0') {
        /* decrypt the classic vless convention: security defaults to none,
         * but trojan is always TLS unless said otherwise */
        set_cstr(sec, sizeof(sec), is_trojan ? "tls" : "none");
    }
    n->security = parse_security(sec);
    n->transport = type[0] ? parse_transport(type) : NI_TRANSPORT_NONE;
    q_str(&u, "sni", n->sni, sizeof(n->sni));
    if (n->sni[0] == '\0') {
        q_str(&u, "serverName", n->sni, sizeof(n->sni));
    }
    if (n->transport == NI_TRANSPORT_WS) {
        q_str(&u, "path", n->ws_path, sizeof(n->ws_path));
        if (n->ws_path[0] == '\0') {
            q_str(&u, "wspath", n->ws_path, sizeof(n->ws_path));
        }
        q_str(&u, "host", n->ws_host, sizeof(n->ws_host));
    }
    q_str(&u, "alpn", n->alpn, sizeof(n->alpn));
    n->allow_insecure = q_bool(&u, "allowInsecure", false) ||
                        q_bool(&u, "insecure", false);
    if (!is_trojan) {
        q_str(&u, "encryption", n->vless_encryption, sizeof(n->vless_encryption));
        if (n->vless_encryption[0] == '\0') {
            set_cstr(n->vless_encryption, sizeof(n->vless_encryption), "none");
        } else if (strcmp(n->vless_encryption, "none") != 0) {
            n->status = NI_NODE_UNSUPPORTED;
            set_reason(n, "vless encryption");
            return n->status;
        }
        char flow[24];
        q_str(&u, "flow", flow, sizeof(flow));
        if (flow[0] != '\0' && strcmp(flow, "none") != 0) {
            n->vless_flow = 2;
        }
    }
    if (!parse_port(&u, default_port(n->protocol, n->security), &n->port)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "bad port");
        return n->status;
    }
    if (n->security == NI_SECURITY_NONE && n->sni[0] == '\0' && is_trojan) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "trojan requires tls");
        return n->status;
    }
    return node_finish(classify(n), n);
}

/* vmess://BASE64(JSON). Non-standard scheme: the whole payload is base64. */
ni_node_status_t ni_node_parse_vmess(const char *b64, size_t b64_len, ni_node_t *n)
{
    n->protocol = NI_PROTO_VMESS;
    /* The payload decodes to JSON; use a bounded local buffer. vmess JSON is
     * under ~1 KB in practice; anything bigger is not a node. */
    char json[768];
    int n_dec = ni_b64_decode(b64, b64_len, (uint8_t *)json, sizeof(json) - 1);
    if (n_dec <= 0) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "vmess base64");
        return n->status;
    }
    json[n_dec] = '\0';
    /* Minimal field extraction: no dependency on the JSON parser's limits. */
    const char *keys[][2] = {
        {"ps", "name"},   {"add", "server"}, {"port", "port"}, {"id", "uuid"},
        {"aid", "aid"},   {"net", "net"},    {"path", "path"}, {"host", "host"},
        {"tls", "tls"},   {"sni", "sni"},    {"scy", "scy"},   {"type", "hdr"},
    };
    char vals[12][128];
    memset(vals, 0, sizeof(vals));
    const int nk = (int)(sizeof(keys) / sizeof(keys[0]));
    for (int k = 0; k < nk; k++) {
        char pat[16];
        snprintf(pat, sizeof(pat), "\"%s\"", keys[k][0]);
        const char *p = strstr(json, pat);
        if (p == NULL) {
            continue;
        }
        p += strlen(pat);
        while (*p == ' ' || *p == '\t') p++;
        if (*p != ':') {
            continue;
        }
        p++;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '"') {
            p++;
            const char *e = strchr(p, '"');
            if (e != NULL) {
                set_str(vals[k], sizeof(vals[k]), p, (size_t)(e - p));
            }
        } else {
            const char *e = p;
            while (*e && *e != ',' && *e != '}' && *e != ' ' && *e != '\n') e++;
            set_str(vals[k], sizeof(vals[k]), p, (size_t)(e - p));
        }
    }

    set_cstr(n->name, sizeof(n->name), vals[0]);
    set_cstr(n->server, sizeof(n->server), vals[1]);
    set_cstr(n->credential, sizeof(n->credential), vals[3]);
    if (n->server[0] == '\0') {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "vmess no add");
        return n->status;
    }
    if (!ni_uuid_valid(n->credential)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "vmess bad uuid");
        return n->status;
    }
    long port = vals[2][0] ? strtol(vals[2], NULL, 10) : 0;
    if (port <= 0 || port > 65535) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "vmess bad port");
        return n->status;
    }
    n->port = (uint16_t)port;
    long aid = vals[4][0] ? strtol(vals[4], NULL, 10) : 0;
    n->alter_id = aid < 0 ? 0 : aid > 65535 ? 65535 : (uint16_t)aid;
    set_cstr(n->vmess_security, sizeof(n->vmess_security), vals[10]);

    /* `net` empty means plain TCP; every other value goes through the same
     * case-insensitive table the URI parser uses, so "WS"/"Tcp" are accepted
     * and an unknown name becomes NI_TRANSPORT_UNKNOWN (UNSUPPORTED), not TCP. */
    const char *net = vals[5];
    n->transport = net[0] == '\0' ? NI_TRANSPORT_NONE : parse_transport(net);
    /* VMess `tls` is "", "tls" or "none"; an unknown value is a wrapper this
     * build does not speak and must not be read as a plaintext node. */
    n->security = parse_security(vals[8]);
    set_cstr(n->sni, sizeof(n->sni), vals[9]);
    if (n->transport == NI_TRANSPORT_WS) {
        set_cstr(n->ws_path, sizeof(n->ws_path), vals[6]);
        set_cstr(n->ws_host, sizeof(n->ws_host), vals[7]);
    }
    /* cipher: auto / aes-128-gcm / none (chacha20 unsupported, needs software
       implementation on device) */
    const char *scy = vals[10];
    if (scy[0] == '\0' || strcmp(scy, "auto") == 0) {
        n->vmess_cipher = 0;
    } else if (strcmp(scy, "aes-128-gcm") == 0) {
        n->vmess_cipher = 1;
    } else if (strcmp(scy, "none") == 0) {
        n->vmess_cipher = 3;
    } else {
        n->vmess_cipher = 2;
    }
    return node_finish(classify(n), n);
}

static ni_node_status_t parse_hysteria2(const char *line, size_t len, ni_node_t *n)
{
    /* Accept both spellings: hy2:// is the documented alias and its text
     * length differs from hysteria2://, so it is taken from the line. */
    const char *colon = memchr(line, ':', len);
    char scheme[16];
    const size_t slen = colon ? (size_t)(colon - line) : 0;
    if (slen == 0 || slen >= sizeof(scheme)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "uri");
        return n->status;
    }
    memcpy(scheme, line, slen);
    scheme[slen] = '\0';
    uri_t u;
    size_t sl = 0;
    if (!parse_uri(line, len, scheme, &sl, &u)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "uri");
        return n->status;
    }
    n->protocol = NI_PROTO_HYSTERIA2;
    set_str(n->server, sizeof(n->server), u.host, u.host_len);
    if (u.userinfo_len > 0) {
        set_str(n->credential, sizeof(n->credential), u.userinfo, u.userinfo_len);
    }
    pct_decode(u.frag, u.frag_len, n->name, sizeof(n->name));
    q_str(&u, "sni", n->sni, sizeof(n->sni));
    /* `peer` is Hysteria2's alternative spelling of `sni`. Only consult it
     * when `sni` was absent: q_str() clears the destination first, so an
     * unconditional second call would blank a perfectly good sni. */
    if (n->sni[0] == '\0') {
        q_str(&u, "peer", n->sni, sizeof(n->sni));
    }
    q_str(&u, "obfs", n->alpn, sizeof(n->alpn)); /* reuse field: obfs type */
    n->security = NI_SECURITY_TLS;
    n->transport = NI_TRANSPORT_QUIC;
    if (!parse_port(&u, 443, &n->port)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "bad port");
        return n->status;
    }
    if (n->credential[0] == '\0') {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "missing password");
        return n->status;
    }
    return node_finish(classify(n), n); /* QUIC -> UNSUPPORTED (cloud) */
}

/* ss://METHOD:password@host:port#name  and the SIP002 forms:
 *
 *   ss://BASE64(METHOD:password)@host:port[?plugin=...#name]
 *   ss://BASE64(METHOD:password@host:port)[#name]
 *
 * Shadowsocks is checkable on device for the AEAD methods the core can speak
 * (see ss.h); everything else — stream ciphers, chacha20, plugins — is
 * UNSUPPORTED, never INVALID. The plaintext form is the one every modern
 * client emits, so it is parsed first and the base64 forms are fallbacks.
 *
 * The credential stored is the *PSK text* exactly as the URI carries it: for
 * 2022 methods that is base64(PSK), for classic AEAD it is the password
 * itself. ss.h decides how to turn it into key bytes, so this parser does not
 * have to know the key length of each method.
 */
static ni_node_status_t parse_ss(const char *line, size_t len, ni_node_t *n)
{
    const size_t sl = 2u; /* "ss" */
    if (len <= sl + 3u || !(line[sl] == ':' && line[sl + 1] == '/' && line[sl + 2] == '/')) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "ss uri");
        return n->status;
    }
    n->protocol = NI_PROTO_SS;

    /* Strip the fragment first: the name may contain '@', ':' or '/'. */
    const char *rest = line + sl + 3u;
    size_t rlen = len - sl - 3u;
    const char *frag = NULL;
    size_t frag_len = 0;
    for (size_t i = 0; i < rlen; i++) {
        if (rest[i] == '#') {
            frag = rest + i + 1u;
            frag_len = rlen - i - 1u;
            rlen = i;
            break;
        }
    }
    /* Query = client options (plugin, udp...). A plugin is a transport we do
     * not implement, so it is recorded and rejected, not silently dropped. */
    const char *query = NULL;
    size_t query_len = 0;
    for (size_t i = 0; i < rlen; i++) {
        if (rest[i] == '?') {
            query = rest + i + 1u;
            query_len = rlen - i - 1u;
            rlen = i;
            break;
        }
    }
    pct_decode(frag, frag_len, n->name, sizeof(n->name));

    /* Either "userinfo@host:port" or a whole base64 blob. A blob decodes to
     * "METHOD:password@host:port", so it is decoded into a local buffer and
     * then parsed exactly like the plaintext form: one code path for both. */
    char decoded[320];
    const char *body = rest;
    size_t blen = rlen;
    size_t at = rlen;
    for (size_t i = rlen; i > 0; i--) {
        if (rest[i - 1u] == '@') {
            at = i - 1u;
            break;
        }
    }
    if (at == rlen) {
        /* No '@': the whole thing must be base64. stop=0 keeps a URL-safe
         * alphabet intact; stop=1 would turn '-'/'_' into '+'/'/' for a
         * different decoder and corrupt this one's input. */
        const int dn = ni_b64_decode(rest, rlen, (uint8_t *)decoded, sizeof(decoded) - 1u);
        if (dn <= 0) {
            n->status = NI_NODE_CONFIG_ERROR;
            set_reason(n, "ss base64");
            return n->status;
        }
        decoded[dn] = '\0';
        body = decoded;
        blen = (size_t)dn;
        at = blen;
        for (size_t i = blen; i > 0; i--) {
            if (decoded[i - 1u] == '@') {
                at = i - 1u;
                break;
            }
        }
        if (at == blen) {
            n->status = NI_NODE_CONFIG_ERROR;
            set_reason(n, "ss uri");
            return n->status;
        }
    }

    /* METHOD:credential. SIP002 additionally allows the userinfo itself to be
     * base64("METHOD:password"); a plaintext userinfo always contains ':', so
     * the base64 fallback only triggers when the colon is absent. */
    const char *userinfo = body;
    size_t ulen = at;
    char ub64[320];
    const char *colon = memchr(userinfo, ':', ulen);
    if (colon == NULL) {
        const int un = ni_b64_decode(userinfo, ulen, (uint8_t *)ub64, sizeof(ub64) - 1u);
        if (un > 0) {
            ub64[un] = '\0';
            const char *uc = memchr(ub64, ':', (size_t)un);
            if (uc != NULL) {
                userinfo = ub64;
                ulen = (size_t)un;
                colon = uc;
            }
        }
    }
    if (colon == NULL) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "ss method");
        return n->status;
    }
    const size_t mlen = (size_t)(colon - userinfo);
    const char *cred = colon + 1;
    const size_t clen = ulen - mlen - 1u;

    char method[40];
    if (mlen == 0 || mlen >= sizeof(method)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "ss method");
        return n->status;
    }
    memcpy(method, userinfo, mlen);
    method[mlen] = '\0';

    /* Resolve the method first: the literal names here are what is stored in
     * ss_method (always the canonical spelling, so the checker's lookup works
     * after a sync round-trip), and an unknown cipher ends the parse as
     * UNSUPPORTED regardless of the rest of the URI. */
    const ni_ss_method_t m = ni_ss_method_from_name(method, mlen);

    /* The userinfo of a base64 form may itself be percent-encoded. Only the
     * decoded text is used from here on, so it is copied into a stable
     * buffer first (pct_decode does not always terminate at clen). */
    char cred_txt[192];
    pct_decode(cred, clen, cred_txt, sizeof(cred_txt));
    const size_t cred_len = strlen(cred_txt);

    /* host:port */
    const char *hostport = body + at + 1u;
    size_t hplen = blen - at - 1u;
    uri_t u;
    memset(&u, 0, sizeof(u));
    /* Reuse the general parser by synthesising a scheme prefix would mean a
     * copy of the whole line; split the authority here instead, which is the
     * same rule parse_uri applies (last ':' outside brackets). */
    const char *host = hostport;
    size_t host_len = hplen;
    const char *port = NULL;
    size_t port_len = 0;
    if (hplen > 0 && hostport[0] == '[') {
        for (size_t i = 1; i < hplen; i++) {
            if (hostport[i] == ']') {
                host = hostport + 1u;
                host_len = i - 1u;
                if (i + 1u < hplen && hostport[i + 1u] == ':') {
                    port = hostport + i + 2u;
                    port_len = hplen - i - 2u;
                }
                break;
            }
        }
    } else {
        for (size_t i = hplen; i > 0; i--) {
            if (hostport[i - 1u] == ':') {
                host = hostport;
                host_len = i - 1u;
                port = hostport + i;
                port_len = hplen - i;
                break;
            }
        }
    }
    set_str(n->server, sizeof(n->server), host, host_len);
    u.port = port;
    u.port_len = port_len;
    if (!parse_port(&u, 0, &n->port)) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "bad port");
        return n->status;
    }
    if (n->server[0] == '\0' || n->port == 0) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "ss host");
        return n->status;
    }

    set_str(n->credential, sizeof(n->credential), cred_txt, cred_len);
    set_cstr(n->ss_method, sizeof(n->ss_method), ni_ss_method_name(m));

    /* Transport: a plugin query is an obfuscation layer this device does not
     * speak; TLS-less plain TCP is the norm for SS *except* 2022 methods,
     * whose URIs run over plain TCP too (the stream is already AEAD). */
    n->security = NI_SECURITY_NONE;
    n->transport = NI_TRANSPORT_NONE;

    if (query != NULL && query_len > 0) {
        for (size_t i = 0; i + 6u < query_len; i++) {
            if ((query[i] == 'p' || query[i] == 'P') && query[i + 1u] == 'l' &&
                query[i + 2u] == 'u' && query[i + 3u] == 'g') {
                n->status = NI_NODE_UNSUPPORTED;
                set_reason(n, "ss plugin");
                return node_finish(n->status, n);
            }
        }
    }

    if (m == NI_SS_METHOD_UNKNOWN || !ni_ss_method_supported(m)) {
        /* Unknown names may be a stream cipher, a chacha20 AEAD method or a
         * typo. "Cannot check this cipher" is UNSUPPORTED by the PRD; only a
         * name that looks like our methods but is malformed is an error, and
         * that shape is not distinguishable, so UNSUPPORTED it is. */
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "ss method");
        return node_finish(n->status, n);
    }
    /* The credential must yield the method's master key (2022: base64 PSK;
     * classic: EVP_BytesToKey over the password). A bad value would make every
     * connection fail with a tag error and look like a dead node, so it is a
     * config error here. */
    uint8_t key[NI_SS_KEY_MAX];
    size_t key_len = 0;
    const bool key_ok = ni_ss_key_from_credential(m, cred_txt, cred_len, key, &key_len);
    memset(key, 0, sizeof(key));
    if (!key_ok) {
        n->status = NI_NODE_CONFIG_ERROR;
        set_reason(n, "ss key");
        return node_finish(n->status, n);
    }
    /* The checker re-derives the key from the credential; it needs the method
     * to know the key length and the 2022/classic layout. */
    set_cstr(n->ss_method, sizeof(n->ss_method), ni_ss_method_name(m));
    return node_finish(classify(n), n);
}

static ni_node_status_t parse_other(const char *line, size_t len, ni_node_t *n,
                                    const char *scheme, size_t slen)
{
    n->protocol = NI_PROTO_OTHER;
    n->status = NI_NODE_NOT_TARGET;
    snprintf(n->reason, sizeof(n->reason), "%.8s", scheme);
    /* Server/port are still extracted when the shape allows: statistics on
     * endpoint reuse are useful even for nodes we never check.
     *
     * `scheme` is a view into `line`, not NUL-terminated, so the scheme is
     * copied out before handing it to parse_uri() (which does strlen). ss://
     * and socks:///tuic:// links also hide the host behind userinfo, which
     * parse_uri already handles. */
    char name[16];
    if (slen == 0 || slen >= sizeof(name)) {
        return n->status;
    }
    memcpy(name, scheme, slen);
    name[slen] = '\0';
    uri_t u;
    size_t dummy = 0;
    if (parse_uri(line, len, name, &dummy, &u)) {
        set_str(n->server, sizeof(n->server), u.host, u.host_len);
        uint16_t p = 0;
        if (parse_port(&u, 0, &p)) {
            n->port = p;
        }
    }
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
    while (len > 0 && (line[0] == ' ' || line[0] == '\t' || line[0] == '\r' ||
                       line[0] == '\n' || line[0] == '\xEF' || line[0] == '\xBB' ||
                       line[0] == '\xBF')) {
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
        set_reason(out, "no scheme");
        return out->status;
    }
    const size_t slen = (size_t)(colon - line);

    if (ieq_n(line, slen, "vless")) {
        return parse_vless_like(line, len, out, false);
    }
    if (ieq_n(line, slen, "trojan")) {
        return parse_vless_like(line, len, out, true);
    }
    if (ieq_n(line, slen, "vmess")) {
        if (len > slen + 3 && line[slen + 1] == '/' && line[slen + 2] == '/') {
            return ni_node_parse_vmess(line + slen + 3, len - slen - 3, out);
        }
        set_reason(out, "uri");
        return out->status;
    }
    if (ieq_n(line, slen, "hysteria2") || ieq_n(line, slen, "hy2")) {
        return parse_hysteria2(line, len, out);
    }
    if (ieq_n(line, slen, "ss")) {
        return parse_ss(line, len, out);
    }
    /* parse_uri() wants the scheme *text*, not the whole line, so a scheme
     * alias like hy2:// never breaks host extraction. */
    return parse_other(line, len, out, line, slen);
}
