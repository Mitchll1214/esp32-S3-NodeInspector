#include "nodeinsp/node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* helpers                                                                    */
/* ------------------------------------------------------------------------- */

uint32_t ni_crc32(const void *data, size_t len)
{
    static uint32_t table[256];
    static bool ready;
    if (!ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) {
                c = (c & 1u) ? 0xEDB88320u ^ (c >> 1) : (c >> 1);
            }
            table[i] = c;
        }
        ready = true;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = table[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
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
    default: return "tcp";
    }
}

const char *ni_security_name(ni_security_t s)
{
    switch (s) {
    case NI_SECURITY_TLS: return "tls";
    case NI_SECURITY_REALITY: return "reality";
    default: return "none";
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
    if (secret == NULL || secret[0] == '\0') {
        out[0] = '\0';
        return;
    }
    size_t keep = 4;
    size_t total = keep + 1 < cap ? keep + 1 : cap - 1;
    if (total > 12) {
        total = 12; /* keep log lines short; secrets never fully printed */
    }
    size_t show = keep < total ? keep : total - 1;
    memcpy(out, secret, show);
    for (size_t i = show; i < total; i++) {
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

static ni_transport_t parse_transport(const char *s)
{
    if (!strcmp(s, "ws")) return NI_TRANSPORT_WS;
    if (!strcmp(s, "tcp") || !strcmp(s, "raw")) return NI_TRANSPORT_NONE;
    if (!strcmp(s, "grpc") || !strcmp(s, "gun")) return NI_TRANSPORT_GRPC;
    if (!strcmp(s, "xhttp") || !strcmp(s, "splithttp")) return NI_TRANSPORT_XHTTP;
    if (!strcmp(s, "kcp") || !strcmp(s, "mkcp")) return NI_TRANSPORT_KCP;
    if (!strcmp(s, "httpupgrade")) return NI_TRANSPORT_HTTP_UPGRADE;
    if (!strcmp(s, "quic")) return NI_TRANSPORT_QUIC;
    return NI_TRANSPORT_NONE;
}

static ni_security_t parse_security(const char *s)
{
    if (!strcmp(s, "tls")) return NI_SECURITY_TLS;
    if (!strcmp(s, "reality")) return NI_SECURITY_REALITY;
    return NI_SECURITY_NONE;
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
        /* QUIC is still under evaluation (D7); never pretend it works. */
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "quic (cloud required)");
        return n->status;
    }
    if (n->security == NI_SECURITY_REALITY) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "reality");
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
        if (n->vmess_cipher != 0 && n->vmess_cipher != 1) {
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
    n->endpoint = ni_crc32(n->server, strlen(n->server));
    n->endpoint = ni_crc32(&n->port, sizeof(n->port)) ^ n->endpoint;
    uint32_t fp = ni_crc32(n->server, strlen(n->server));
    const uint8_t tag[3] = {(uint8_t)n->protocol, (uint8_t)n->transport,
                            (uint8_t)n->security};
    fp = ni_crc32(tag, sizeof(tag)) ^ fp;
    fp = ni_crc32(&n->port, sizeof(n->port)) ^ fp;
    fp = ni_crc32(n->credential, strlen(n->credential)) ^ fp;
    fp = ni_crc32(n->ws_path, strlen(n->ws_path)) ^ fp;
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
    if (type[0] && n->transport == NI_TRANSPORT_NONE && strcmp(type, "tcp") != 0 &&
        strcmp(type, "raw") != 0) {
        n->status = NI_NODE_UNSUPPORTED;
        set_reason(n, "unknown transport");
        return n->status;
    }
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

    const char *net = vals[5];
    if (net[0] == '\0' || strcmp(net, "tcp") == 0) {
        n->transport = NI_TRANSPORT_NONE;
    } else {
        n->transport = parse_transport(net);
    }
    const char *tls = vals[8];
    n->security = (tls[0] != '\0' && strcmp(tls, "none") != 0) ? NI_SECURITY_TLS
                                                               : NI_SECURITY_NONE;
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
    q_str(&u, "peer", n->sni, sizeof(n->sni));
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

static ni_node_status_t parse_other(const char *line, size_t len, ni_node_t *n,
                                    const char *scheme, size_t slen)
{
    n->protocol = (slen == 2 && ieq_n(scheme, slen, "ss")) ? NI_PROTO_SS
                                                          : NI_PROTO_OTHER;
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
    /* parse_uri() wants the scheme *text*, not the whole line, so a scheme
     * alias like hy2:// never breaks host extraction. */
    return parse_other(line, len, out, line, slen);
}
