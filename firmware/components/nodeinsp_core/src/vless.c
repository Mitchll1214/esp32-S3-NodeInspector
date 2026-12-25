/* VLESS request framing (stage 3, p3_vless). Pure C, allocation-free.
 * See vless.h for the wire format and the support boundary.
 *
 * SHA-1 is implemented here (not taken from mbedTLS) for one reason: this
 * module must stay buildable and testable without ESP-IDF, and the WS
 * handshake check is the only place the core needs a hash. It is used to
 * verify the server's Sec-WebSocket-Accept, never as a security primitive on
 * its own — RFC 6455 mandates SHA-1 there.
 */
#include "nodeinsp/vless.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* SHA-1 (RFC 3174), used only for the WebSocket accept check                */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t h[5];
    uint64_t bits;
    uint8_t buf[64];
    size_t used;
} sha1_t;

static uint32_t rol32(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32 - n));
}

static void sha1_block(sha1_t *s, const uint8_t blk[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        const uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol32(b, 30);
        b = a;
        a = t;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
}

static void sha1_init(sha1_t *s)
{
    s->h[0] = 0x67452301u;
    s->h[1] = 0xEFCDAB89u;
    s->h[2] = 0x98BADCFEu;
    s->h[3] = 0x10325476u;
    s->h[4] = 0xC3D2E1F0u;
    s->bits = 0;
    s->used = 0;
}

static void sha1_update(sha1_t *s, const uint8_t *p, size_t n)
{
    s->bits += (uint64_t)n * 8u;
    while (n > 0) {
        const size_t take = (64u - s->used) < n ? (64u - s->used) : n;
        memcpy(s->buf + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
        if (s->used == 64u) {
            sha1_block(s, s->buf);
            s->used = 0;
        }
    }
}

static void sha1_final(sha1_t *s, uint8_t out[20])
{
    const uint64_t bits = s->bits;
    uint8_t pad = 0x80;
    sha1_update(s, &pad, 1);
    uint8_t zero = 0;
    while (s->used != 56u) {
        sha1_update(s, &zero, 1);
    }
    uint8_t len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (uint8_t)(bits >> (56 - i * 8));
    }
    /* Length bytes must not extend the bit counter a second time. */
    s->bits -= 64;
    sha1_update(s, len, 8);
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(s->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)s->h[i];
    }
}

/* Standard base64 for the 20-byte digest (no line breaks, with padding). */
static size_t b64_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const size_t need = ((len + 2u) / 3u) * 4u;
    if (cap < need + 1u) {
        return 0;
    }
    size_t o = 0;
    size_t i = 0;
    while (i + 3u <= len) {
        const uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 0x3F];
        out[o++] = tbl[(v >> 12) & 0x3F];
        out[o++] = tbl[(v >> 6) & 0x3F];
        out[o++] = tbl[v & 0x3F];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) {
            v |= (uint32_t)in[i + 1] << 8;
        }
        out[o++] = tbl[(v >> 18) & 0x3F];
        out[o++] = tbl[(v >> 12) & 0x3F];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

/* ------------------------------------------------------------------------- */
/* UUID + address classification                                             */
/* ------------------------------------------------------------------------- */

static bool hex_val(char c, uint8_t *v)
{
    if (c >= '0' && c <= '9') {
        *v = (uint8_t)(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        *v = (uint8_t)(c - 'a' + 10);
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        *v = (uint8_t)(c - 'A' + 10);
        return true;
    }
    return false;
}

/* Decode a canonical UUID into 16 raw bytes. Rejects anything that is not
 * exactly 8-4-4-4-12 hex, so a malformed credential cannot be sent. */
static bool uuid_to_bytes(const char *s, uint8_t out[16])
{
    if (s == NULL) {
        return false;
    }
    size_t n = 0;
    int hi = -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '-') {
            continue;
        }
        uint8_t v;
        if (!hex_val(*p, &v)) {
            return false;
        }
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= 16) {
                return false;
            }
            out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    return n == 16 && hi < 0;
}

static bool parse_ipv4(const char *h)
{
    int parts = 0;
    const char *p = h;
    while (parts < 4) {
        int val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10 + (*p - '0');
            if (++digits > 3) {
                return false;
            }
            p++;
        }
        if (digits == 0 || val > 255) {
            return false;
        }
        parts++;
        if (parts < 4) {
            if (*p != '.') {
                return false;
            }
            p++;
        }
    }
    return *p == '\0';
}

static bool parse_ipv6(const char *h)
{
    /* Accept only the well-formed shapes a node URI realistically carries:
     * hex groups separated by ':' with at most one "::". Full validation is
     * not needed — the bytes are sent as text and the server resolves them —
     * but an obviously wrong string must not be labelled IPv6. */
    if (h[0] == '\0') {
        return false;
    }
    int groups = 0;
    int dcolon = 0;
    const char *p = h;
    while (*p != '\0') {
        if (*p == ':') {
            if (p[1] == ':') {
                dcolon++;
                if (dcolon > 1) {
                    return false;
                }
                p += 2;
                continue;
            }
            p++;
            continue;
        }
        int digits = 0;
        while (*p != '\0' && *p != ':') {
            uint8_t v;
            if (!hex_val(*p, &v)) {
                /* IPv4-mapped tail (::ffff:1.2.3.4) is fine: allow '.'. */
                if (*p != '.') {
                    return false;
                }
            }
            digits++;
            p++;
        }
        if (digits == 0 || digits > 4) {
            return false;
        }
        groups++;
    }
    return groups > 0;
}

ni_vless_atype_t ni_vless_atype_for(const char *host)
{
    if (host == NULL) {
        return (ni_vless_atype_t)0;
    }
    const size_t len = strlen(host);
    /* A bracketed IPv6 literal ([::1]) is what a URI carries; the frame wants
     * the bare address. */
    if (len >= 2u && host[0] == '[' && host[len - 1] == ']') {
        char inner[64];
        if (len - 2u >= sizeof(inner)) {
            return (ni_vless_atype_t)0;
        }
        memcpy(inner, host + 1, len - 2u);
        inner[len - 2u] = '\0';
        return parse_ipv6(inner) ? NI_VLESS_ATYPE_IPV6 : (ni_vless_atype_t)0;
    }
    if (len == 0 || len > NI_VLESS_TARGET_MAX) {
        return (ni_vless_atype_t)0;
    }
    if (parse_ipv4(host)) {
        return NI_VLESS_ATYPE_IPV4;
    }
    /* Unbracketed IPv6 is legal in a VLESS frame but ambiguous in a URI; treat
     * it as IPv6 only when it parses as one, otherwise as a domain. */
    if (strchr(host, ':') != NULL && parse_ipv6(host)) {
        return NI_VLESS_ATYPE_IPV6;
    }
    if (strchr(host, ':') != NULL) {
        return (ni_vless_atype_t)0;
    }
    return NI_VLESS_ATYPE_DOMAIN;
}

static bool split_ipv4(const char *h, uint8_t out[4])
{
    int idx = 0;
    const char *p = h;
    while (idx < 4) {
        int val = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10 + (*p - '0');
            p++;
        }
        out[idx++] = (uint8_t)val;
        if (idx < 4) {
            if (*p != '.') {
                return false;
            }
            p++;
        }
    }
    return true;
}

/* Parse IPv6 text into 16 bytes. Returns false on anything it cannot expand
 * exactly, so a label we cannot encode is rejected instead of sent wrong. */
static bool split_ipv6(const char *h, uint8_t out[16])
{
    uint16_t words[8];
    int n = 0;
    int dcolon = -1;
    const char *p = h;
    memset(words, 0, sizeof(words));
    if (p[0] == ':' && p[1] == ':') {
        dcolon = 0;
        p += 2;
    } else if (p[0] == ':') {
        return false;
    }
    while (*p != '\0') {
        if (*p == ':') {
            if (p[1] == ':') {
                /* "::" compresses: remember where the gap starts and skip both. */
                if (dcolon >= 0) {
                    return false; /* two compressions is not a valid address */
                }
                dcolon = n;
                p += 2;
                continue;
            }
            /* A lone ':' between groups. It can only be valid right after a
             * parsed group, never as the first thing in an iteration. */
            if (n == 0) {
                return false;
            }
            p++;
            continue;
        }
        if (n >= 8) {
            return false;
        }
        uint32_t v = 0;
        int digits = 0;
        while (*p != '\0' && *p != ':') {
            uint8_t hv;
            if (!hex_val(*p, &hv)) {
                return false;
            }
            v = (v << 4) | hv;
            digits++;
            p++;
        }
        if (digits == 0 || digits > 4) {
            return false;
        }
        words[n++] = (uint16_t)v;
    }
    if (dcolon >= 0) {
        /* `dcolon` is the word index where "::" stood; words[dcolon..n) are the
         * groups that came *after* it, and they belong at the tail. Move them
         * there first, then zero the gap. */
        const int move = n - dcolon;
        if (move < 0 || move > 8) {
            return false;
        }
        if (dcolon + move > 8) {
            return false; /* more groups than fit next to the gap */
        }
        for (int i = 0; i < move; i++) {
            words[7 - i] = words[dcolon + move - 1 - i];
        }
        for (int i = dcolon; i < 8 - move; i++) {
            words[i] = 0;
        }
    } else if (n != 8) {
        return false;
    }
    for (int i = 0; i < 8; i++) {
        out[i * 2] = (uint8_t)(words[i] >> 8);
        out[i * 2 + 1] = (uint8_t)(words[i] & 0xFF);
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* request header                                                            */
/* ------------------------------------------------------------------------- */

/* Two different protocols need the same "host -> address body" encoding, so it
 * lives in one place. Keeping a second copy in the Trojan framer is how the
 * IPv6 bug fixed in p3_vless would have come back unnoticed. */
bool ni_socks_addr_encode(const char *host, uint8_t *out, size_t cap,
                          size_t *out_len)
{
    if (host == NULL || out == NULL || out_len == NULL) {
        return false;
    }
    const ni_vless_atype_t atype = ni_vless_atype_for(host);
    if (atype == 0) {
        return false;
    }
    /* Strip URI brackets from an IPv6 literal before encoding. */
    const char *addr = host;
    size_t addr_len = strlen(host);
    char bare[64];
    if (addr_len >= 2u && host[0] == '[' && host[addr_len - 1] == ']') {
        if (addr_len - 2u >= sizeof(bare)) {
            return false;
        }
        memcpy(bare, host + 1, addr_len - 2u);
        bare[addr_len - 2u] = '\0';
        addr = bare;
        addr_len -= 2u;
    }

    if (atype == NI_VLESS_ATYPE_DOMAIN) {
        if (cap < addr_len + 1u) {
            return false;
        }
        out[0] = (uint8_t)addr_len;
        memcpy(out + 1, addr, addr_len);
        *out_len = addr_len + 1u;
        return true;
    }
    if (atype == NI_VLESS_ATYPE_IPV4) {
        if (cap < 4u || !split_ipv4(addr, out)) {
            return false;
        }
        *out_len = 4;
        return true;
    }
    if (cap < 16u || !split_ipv6(addr, out)) {
        return false;
    }
    *out_len = 16;
    return true;
}

bool ni_vless_build_header(const char *uuid, const char *host, uint16_t port,
                           uint8_t *out, size_t cap, size_t *out_len)
{
    if (out == NULL || out_len == NULL || host == NULL || port == 0) {
        return false;
    }
    uint8_t id[16];
    if (!uuid_to_bytes(uuid, id)) {
        return false;
    }
    const ni_vless_atype_t atype = ni_vless_atype_for(host);
    if (atype == 0) {
        return false;
    }

    /* Strip URI brackets from an IPv6 literal before encoding. */
    const char *addr = host;
    size_t addr_len = strlen(host);
    char bare[64];
    if (addr_len >= 2u && host[0] == '[' && host[addr_len - 1] == ']') {
        if (addr_len - 2u >= sizeof(bare)) {
            return false;
        }
        memcpy(bare, host + 1, addr_len - 2u);
        bare[addr_len - 2u] = '\0';
        addr = bare;
        addr_len -= 2u;
    }

    size_t need = 1u + 16u + 1u + 1u + 2u + 1u;
    if (atype == NI_VLESS_ATYPE_DOMAIN) {
        need += 1u + addr_len;
    } else if (atype == NI_VLESS_ATYPE_IPV4) {
        need += 4u;
    } else {
        need += 16u;
    }
    if (cap < need) {
        return false;
    }

    size_t o = 0;
    out[o++] = NI_VLESS_VERSION;
    memcpy(out + o, id, 16);
    o += 16;
    out[o++] = 0; /* addon length: no addons */
    out[o++] = NI_VLESS_CMD_TCP;
    out[o++] = (uint8_t)(port >> 8);
    out[o++] = (uint8_t)(port & 0xFF);
    out[o++] = (uint8_t)atype;
    if (atype == NI_VLESS_ATYPE_DOMAIN) {
        out[o++] = (uint8_t)addr_len;
        memcpy(out + o, addr, addr_len);
        o += addr_len;
    } else if (atype == NI_VLESS_ATYPE_IPV4) {
        if (!split_ipv4(addr, out + o)) {
            return false;
        }
        o += 4;
    } else {
        if (!split_ipv6(addr, out + o)) {
            return false;
        }
        o += 16;
    }
    *out_len = o;
    return true;
}

size_t ni_vless_response_need(const uint8_t *seen, size_t seen_len)
{
    if (seen == NULL || seen_len == 0) {
        return 2; /* must read at least version + addon_len */
    }
    if (seen[0] != NI_VLESS_VERSION) {
        return 0; /* not a VLESS reply */
    }
    if (seen_len < 2) {
        return 2;
    }
    return 2u + (size_t)seen[1];
}

/* ------------------------------------------------------------------------- */
/* WebSocket upgrade                                                         */
/* ------------------------------------------------------------------------- */

size_t ni_vless_ws_request(const char *host_header, const char *path,
                           const char *ws_key, uint8_t *out, size_t cap)
{
    if (host_header == NULL || host_header[0] == '\0' || ws_key == NULL ||
        ws_key[0] == '\0' || out == NULL) {
        return 0;
    }
    if (path == NULL || path[0] == '\0') {
        path = "/";
    }
    /* A path must start with '/'. A URI whose ws_path omitted the leading
     * slash (e.g. "ws") means that path, not the site root — prefix it
     * instead of silently throwing it away (which 404s an obscure-to-debug
     * way). NI_VLESS_WS_PATH_MAX leaves room for the extra '/'. */
    char prefixed[NI_VLESS_WS_PATH_MAX + 1];
    const char *spath = path;
    if (path[0] != '/') {
        snprintf(prefixed, sizeof(prefixed), "/%s", path);
        spath = prefixed;
    }
    /* Build through a bounded staging buffer so a too-small `cap` is detected
     * before anything is written. */
    char req[NI_VLESS_WS_REQ_MAX];
    const int n = snprintf(req, sizeof(req),
                           "GET %s HTTP/1.1\r\n"
                           "Host: %s\r\n"
                           "Upgrade: websocket\r\n"
                           "Connection: Upgrade\r\n"
                           "Sec-WebSocket-Key: %s\r\n"
                           "Sec-WebSocket-Version: 13\r\n"
                           "\r\n",
                           spath, host_header, ws_key);
    if (n <= 0 || (size_t)n >= sizeof(req) || (size_t)n > cap) {
        return 0;
    }
    memcpy(out, req, (size_t)n);
    return (size_t)n;
}

/* Case-insensitive "does `line` start with `prefix`". */
static const char *memmem_local(const char *hay, size_t hay_len, const char *needle,
                                size_t needle_len)
{
    if (needle_len == 0 || hay_len < needle_len) {
        return NULL;
    }
    for (size_t i = 0; i + needle_len <= hay_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

static bool starts_ci(const char *line, const char *prefix)
{
    while (*prefix != '\0') {
        char a = *line++;
        char b = *prefix++;
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

bool ni_vless_ws_accept_ok(const char *response, size_t len, const char *ws_key)
{
    if (response == NULL || len == 0 || ws_key == NULL) {
        return false;
    }
    /* Status line must be a 101. */
    if (len < 12u || !starts_ci(response, "HTTP/1.1 101")) {
        return false;
    }
    /* Expected accept value: base64(SHA1(key + GUID)). */
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    sha1_t s;
    sha1_init(&s);
    sha1_update(&s, (const uint8_t *)ws_key, strlen(ws_key));
    sha1_update(&s, (const uint8_t *)guid, sizeof(guid) - 1u);
    uint8_t digest[20];
    sha1_final(&s, digest);
    char expect[40];
    if (b64_encode(digest, sizeof(digest), expect, sizeof(expect)) == 0) {
        return false;
    }

    /* Find the header only in the header block (never in a body). */
    static const char name[] = "sec-websocket-accept:";
    const char *hend = memmem_local(response, len, "\r\n\r\n", 4);
    const size_t hlen = hend != NULL ? (size_t)(hend - response) : len;
    const char *search_end = response + hlen;
    for (const char *p = response; p + 2 < search_end; p++) {
        if (p[0] != '\r' || p[1] != '\n' || !starts_ci(p + 2, name)) {
            continue;
        }
        /* Step past "\r\n" + the header name. Off-by-one here reads into the
         * accept value, so the compare must start exactly at the value. */
        p += 2 + sizeof(name) - 1u;
        while (p < search_end && (*p == ' ' || *p == '\t')) {
            p++;
        }
        const size_t want = strlen(expect);
        return (size_t)(search_end - p) >= want && memcmp(p, expect, want) == 0;
    }
    return false;
}

size_t ni_vless_ws_frame(const uint8_t *payload, size_t len, uint8_t mask[4],
                         uint8_t *out, size_t cap)
{
    if (mask == NULL || out == NULL) {
        return 0;
    }
    /* Client frames must be masked (RFC 6455 §5.1) and payloads here are small
     * (an HTTP request), so only the 7-bit length form is supported: no 64-bit
     * length, and 126/127 make the frame invalid. */
    if (len > 125u) {
        return 0;
    }
    const size_t need = 2u + 4u + len;
    if (cap < need) {
        return 0;
    }
    out[0] = 0x82; /* FIN + opcode 2 (binary) */
    out[1] = (uint8_t)(0x80 | len); /* MASK set */
    memcpy(out + 2, mask, 4);
    for (size_t i = 0; i < len; i++) {
        out[6 + i] = (uint8_t)(payload != NULL ? (payload[i] ^ mask[i & 3u]) : mask[i & 3u]);
    }
    return need;
}
