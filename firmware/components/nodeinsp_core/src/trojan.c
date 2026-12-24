/* Trojan request framing (stage 3, p3_trojan). Pure C, allocation-free.
 * See trojan.h for the wire format.
 *
 * SHA-224 is implemented here rather than taken from mbedTLS for the same
 * reason as the SHA-1 in vless.c: this module must build and test without
 * ESP-IDF. It is used to derive the Trojan password hash, which is a protocol
 * requirement (the password itself is never sent), not a security boundary we
 * choose — Trojan's own design assumes TLS already protects the channel.
 */
#include "nodeinsp/trojan.h"

#include <string.h>

#include "nodeinsp/vless.h" /* ni_socks_addr_encode: one address encoder */

/* ------------------------------------------------------------------------- */
/* SHA-224 (FIPS 180-4): SHA-256 with different IV and a 28-byte truncation  */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t buf[64];
    size_t used;
} sha256_t;

static uint32_t rotr32(uint32_t v, unsigned n)
{
    return (v >> n) | (v << (32 - n));
}

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static void sha256_block(sha256_t *s, const uint8_t blk[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    uint32_t e = s->h[4], f = s->h[5], g = s->h[6], hh = s->h[7];
    for (int i = 0; i < 64; i++) {
        const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
    s->h[5] += f;
    s->h[6] += g;
    s->h[7] += hh;
}

static void sha224_init(sha256_t *s)
{
    /* SHA-224 IV (FIPS 180-4 §5.3.2), distinct from SHA-256's. */
    s->h[0] = 0xc1059ed8u;
    s->h[1] = 0x367cd507u;
    s->h[2] = 0x3070dd17u;
    s->h[3] = 0xf70e5939u;
    s->h[4] = 0xffc00b31u;
    s->h[5] = 0x68581511u;
    s->h[6] = 0x64f98fa7u;
    s->h[7] = 0xbefa4fa4u;
    s->bits = 0;
    s->used = 0;
}

static void sha224_update(sha256_t *s, const uint8_t *p, size_t n)
{
    s->bits += (uint64_t)n * 8u;
    while (n > 0) {
        const size_t take = (64u - s->used) < n ? (64u - s->used) : n;
        memcpy(s->buf + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
        if (s->used == 64u) {
            sha256_block(s, s->buf);
            s->used = 0;
        }
    }
}

static void sha224_final(sha256_t *s, uint8_t out[28])
{
    const uint64_t bits = s->bits;
    uint8_t pad = 0x80;
    sha224_update(s, &pad, 1);
    uint8_t zero = 0;
    while (s->used != 56u) {
        sha224_update(s, &zero, 1);
    }
    uint8_t len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (uint8_t)(bits >> (56 - i * 8));
    }
    sha224_update(s, len, 8);
    for (int i = 0; i < 7; i++) {
        out[i * 4] = (uint8_t)(s->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)s->h[i];
    }
}

bool ni_trojan_hash_hex(const char *password, char out[57], size_t out_cap)
{
    if (password == NULL || out == NULL || out_cap < NI_TROJAN_HASH_HEX + 1u) {
        return false;
    }
    if (password[0] == '\0') {
        /* An empty password cannot authenticate: refuse instead of sending a
         * hash the server is guaranteed to reject. */
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    sha256_t s;
    sha224_init(&s);
    sha224_update(&s, (const uint8_t *)password, strlen(password));
    uint8_t d[28];
    sha224_final(&s, d);
    for (size_t i = 0; i < 28; i++) {
        out[i * 2] = hex[d[i] >> 4];
        out[i * 2 + 1] = hex[d[i] & 0x0F];
    }
    out[NI_TROJAN_HASH_HEX] = '\0';
    return true;
}

/* ------------------------------------------------------------------------- */
/* request header                                                            */
/* ------------------------------------------------------------------------- */

/* The address type byte Trojan uses for a host. Deliberately separate from the
 * VLESS table: SOCKS5 (Trojan) numbers IPv4=1, domain=3, IPv6=4, while VLESS
 * numbers domain=2. A single shared table would be wrong for one of them. */
static uint8_t trojan_atyp_for(const char *host)
{
    /* Reuse the VLESS *classification* (which family is this?), then map to the
     * SOCKS5 numbering. Classification and encoding are different concerns. */
    switch (ni_vless_atype_for(host)) {
    case NI_VLESS_ATYPE_IPV4:
        return NI_TROJAN_ATYP_IPV4;
    case NI_VLESS_ATYPE_DOMAIN:
        return NI_TROJAN_ATYP_DOMAIN;
    case NI_VLESS_ATYPE_IPV6:
        return NI_TROJAN_ATYP_IPV6;
    default:
        return 0;
    }
}

bool ni_trojan_build_header(const char *password, const char *host, uint16_t port,
                            uint8_t *out, size_t cap, size_t *out_len)
{
    if (password == NULL || host == NULL || out == NULL || out_len == NULL ||
        port == 0) {
        return false;
    }
    char hash[NI_TROJAN_HASH_HEX + 1];
    if (!ni_trojan_hash_hex(password, hash, sizeof(hash))) {
        return false;
    }
    const uint8_t atyp = trojan_atyp_for(host);
    if (atyp == 0) {
        return false;
    }

    /* Encode the address body once (shared encoder), then assemble the frame
     * around it. Doing it in this order means the size check sees the real
     * address length instead of guessing from the host string. */
    uint8_t addr[1u + 255u];
    size_t addr_len = 0;
    if (!ni_socks_addr_encode(host, addr, sizeof(addr), &addr_len)) {
        return false;
    }

    const size_t need = NI_TROJAN_HASH_HEX + 2u + 1u + 1u + addr_len + 2u + 2u;
    if (cap < need) {
        return false;
    }

    size_t o = 0;
    memcpy(out + o, hash, NI_TROJAN_HASH_HEX);
    o += NI_TROJAN_HASH_HEX;
    out[o++] = '\r';
    out[o++] = '\n';
    out[o++] = NI_TROJAN_CMD_CONNECT;
    out[o++] = atyp;
    memcpy(out + o, addr, addr_len);
    o += addr_len;
    out[o++] = (uint8_t)(port >> 8);
    out[o++] = (uint8_t)(port & 0xFF);
    out[o++] = '\r';
    out[o++] = '\n';
    *out_len = o;
    return true;
}

size_t ni_trojan_response_need_atyp(uint8_t atyp)
{
    /* Bytes still to read *after* the ATYP byte: address + 2-byte port. A
     * domain needs its length byte first, so that case returns the minimum (1
     * length byte) and the caller re-reads. */
    switch (atyp) {
    case NI_TROJAN_ATYP_IPV4:
        return 4u + 2u;
    case NI_TROJAN_ATYP_DOMAIN:
        return 1u; /* length byte; use ni_trojan_response_need() after it */
    case NI_TROJAN_ATYP_IPV6:
        return 16u + 2u;
    default:
        return 0; /* not Trojan */
    }
}

size_t ni_trojan_response_need(uint8_t atyp, uint8_t domain_len)
{
    switch (atyp) {
    case NI_TROJAN_ATYP_IPV4:
        return 4u + 2u;
    case NI_TROJAN_ATYP_DOMAIN:
        if (domain_len == 0) {
            return 0; /* a zero-length domain is not a header we can trust */
        }
        return (size_t)domain_len + 2u;
    case NI_TROJAN_ATYP_IPV6:
        return 16u + 2u;
    default:
        return 0;
    }
}
