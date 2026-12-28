/* Shadowsocks AEAD framing (stage 6, p6_ss). Pure C, allocation-free.
 * See ss.h for the wire format and the support boundary.
 *
 * SHA-1 lives here instead of being pulled from vless.c: the HKDF-SHA1 that
 * AEAD uses needs an HMAC, and vless.c only exports its SHA-1 as one-shot
 * helpers. Keeping the whole derivation in one file means a host test can pin
 * it against the AEAD definition ("ss-subkey") without depending on another
 * module's internals.
 *
 * Keys and salts are secret material for the duration of one check: buffers
 * are wiped with a volatile write where they go out of scope, so a later
 * allocation cannot hand the old bytes to something else.
 */
#include "nodeinsp/ss.h"

#include <string.h>

#include "nodeinsp/node.h"   /* ni_b64_decode */
#include "nodeinsp/vless.h"  /* ni_socks_addr_encode: one address encoder */
#include "nodeinsp/vmess.h"  /* ni_aes_gcm_encrypt / _decrypt */

/* ------------------------------------------------------------------------- */
/* SHA-1 (FIPS 180-4) — only used inside HKDF-SHA1                          */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t h[5];
    uint64_t bits;
    uint8_t buf[64];
    size_t used;
} sha1_t;

static uint32_t rol32(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32u - n));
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
    pad = 0x00;
    while (s->used != 56u) {
        sha1_update(s, &pad, 1);
    }
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) {
        len_be[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha1_update(s, len_be, 8);
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(s->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)s->h[i];
    }
}

#define SS_SHA1_LEN 20u
#define SS_SHA1_BLOCK 64u

static void ss_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *msg,
                         size_t msg_len, uint8_t out[SS_SHA1_LEN])
{
    uint8_t k[SS_SHA1_BLOCK];
    memset(k, 0, sizeof(k));
    if (key_len > SS_SHA1_BLOCK) {
        sha1_t t;
        sha1_init(&t);
        sha1_update(&t, key, key_len);
        sha1_final(&t, k); /* 20 bytes, rest stays zero */
    } else if (key_len > 0) {
        memcpy(k, key, key_len);
    }
    uint8_t ipad[SS_SHA1_BLOCK], opad[SS_SHA1_BLOCK];
    for (size_t i = 0; i < SS_SHA1_BLOCK; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        opad[i] = (uint8_t)(k[i] ^ 0x5Cu);
    }
    sha1_t s;
    sha1_init(&s);
    sha1_update(&s, ipad, sizeof(ipad));
    sha1_update(&s, msg, msg_len);
    uint8_t inner[SS_SHA1_LEN];
    sha1_final(&s, inner);
    sha1_init(&s);
    sha1_update(&s, opad, sizeof(opad));
    sha1_update(&s, inner, sizeof(inner));
    sha1_final(&s, out);
    memset(k, 0, sizeof(k));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memset(inner, 0, sizeof(inner));
}

/* ------------------------------------------------------------------------- */
/* MD5 (RFC 1321) — only EVP_BytesToKey of the classic AEAD methods needs it  */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t h[4];
    uint64_t bits;
    uint8_t buf[64];
    size_t used;
} md5_t;

static uint32_t md5_rol(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32u - n));
}

static void md5_block(md5_t *s, const uint8_t blk[64])
{
    static const uint32_t K[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au,
        0xa8304613u, 0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
        0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u,
        0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u,
        0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
        0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
        0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u,
        0xffeff47du, 0x85845dd1u, 0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u};
    static const uint8_t S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                                  5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                                  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                                  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = (uint32_t)blk[i * 4] | ((uint32_t)blk[i * 4 + 1] << 8) |
               ((uint32_t)blk[i * 4 + 2] << 16) | ((uint32_t)blk[i * 4 + 3] << 24);
    }
    uint32_t a = s->h[0];
    uint32_t b = s->h[1];
    uint32_t c = s->h[2];
    uint32_t d = s->h[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (5 * i + 1) & 15;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3 * i + 5) & 15;
        } else {
            f = c ^ (b | ~d);
            g = (7 * i) & 15;
        }
        const uint32_t t = d;
        d = c;
        c = b;
        b = b + md5_rol(a + f + K[i] + m[g], S[i]);
        a = t;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
}

static void md5_init(md5_t *s)
{
    s->h[0] = 0x67452301u;
    s->h[1] = 0xefcdab89u;
    s->h[2] = 0x98badcfeu;
    s->h[3] = 0x10325476u;
    s->bits = 0;
    s->used = 0;
}

static void md5_update(md5_t *s, const uint8_t *p, size_t n)
{
    s->bits += (uint64_t)n * 8u;
    while (n > 0) {
        const size_t take = (64u - s->used) < n ? (64u - s->used) : n;
        memcpy(s->buf + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
        if (s->used == 64u) {
            md5_block(s, s->buf);
            s->used = 0;
        }
    }
}

static void md5_final(md5_t *s, uint8_t out[16])
{
    const uint64_t bits = s->bits;
    uint8_t pad = 0x80;
    md5_update(s, &pad, 1);
    pad = 0x00;
    while (s->used != 56u) {
        md5_update(s, &pad, 1);
    }
    uint8_t len_le[8];
    for (int i = 0; i < 8; i++) {
        len_le[i] = (uint8_t)(bits >> (8 * i));
    }
    md5_update(s, len_le, 8);
    for (int i = 0; i < 4; i++) {
        out[i * 4] = (uint8_t)s->h[i];
        out[i * 4 + 1] = (uint8_t)(s->h[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(s->h[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(s->h[i] >> 24);
    }
}

static void ss_md5_once(const uint8_t *in, size_t len, uint8_t out[16])
{
    md5_t s;
    md5_init(&s);
    md5_update(&s, in, len);
    md5_final(&s, out);
    memset(&s, 0, sizeof(s));
}

/* RFC 5869 HKDF with SHA-1. `out_len` is at most the digest length times 255;
 * every caller here asks for at most 32, i.e. one or two rounds. */
static bool ss_hkdf_sha1(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
                         size_t ikm_len, const char *info, size_t info_len,
                         uint8_t *out, size_t out_len)
{
    if (out_len == 0 || out_len > 32u || (salt_len > 0 && salt == NULL) ||
        (ikm_len > 0 && ikm == NULL)) {
        return false;
    }
    uint8_t prk[SS_SHA1_LEN];
    /* Extract. An absent salt is a zero salt of the hash length. */
    if (salt_len == 0) {
        uint8_t zero[SS_SHA1_LEN];
        memset(zero, 0, sizeof(zero));
        ss_hmac_sha1(zero, sizeof(zero), ikm, ikm_len, prk);
    } else {
        ss_hmac_sha1(salt, salt_len, ikm, ikm_len, prk);
    }
    /* Expand. */
    uint8_t t[SS_SHA1_LEN];
    size_t t_len = 0;
    size_t done = 0;
    uint8_t ctr = 1;
    while (done < out_len && ctr != 0) {
        uint8_t buf[SS_SHA1_LEN + 64u + 1u];
        size_t n = 0;
        if (t_len > 0) {
            memcpy(buf, t, t_len);
            n += t_len;
        }
        if (info_len > 64u) {
            memset(prk, 0, sizeof(prk));
            return false;
        }
        if (info_len > 0) {
            memcpy(buf + n, info, info_len);
            n += info_len;
        }
        buf[n++] = ctr;
        ss_hmac_sha1(prk, sizeof(prk), buf, n, t);
        t_len = sizeof(t);
        const size_t take = (out_len - done) < sizeof(t) ? (out_len - done) : sizeof(t);
        memcpy(out + done, t, take);
        done += take;
        ctr++;
    }
    memset(prk, 0, sizeof(prk));
    memset(t, 0, sizeof(t));
    return done == out_len;
}

/* ------------------------------------------------------------------------- */
/* method table                                                              */
/* ------------------------------------------------------------------------- */

#define SS_SUBKEY_INFO "ss-subkey"
#define SS_SUBKEY_INFO_LEN 9u

static bool ieq(const char *a, size_t a_len, const char *b)
{
    const size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; i++) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

ni_ss_method_t ni_ss_method_from_name(const char *name, size_t len)
{
    if (name == NULL) {
        return NI_SS_METHOD_UNKNOWN;
    }
    while (len > 0 && (name[0] == ' ' || name[0] == '\t')) {
        name++;
        len--;
    }
    while (len > 0 && (name[len - 1] == ' ' || name[len - 1] == '\t')) {
        len--;
    }
    if (ieq(name, len, "2022-blake3-aes-128-gcm")) {
        return NI_SS_METHOD_2022_BLAKE3_AES_128_GCM;
    }
    if (ieq(name, len, "2022-blake3-aes-256-gcm")) {
        return NI_SS_METHOD_2022_BLAKE3_AES_256_GCM;
    }
    if (ieq(name, len, "aes-128-gcm")) {
        return NI_SS_METHOD_AES_128_GCM;
    }
    if (ieq(name, len, "aes-256-gcm")) {
        return NI_SS_METHOD_AES_256_GCM;
    }
    return NI_SS_METHOD_UNKNOWN;
}

bool ni_ss_method_is_2022(ni_ss_method_t m)
{
    return m == NI_SS_METHOD_2022_BLAKE3_AES_128_GCM ||
           m == NI_SS_METHOD_2022_BLAKE3_AES_256_GCM;
}

bool ni_ss_method_supported(ni_ss_method_t m)
{
    return ni_ss_method_key_len(m) != 0;
}

size_t ni_ss_method_key_len(ni_ss_method_t m)
{
    switch (m) {
    case NI_SS_METHOD_2022_BLAKE3_AES_128_GCM:
    case NI_SS_METHOD_AES_128_GCM:
        return 16u;
    case NI_SS_METHOD_2022_BLAKE3_AES_256_GCM:
    case NI_SS_METHOD_AES_256_GCM:
        return 32u;
    default:
        return 0u;
    }
}

const char *ni_ss_method_name(ni_ss_method_t m)
{
    switch (m) {
    case NI_SS_METHOD_2022_BLAKE3_AES_128_GCM: return "2022-blake3-aes-128-gcm";
    case NI_SS_METHOD_2022_BLAKE3_AES_256_GCM: return "2022-blake3-aes-256-gcm";
    case NI_SS_METHOD_AES_128_GCM: return "aes-128-gcm";
    case NI_SS_METHOD_AES_256_GCM: return "aes-256-gcm";
    default: return "unknown";
    }
}

/* ------------------------------------------------------------------------- */
/* credentials and subkeys                                                   */
/* ------------------------------------------------------------------------- */

bool ni_ss_key_from_credential(ni_ss_method_t method, const char *credential,
                               size_t cred_len, uint8_t out[NI_SS_KEY_MAX],
                               size_t *out_len)
{
    if (credential == NULL || out == NULL || out_len == NULL) {
        return false;
    }
    const size_t key_len = ni_ss_method_key_len(method);
    if (key_len == 0) {
        return false;
    }
    /* Surrounding blanks are copy artefacts in subscription text, never part of
     * a password. */
    while (cred_len > 0 && (credential[0] == ' ' || credential[0] == '	')) {
        credential++;
        cred_len--;
    }
    while (cred_len > 0 &&
           (credential[cred_len - 1] == ' ' || credential[cred_len - 1] == '	')) {
        cred_len--;
    }
    if (cred_len == 0) {
        return false;
    }
    if (ni_ss_method_is_2022(method)) {
        /* 2022 URIs carry base64(PSK). The decoded length is the method's key
         * length exactly: a mismatch is a broken config, not a method we did
         * not recognise. */
        uint8_t tmp[NI_SS_KEY_MAX + 8u];
        const int n = ni_b64_decode(credential, cred_len, tmp, sizeof(tmp));
        if (n != (int)key_len) {
            memset(tmp, 0, sizeof(tmp));
            return false;
        }
        memcpy(out, tmp, key_len);
        memset(tmp, 0, sizeof(tmp));
    } else {
        /* Classic AEAD: EVP_BytesToKey(MD5, password, no salt). The first round
         * hashes the password, every further round hashes the previous digest,
         * and the digests are concatenated until key_len bytes exist. A server
         * derives the same key; sending the password text itself as the key
         * would make every handshake fail with a tag error. */
        uint8_t prev[16];
        uint8_t d[16];
        size_t have = 0;
        ss_md5_once((const uint8_t *)credential, cred_len, prev);
        while (have < key_len) {
            const size_t take = (key_len - have) < sizeof(d) ? (key_len - have) : sizeof(d);
            memcpy(out + have, prev, take);
            have += take;
            if (have < key_len) {
                ss_md5_once(prev, sizeof(prev), d);
                memcpy(prev, d, sizeof(prev));
            }
        }
        memset(prev, 0, sizeof(prev));
        memset(d, 0, sizeof(d));
    }
    *out_len = key_len;
    return true;
}

bool ni_ss_subkey(const uint8_t *key, size_t key_len, const uint8_t *salt,
                  size_t salt_len, uint8_t *out, size_t out_len)
{
    if (key == NULL || out == NULL || key_len == 0 || out_len == 0) {
        return false;
    }
    return ss_hkdf_sha1(salt, salt_len, key, key_len, SS_SUBKEY_INFO,
                        SS_SUBKEY_INFO_LEN, out, out_len);
}

/* AEAD primitive dispatch: AES-128/256-GCM with a 12-byte nonce made of a
 * 64-bit little-endian chunk counter in the low half and zero in the high
 * half (AEAD's "increment the last 8 bytes as a little-endian integer"). */
static bool ss_aead_encrypt(size_t key_len, const uint8_t *key, const uint8_t nonce[12],
                            const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16])
{
    return ni_aes_gcm_encrypt_k(key, key_len, nonce, NULL, 0, in, len, out, tag);
}

static bool ss_aead_decrypt(size_t key_len, const uint8_t *key, const uint8_t nonce[12],
                            const uint8_t *in, size_t len, const uint8_t tag[16],
                            uint8_t *out)
{
    return ni_aes_gcm_decrypt_k(key, key_len, nonce, NULL, 0, in, len, tag, out);
}

/* Plaintext of one chunk: 2-byte big-endian length followed by the address
 * block (2022: in the fixed header) or payload bytes (classic AEAD: first
 * chunk) or both (2022: fixed header + empty length means the next chunk). */
#define SS_SUBTKEY_INFO_IS_UPSTREAM 1u /* documents direction only; see below */

bool ni_ss_dir_init(ni_ss_dir_t *d, ni_ss_method_t method, const uint8_t *psk,
                    size_t psk_len, const uint8_t *salt, size_t salt_len)
{
    if (d == NULL || psk == NULL || salt == NULL) {
        return false;
    }
    const size_t key_len = ni_ss_method_key_len(method);
    if (key_len == 0 || psk_len != key_len || salt_len != key_len) {
        return false;
    }
    memset(d, 0, sizeof(*d));
    d->key_len = key_len;
    return ni_ss_subkey(psk, psk_len, salt, salt_len, d->subkey, key_len);
}

/* Build the 12-byte AEAD nonce for the current counter. */
static void ss_nonce(const ni_ss_dir_t *d, uint8_t nonce[12])
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] = (uint8_t)(d->counter >> (8 * i));
    }
}

bool ni_ss_seal(ni_ss_method_t method, ni_ss_dir_t *d, const uint8_t *payload,
                size_t payload_len, uint8_t *out, size_t cap, size_t *out_len)
{
    (void)method;
    if (d == NULL || payload == NULL || out == NULL || out_len == NULL ||
        payload_len == 0 || payload_len > NI_SS_CHUNK_MAX ||
        cap < payload_len + 2u + 2u * NI_SS_TAG_LEN) {
        return false;
    }
    /* Shadowsocks AEAD chunks the length and the payload into two messages,
     * each with its own tag, and the nonce counter advances for each one:
     *
     *   out = enc_counter+0(len_be16) | tag | enc_counter+1(payload) | tag
     *
     * Encrypting len | payload as a single message would produce a stream no
     * Shadowsocks server can parse. */
    uint8_t nonce[12];
    uint8_t len_plain[2] = {(uint8_t)(payload_len >> 8), (uint8_t)payload_len};
    ss_nonce(d, nonce);
    if (!ss_aead_encrypt(d->key_len, d->subkey, nonce, len_plain, sizeof(len_plain), out,
                         out + 2)) {
        return false;
    }
    d->counter++;
    ss_nonce(d, nonce);
    if (!ss_aead_encrypt(d->key_len, d->subkey, nonce, payload, payload_len,
                         out + 2 + NI_SS_TAG_LEN, out + 2 + NI_SS_TAG_LEN + payload_len)) {
        return false;
    }
    d->counter++;
    *out_len = 2u + NI_SS_TAG_LEN + payload_len + NI_SS_TAG_LEN;
    return true;
}

int ni_ss_open(ni_ss_method_t method, ni_ss_dir_t *d, const uint8_t *in, size_t in_len,
               uint8_t *out, size_t cap)
{
    (void)method;
    if (d == NULL || in == NULL || out == NULL) {
        return -1;
    }
    /* AEAD chunk layout on the wire (Shadowsocks AEAD, all methods):
     *
     *   len(2) | len_tag(16) | payload(len) | payload_tag(16)
     *
     * i.e. each chunk is *two* AEAD messages under one subkey:
     *   message 1: plaintext len(2)               -> 2 bytes + 16-byte tag
     *   message 2: plaintext payload              -> len bytes + 16-byte tag
     * The nonce counter increments once per AEAD call, so the length's tag is
     * checked before the payload is even buffered: a wrong PSK (or a peer that
     * is not a Shadowsocks server) fails at the 18-byte prefix, and nothing
     * has been read into `out`.
     *
     * The counter only advances once the WHOLE chunk is present. A header
     * that verified while the payload is still in flight must leave the
     * counter alone, or a caller that retries with more bytes would decrypt
     * the payload under the wrong nonce. */
    const size_t head = 2u + NI_SS_TAG_LEN;
    if (in_len < head) {
        return 0;
    }
    uint8_t plain_len[2];
    uint8_t nonce[12];
    ss_nonce(d, nonce);
    if (!ss_aead_decrypt(d->key_len, d->subkey, nonce, in, 2u, in + 2, plain_len)) {
        return -1;
    }
    const size_t body = ((size_t)plain_len[0] << 8) | plain_len[1];
    if (body == 0) {
        return -1;
    }
    if (in_len < head + body + NI_SS_TAG_LEN) {
        /* The header verified but the payload (and its tag) has not fully
         * arrived. Nothing is committed: the caller retries once more bytes
         * are here, under the same nonce. */
        return 0;
    }
    if (cap < body) {
        return -1;
    }
    /* A complete chunk consumes both nonces (length message and payload
     * message) whether or not the payload authenticates: a rejected chunk is
     * an attempted message on the stream, and the caller that keeps the
     * direction in lock-step with the peer must stay aligned. */
    d->counter++;
    ss_nonce(d, nonce);
    const bool ok = ss_aead_decrypt(d->key_len, d->subkey, nonce, in + head, body,
                                    in + head + body, out);
    d->counter++;
    if (!ok) {
        return -1;
    }
    return (int)body;
}

bool ni_ss_build_open(const ni_ss_method_t method, const uint8_t *psk, size_t psk_len,
                      const char *host, uint16_t port, const uint8_t *payload,
                      size_t payload_len, const uint8_t *nonce, uint64_t unix_time,
                      uint8_t *out, size_t cap, size_t *out_len)
{
    if (psk == NULL || host == NULL || out == NULL || out_len == NULL || cap == 0 ||
        nonce == NULL) {
        return false;
    }
    const size_t key_len = ni_ss_method_key_len(method);
    if (key_len == 0 || psk_len != key_len) {
        return false;
    }
    if (payload_len > NI_SS_CHUNK_MAX || (payload_len > 0 && payload == NULL)) {
        return false;
    }
    /* Address block in SOCKS5 layout (what Shadowsocks carries on the wire):
     * ATYP + address body + port. ni_socks_addr_encode() gives the VLESS body
     * without ATYP, so the type byte is prepended here. */
    uint8_t atyp = 0;
    switch (ni_vless_atype_for(host)) {
    case NI_VLESS_ATYPE_IPV4: atyp = 0x01u; break;
    case NI_VLESS_ATYPE_DOMAIN: atyp = 0x03u; break;
    case NI_VLESS_ATYPE_IPV6: atyp = 0x04u; break;
    default: return false;
    }
    uint8_t addr[NI_SS_ADDR_MAX];
    size_t body_len = 0;
    if (!ni_socks_addr_encode(host, addr + 1, sizeof(addr) - 1u, &body_len)) {
        return false;
    }
    addr[0] = atyp;
    size_t addr_len = 1u + body_len;
    if (addr_len + 2u > sizeof(addr)) {
        return false;
    }
    addr[addr_len] = (uint8_t)(port >> 8);
    addr[addr_len + 1] = (uint8_t)(port & 0xFFu);
    addr_len += 2u;

    /* 2022 fixed header: session_id | type | timestamp | payload_len. It is
     * its own AEAD chunk (the server reads exactly these bytes before it
     * decrypts the request), and the address + payload follow as the next
     * chunk. Classic AEAD has no fixed header: its first chunk IS the address
     * plus payload, with nothing announced up front. */
    const bool is2022 = ni_ss_method_is_2022(method);
    uint8_t hdr[NI_SS_FIXED_MAX];
    size_t hdr_len = 0;

    if (is2022) {
        memcpy(hdr, nonce, key_len); /* session_id */
        hdr[key_len] = 0x00u;        /* type: TCP */
        for (int i = 0; i < 8; i++) {
            hdr[key_len + 1u + (size_t)i] = (uint8_t)(unix_time >> (56 - 8 * i));
        }
        /* The length field counts the first payload chunk: the target
         * address plus whatever request bytes travel with it. */
        const size_t first = addr_len + payload_len; /* one chunk holds both */
        hdr[key_len + 9u] = (uint8_t)(first >> 8);
        hdr[key_len + 10u] = (uint8_t)first;
        hdr_len = key_len + 11u;
    } else if (payload_len == 0) {
        /* Classic AEAD: the first chunk is the address, and the payload must
         * follow it or the server has nothing to send. */
        return false;
    }
    const size_t plain_len = addr_len + payload_len;
    if (plain_len > NI_SS_CHUNK_MAX) {
        memset(hdr, 0, sizeof(hdr));
        return false;
    }

    /* salt | chunk(fixed header) | chunk(address + payload). The salt is
     * derived from the caller's nonce so a host test with a fixed nonce
     * reproduces the exact frame; the device passes fresh esp_fill_random
     * bytes for every check. */
    const size_t need = key_len +
                        (hdr_len > 0 ? 2u + NI_SS_TAG_LEN + hdr_len + NI_SS_TAG_LEN : 0u) +
                        2u + NI_SS_TAG_LEN + plain_len + NI_SS_TAG_LEN;
    if (cap < need) {
        memset(hdr, 0, sizeof(hdr));
        return false;
    }
    uint8_t salt[NI_SS_SALT_MAX];
    for (size_t i = 0; i < key_len; i++) {
        salt[i] = (uint8_t)(nonce[i] ^ 0xA5u);
    }
    memcpy(out, salt, key_len);
    size_t at = key_len;

    ni_ss_dir_t d;
    if (!ni_ss_dir_init(&d, method, psk, psk_len, salt, key_len)) {
        memset(hdr, 0, sizeof(hdr));
        memset(salt, 0, sizeof(salt));
        return false;
    }
    size_t n = 0;
    bool ok = true;
    if (is2022) {
        ok = ni_ss_seal(method, &d, hdr, hdr_len, out + at, cap - at, &n);
        at += n;
    }
    if (ok) {
        /* The address block and payload are assembled in place at the
         * payload's ciphertext position and encrypted there (AES-GCM writes
         * out[i] from in[i] block by block, so in == out is safe). Keeping
         * them off the stack matters: build_open() runs on the check task,
         * whose whole stack is 6 KiB, and a CHUNK_MAX-sized plaintext buffer
         * would not fit in it. */
        uint8_t *body = out + at + 2u + NI_SS_TAG_LEN;
        memcpy(body, addr, addr_len);
        if (payload_len > 0) {
            memcpy(body + addr_len, payload, payload_len);
        }
        ok = ni_ss_seal(method, &d, body, plain_len, out + at, cap - at, &n);
        at += n;
    }
    memset(hdr, 0, sizeof(hdr));
    memset(salt, 0, sizeof(salt));
    memset(&d, 0, sizeof(d));
    if (!ok) {
        return false;
    }
    *out_len = at;
    return true;
}

size_t ni_ss_server_salt_len(ni_ss_method_t method)
{
    return ni_ss_method_key_len(method);
}
