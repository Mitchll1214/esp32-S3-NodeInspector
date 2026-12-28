/* VMess AEAD framing (stage 5, p5_vmess). Pure C, allocation-free.
 * See vmess.h for the wire format and for what is and is not supported.
 *
 * The primitives (SHA-256, AES, GCM) are implemented here rather than taken from
 * mbedTLS for the same reason as the SHA-1/SHA-224 in the VLESS/Trojan modules:
 * this code must build and unit-test on a host with only a C compiler. AES-NI is
 * not needed at the throughput this device checks nodes at — a few hundred bytes
 * per check, once per node per cycle.
 */
#include "nodeinsp/vmess.h"

#include <string.h>

#include "nodeinsp/vless.h"

/* ------------------------------------------------------------------------- */
/* SHA-256 (FIPS 180-4) — HKDF, KDF16 and the key-hash steps                  */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t buf[64];
    size_t used;
} sha256_ctx;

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

static void sha256_block(sha256_ctx *s, const uint8_t blk[64])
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
        const uint32_t ch = (e & f) ^ (~e & g);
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

static void sha256_init(sha256_ctx *s)
{
    static const uint32_t init[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(s->h, init, sizeof(init));
    s->bits = 0;
    s->used = 0;
}

static void sha256_update(sha256_ctx *s, const uint8_t *p, size_t n)
{
    if (p == NULL || n == 0) {
        return;
    }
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

static void sha256_final(sha256_ctx *s, uint8_t out[32])
{
    const uint64_t bits = s->bits;
    const uint8_t pad0 = 0x80;
    sha256_update(s, &pad0, 1);
    const uint8_t zero = 0;
    while (s->used != 56u) {
        sha256_update(s, &zero, 1);
    }
    uint8_t len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (uint8_t)(bits >> (56 - i * 8));
    }
    /* Writing the length must not feed back into the counter. */
    s->bits = bits;
    memcpy(s->buf + s->used, len, 8);
    s->used = 64;
    sha256_block(s, s->buf);
    s->used = 0;
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(s->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)s->h[i];
    }
}

void ni_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    sha256_ctx s;
    sha256_init(&s);
    sha256_update(&s, data, len);
    sha256_final(&s, out);
}

/* HMAC-SHA256 (RFC 2104), the PRF behind both HKDF and KDF16. */
static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                        size_t msg_len, uint8_t out[32])
{
    uint8_t k[64];
    memset(k, 0, sizeof(k));
    if (key_len > 64u) {
        ni_sha256(key, key_len, k);
    } else if (key != NULL && key_len > 0) {
        memcpy(k, key, key_len);
    }
    uint8_t pad[64];
    sha256_ctx s;
    for (int i = 0; i < 64; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x36);
    }
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, msg, msg_len);
    uint8_t inner[32];
    sha256_final(&s, inner);
    for (int i = 0; i < 64; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, inner, 32);
    sha256_final(&s, out);
}

/* ------------------------------------------------------------------------- */
/* KDF                                                                        */
/* ------------------------------------------------------------------------- */

/* The prefix every VMess key is derived through. Not configuration: a typo here
 * makes every server reject the frame silently. */
static const char VMESS_KDF_PREFIX[] = "VMess AEAD KDF";

bool ni_vmess_hkdf_sha256(const uint8_t *key, size_t key_len, const uint8_t *salt,
                          size_t salt_len, const uint8_t *info, size_t info_len,
                          uint8_t *out, size_t out_len)
{
    if (out == NULL || out_len == 0 || out_len > 32u) {
        return false;
    }
    /* Extract: PRK = HMAC(salt, key), with a zero salt of hash length. */
    static const uint8_t zero_salt[32] = {0};
    uint8_t prk[32];
    if (salt == NULL || salt_len == 0) {
        hmac_sha256(zero_salt, sizeof(zero_salt), key, key_len, prk);
    } else {
        hmac_sha256(salt, salt_len, key, key_len, prk);
    }
    /* Expand: T(1) = HMAC(PRK, info | 0x01); one round covers <= 32 bytes. */
    uint8_t msg[256];
    if (info_len > sizeof(msg) - 1u) {
        return false;
    }
    if (info_len > 0) {
        if (info == NULL) {
            return false;
        }
        memcpy(msg, info, info_len);
    }
    msg[info_len] = 0x01;
    uint8_t okm[32];
    hmac_sha256(prk, sizeof(prk), msg, info_len + 1u, okm);
    memcpy(out, okm, out_len);
    return true;
}

bool ni_vmess_kdf16(const uint8_t *seed, size_t seed_len, const uint8_t *salt,
                    size_t salt_len, const uint8_t *path, size_t path_len,
                    uint8_t out[NI_VMESS_KEY_LEN])
{
    if (out == NULL || path == NULL || path_len == 0) {
        return false;
    }
    if (seed_len > 0 && seed == NULL) {
        return false;
    }
    uint8_t prk[32];
    if (salt == NULL || salt_len == 0) {
        hmac_sha256((const uint8_t *)VMESS_KDF_PREFIX, sizeof(VMESS_KDF_PREFIX) - 1u, seed,
                    seed_len, prk);
    } else {
        hmac_sha256(salt, salt_len, seed, seed_len, prk);
    }
    uint8_t mac[32];
    hmac_sha256(prk, sizeof(prk), path, path_len, mac);
    memcpy(out, mac, NI_VMESS_KEY_LEN);
    return true;
}

/* ------------------------------------------------------------------------- */
/* AES                                                                        */
/* ------------------------------------------------------------------------- */

static const uint8_t AES_SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

typedef struct {
    uint8_t rk[240]; /* AES-256: 15 round keys x 16 bytes */
    int rounds;
} aes_ctx;

static void aes_key_expand(aes_ctx *c, const uint8_t *key, size_t key_len)
{
    const int nk = (int)(key_len / 4u);
    c->rounds = nk + 6;
    memcpy(c->rk, key, key_len);
    uint8_t rcon = 0x01;
    for (int i = nk; i < 4 * (c->rounds + 1); i++) {
        uint8_t t[4];
        memcpy(t, c->rk + (i - 1) * 4, 4);
        if (i % nk == 0) {
            const uint8_t tmp = t[0];
            t[0] = AES_SBOX[t[1]];
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {
            for (int j = 0; j < 4; j++) {
                t[j] = AES_SBOX[t[j]];
            }
        }
        for (int j = 0; j < 4; j++) {
            c->rk[i * 4 + j] = (uint8_t)(c->rk[(i - nk) * 4 + j] ^ t[j]);
        }
    }
}

static void aes_encrypt_block(const aes_ctx *c, const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    memcpy(s, in, 16);
    for (int i = 0; i < 16; i++) {
        s[i] ^= c->rk[i];
    }
    for (int round = 1; round <= c->rounds; round++) {
        for (int i = 0; i < 16; i++) {
            s[i] = AES_SBOX[s[i]];
        }
        /* ShiftRows: the state is column-major, s[4 * col + row]. */
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[3]; s[3] = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = t;
        if (round != c->rounds) {
            for (int col = 0; col < 4; col++) {
                uint8_t *p = s + col * 4;
                const uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                const uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                p[0] ^= (uint8_t)(all ^ xtime((uint8_t)(a0 ^ a1)));
                p[1] ^= (uint8_t)(all ^ xtime((uint8_t)(a1 ^ a2)));
                p[2] ^= (uint8_t)(all ^ xtime((uint8_t)(a2 ^ a3)));
                p[3] ^= (uint8_t)(all ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
        for (int i = 0; i < 16; i++) {
            s[i] ^= c->rk[round * 16 + i];
        }
    }
    memcpy(out, s, 16);
}

bool ni_aes_block_encrypt(const uint8_t *key, size_t key_len, const uint8_t in[16],
                          uint8_t out[16])
{
    if (key == NULL || in == NULL || out == NULL) {
        return false;
    }
    if (key_len != 16u && key_len != 24u && key_len != 32u) {
        return false;
    }
    aes_ctx c;
    aes_key_expand(&c, key, key_len);
    aes_encrypt_block(&c, in, out);
    return true;
}

/* Run `len` bytes of CFB128 through an open cipher context.
 *
 * CFB128: C_i = P_i ^ E(CB_i), and the ciphertext *is* the next feedback
 * register. Encrypt and decrypt produce the same keystream, but they feed the
 * register differently:
 *
 *   encrypt  P -> C, register  <- C   (the byte just written)
 *   decrypt  C -> P, register  <- C   (the byte just read)
 *
 * So the register always takes the ciphertext; which of the two that is depends
 * on the direction, and it cannot be recovered from the buffer after the in-place
 * XOR (that would need the plaintext on encrypt, the ciphertext on decrypt).
 * Both are captured before the write.
 *
 * A short block shifts the unused tail of the keystream into the register (the
 * reference implementation's padding rule), so a 2-byte run leaves a register
 * the next run continues from. */
static void cfb128_feed(aes_ctx *c, uint8_t cb[16], uint8_t *buf, size_t len, bool encrypt)
{
    uint8_t stream[16];
    for (size_t i = 0; i < len; i += 16) {
        aes_encrypt_block(c, cb, stream);
        const size_t n = (len - i) < 16u ? (len - i) : 16u;
        for (size_t j = 0; j < n; j++) {
            const uint8_t in = buf[i + j];
            buf[i + j] = (uint8_t)(in ^ stream[j]);
            cb[j] = encrypt ? buf[i + j] : in;
        }
        for (size_t j = n; j < 16u; j++) {
            cb[j] = stream[j];
        }
    }
}

void ni_aes_cfb128(const uint8_t *key, size_t key_len, const uint8_t iv[16],
                   uint8_t *buf, size_t len, bool encrypt)
{
    if (key == NULL || iv == NULL || buf == NULL || len == 0) {
        return;
    }
    if (key_len != 16u && key_len != 24u && key_len != 32u) {
        return;
    }
    (void)encrypt; /* CFB128 encrypt and decrypt are the same operation. */
    aes_ctx c;
    aes_key_expand(&c, key, key_len);
    uint8_t cb[16];
    memcpy(cb, iv, 16);
    cfb128_feed(&c, cb, buf, len, encrypt);
}

bool ni_aes_cfb128_fields(const uint8_t *hdr_key, const uint8_t hdr_iv[16],
                          const uint8_t *len_key, const uint8_t len_iv[16],
                          uint8_t *head, size_t head_len, uint8_t *body, size_t body_len,
                          bool encrypt)
{
    if (hdr_key == NULL || hdr_iv == NULL || len_key == NULL || len_iv == NULL ||
        head == NULL || body == NULL || head_len == 0 || body_len == 0) {
        return false;
    }
    /* VMess AEAD header, exactly as v2ray-core writes it
     * (proxy/vmess/aead/authid.go, CreateHeader):
     *
     *   cipher := CFB(header_key, header_iv)      // the object is created once
     *   cipher.SetKey(length_key)                 // then re-keyed ...
     *   cipher.SetIV(length_iv)                   // ... for the length field
     *   cipher.Write(length)                      // 2 bytes
     *   cipher.SetKey(header_key)                 // and re-keyed again ...
     *   cipher.SetIV(header_iv)                   // ... for the header
     *   cipher.Write(header)                      // N bytes
     *
     * Go's cipher.Stream resets its register on SetIV, so each Write starts a
     * fresh keystream — but because the *same* object carries the key, the two
     * segments are independent CFB runs, not one continuous run. This is the
     * detail that makes the server derive the right length: encrypting the two
     * segments as one stream (or with the IVs swapped) yields a frame whose
     * first two plaintext bytes decrypt to garbage.
     *
     * So: length field = CFB(length_key, length_iv) over `head`,
     *     header       = CFB(header_key, header_iv) over `body`.
     *
     * The two key/IV pairs arrive as (hdr_key, hdr_iv, len_key, len_iv) — the
     * order every caller uses — so `head` (the 2-byte length) is the run under
     * the length key and `body` (the request header) under the header key. */
    ni_aes_cfb128(len_key, 16, len_iv, head, head_len, encrypt);
    ni_aes_cfb128(hdr_key, 16, hdr_iv, body, body_len, encrypt);
    return true;
}

/* ------------------------------------------------------------------------- */
/* AES-GCM (NIST SP 800-38D)                                                  */
/* ------------------------------------------------------------------------- */

void ni_vmess_gf_mul(uint8_t *x, const uint8_t *y_block)
{
    if (x == NULL || y_block == NULL) {
        return;
    }
    /* Multiplication in GF(2^128) with the GCM bit order: x = x * y, where the
     * leftmost bit of x pairs with y and y is shifted right one bit per step,
     * reduced by the R = 11100001 || 0^120 constant when the shifted-out bit is
     * set. Both operands are read from a private copy so the caller's buffer is
     * only written at the end. */
    uint8_t z[16];
    uint8_t v[16];
    uint8_t w[16];
    memset(z, 0, sizeof(z));
    memcpy(v, y_block, sizeof(v));
    memcpy(w, x, sizeof(w));
    for (int i = 0; i < 128; i++) {
        if (((w[i >> 3] >> (7 - (i & 7))) & 1u) != 0) {
            for (int j = 0; j < 16; j++) {
                z[j] ^= v[j];
            }
        }
        const uint8_t lsb = (uint8_t)(v[15] & 1u);
        for (int j = 15; j > 0; j--) {
            v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1u) << 7));
        }
        v[0] >>= 1;
        if (lsb) {
            v[0] ^= 0xE1u;
        }
    }
    memcpy(x, z, 16);
}

static void ghash(const uint8_t h[16], const uint8_t *aad, size_t aad_len,
                  const uint8_t *ct, size_t ct_len, uint8_t out[16])
{
    uint8_t y[16];
    uint8_t blk[16];
    memset(y, 0, sizeof(y));
    /* Each input block is XORed into y and then multiplied: the multiply is the
     * "absorb one block" step, and y carries over between blocks, so calling it
     * once per block is the whole of GHASH's per-block rule. (Zero-padding of a
     * short tail comes from memcpy into a zeroed buffer.)
     *
     * The two loops are written out rather than shared through a helper only
     * because AAD and ciphertext have their own lengths; a zero-length AAD
     * therefore contributes no block at all — it must not be absorbed as a
     * zero block, which would need the same multiply an empty input never has. */
    for (size_t i = 0; i < aad_len; i += 16) {
        const size_t n = (aad_len - i) < 16u ? (aad_len - i) : 16u;
        memset(blk, 0, sizeof(blk));
        memcpy(blk, aad + i, n);
        for (size_t j = 0; j < 16u; j++) {
            y[j] ^= blk[j];
        }
        ni_vmess_gf_mul(y, h);
    }
    for (size_t i = 0; i < ct_len; i += 16) {
        const size_t n = (ct_len - i) < 16u ? (ct_len - i) : 16u;
        memset(blk, 0, sizeof(blk));
        memcpy(blk, ct + i, n);
        for (size_t j = 0; j < 16u; j++) {
            y[j] ^= blk[j];
        }
        ni_vmess_gf_mul(y, h);
    }
    /* Length block: 64-bit bit lengths of A and C, big endian. */
    uint8_t lenblk[16];
    const uint64_t abits = (uint64_t)aad_len * 8u;
    const uint64_t cbits = (uint64_t)ct_len * 8u;
    for (int i = 0; i < 8; i++) {
        lenblk[i] = (uint8_t)(abits >> (56 - i * 8));
        lenblk[8 + i] = (uint8_t)(cbits >> (56 - i * 8));
    }
    for (int j = 0; j < 16; j++) {
        y[j] ^= lenblk[j];
    }
    ni_vmess_gf_mul(y, h);
    memcpy(out, y, 16);
}

static void gcm_inc32(uint8_t *cb)
{
    for (int i = 15; i >= 12; i--) {
        if (++cb[i] != 0) {
            break;
        }
    }
}

static void gcm_j0(const uint8_t nonce[12], uint8_t j0[16])
{
    memcpy(j0, nonce, 12);
    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;
}

/* GCM core over an explicit key length (16 = AES-128, 32 = AES-256). Both
 * VMess (128) and Shadowsocks AEAD (128 and 256) go through here, so the tag
 * construction has exactly one implementation on this device. */
static bool gcm_crypt(const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                      uint8_t *out, uint8_t tag[16], bool encrypt, const uint8_t *want)
{
    /* `tag` receives the computed tag when encrypting and is the caller's tag
     * when decrypting; `want` is only set in the decrypt case. */
    const uint8_t *expect_tag = encrypt ? tag : want;
    if (key == NULL || nonce == NULL || expect_tag == NULL ||
        (key_len != 16u && key_len != 32u) || (len > 0 && in == NULL) ||
        (len > 0 && out == NULL && encrypt) || (len > 0 && out == NULL && !encrypt)) {
        return false;
    }
    aes_ctx c;
    aes_key_expand(&c, key, key_len);
    uint8_t h[16];
    memset(h, 0, sizeof(h));
    aes_encrypt_block(&c, h, h);

    uint8_t j0[16];
    gcm_j0(nonce, j0);
    uint8_t stream[16];
    if (!encrypt) {
        /* Verify first: an authentication failure must write nothing. */
        uint8_t expect[16];
        ghash(h, aad, aad_len, in, len, expect);
        aes_encrypt_block(&c, j0, stream);
        uint8_t diff = 0;
        for (int i = 0; i < 16; i++) {
            diff |= (uint8_t)((expect[i] ^ stream[i]) ^ expect_tag[i]);
        }
        if (diff != 0) {
            return false;
        }
    }

    uint8_t cb[16];
    memcpy(cb, j0, 16);
    for (size_t i = 0; i < len; i += 16) {
        gcm_inc32(cb);
        aes_encrypt_block(&c, cb, stream);
        const size_t n = (len - i) < 16u ? (len - i) : 16u;
        for (size_t j = 0; j < n; j++) {
            out[i + j] = (uint8_t)(in[i + j] ^ stream[j]);
        }
    }
    if (encrypt) {
        ghash(h, aad, aad_len, out, len, tag);
        aes_encrypt_block(&c, j0, stream);
        for (int i = 0; i < 16; i++) {
            tag[i] ^= stream[i];
        }
    }
    return true;
}

bool ni_aes_gcm_encrypt_k(const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len, const uint8_t *in,
                          size_t len, uint8_t *out, uint8_t tag[16])
{
    return gcm_crypt(key, key_len, nonce, aad, aad_len, in, len, out, tag, true, NULL);
}

bool ni_aes_gcm_decrypt_k(const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len, const uint8_t *in,
                          size_t len, const uint8_t tag[16], uint8_t *out)
{
    return gcm_crypt(key, key_len, nonce, aad, aad_len, in, len, out, NULL, false, tag);
}

bool ni_aes_gcm_encrypt(const uint8_t key[16], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                        uint8_t *out, uint8_t tag[16])
{
    return gcm_crypt(key, 16u, nonce, aad, aad_len, in, len, out, tag, true, NULL);
}

bool ni_aes_gcm_decrypt(const uint8_t key[16], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                        const uint8_t tag[16], uint8_t *out)
{
    return gcm_crypt(key, 16u, nonce, aad, aad_len, in, len, out, NULL, false, tag);
}

/* ------------------------------------------------------------------------- */
/* UUID helpers                                                               */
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

/* Decode a canonical UUID into 16 raw bytes. The parser already validates the
 * shape; this refuses anything else so a direct caller cannot inject. */
static bool uuid_to_bytes(const char *uuid, uint8_t out[16])
{
    if (uuid == NULL) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; uuid[i] != '\0'; i++) {
        if (uuid[i] == '-') {
            continue;
        }
        uint8_t hi;
        uint8_t lo;
        if (!hex_val(uuid[i], &hi)) {
            return false;
        }
        i++;
        if (uuid[i] == '\0' || !hex_val(uuid[i], &lo)) {
            return false;
        }
        if (o >= 16u) {
            return false;
        }
        out[o++] = (uint8_t)((hi << 4) | lo);
    }
    return o == 16u;
}

/* ------------------------------------------------------------------------- */
/* Plaintext request header                                                   */
/* ------------------------------------------------------------------------- */

/* The reference layout, in order:
 *
 *   version(1)=1  body_iv(16)  body_key(16)  response_v(1)=1  option(1)=0
 *   padding_len(1)  security(1)  reserved(1)=0  command(1)  port(2)
 *   atype(1)  address  padding(padlen)
 *
 * The padding rounds the whole body up to a multiple of 16. */
static size_t build_request_plain(const ni_vmess_req_t *req, const uint8_t body_iv[16],
                                  const uint8_t body_key[16], uint8_t *out, size_t cap)
{
    uint8_t addr[1 + 255];
    size_t addr_len = 0;
    const ni_vless_atype_t atype = ni_vless_atype_for(req->host);
    if (atype == 0) {
        return 0;
    }
    /* ni_socks_addr_encode writes the address body only (domain: len + text,
     * IPv4: 4 bytes, IPv6: 16 bytes); the atype byte is ours, prepended here and
     * accounted for by the 1u in `fixed`. */
    if (!ni_socks_addr_encode(req->host, addr + 1, sizeof(addr) - 1u, &addr_len)) {
        return 0;
    }
    addr[0] = (uint8_t)atype;

    /* version(1) + body_iv(16) + body_key(16) + resp_v(1) + option(1) +
     * padlen(1) + security(1) + reserved(1) + cmd(1) + port(2) + atype(1). The
     * address body (addr_len) is added separately — it does not include atype. */
    const size_t fixed = 1u + 16u + 16u + 1u + 1u + 1u + 1u + 1u + 1u + 2u + 1u;
    const size_t body = fixed + addr_len;
    const size_t pad = (16u - (body % 16u)) % 16u;
    if (body + pad > cap) {
        return 0;
    }

    size_t o = 0;
    out[o++] = 1; /* version */
    memcpy(out + o, body_iv, 16);
    o += 16;
    memcpy(out + o, body_key, 16);
    o += 16;
    out[o++] = 1; /* response version */
    out[o++] = 0; /* option: no chunk stream, no checksum */
    out[o++] = (uint8_t)pad;
    out[o++] = req->security;
    out[o++] = 0; /* reserved */
    out[o++] = NI_VMESS_CMD_TCP;
    out[o++] = (uint8_t)(req->port >> 8);
    out[o++] = (uint8_t)(req->port & 0xFF);
    memcpy(out + o, addr, 1u + addr_len);
    o += 1u + addr_len;
    memset(out + o, 0, pad);
    o += pad;
    return o;
}

/* ------------------------------------------------------------------------- */
/* Key derivation and frame assembly                                          */
/* ------------------------------------------------------------------------- */

/* Path-based KDF with the result registered as the seed of the next step. */
static void kdf_path(uint8_t out[16], const char *path, const uint8_t *base, size_t base_len,
                     const uint8_t *salt, size_t salt_len)
{
    uint8_t tmp[NI_VMESS_KEY_LEN];
    (void)ni_vmess_kdf16(base, base_len, salt, salt_len, (const uint8_t *)path, strlen(path),
                         tmp);
    memcpy(out, tmp, 16);
}

/* The body key derivation adds one AES-128-CFB pass over the SHA-256 of the
 * derived key with an all-zero IV, expanding 16 bytes into a 32-byte stream key.
 * The device keeps only the first 16 bytes: it can only speak AES-128-GCM. */
static void expand_body_key(const uint8_t in[16], uint8_t out[16])
{
    uint8_t hash[32];
    uint8_t zero_iv[16];
    ni_sha256(in, 16, hash);
    memset(zero_iv, 0, sizeof(zero_iv));
    ni_aes_cfb128(in, 16, zero_iv, hash, sizeof(hash), true);
    memcpy(out, hash, 16);
}

bool ni_vmess_build_header(const ni_vmess_req_t *req, const uint8_t cmd_key[NI_VMESS_KEY_LEN],
                           const uint8_t cmd_iv[NI_VMESS_IV_LEN],
                           const uint8_t nonce[NI_VMESS_NONCE_LEN], uint8_t *out, size_t cap,
                           size_t *out_len, uint8_t body_key[NI_VMESS_KEY_LEN],
                           uint8_t body_iv[NI_VMESS_IV_LEN])
{
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (req == NULL || cmd_key == NULL || cmd_iv == NULL || nonce == NULL || out == NULL ||
        body_key == NULL || body_iv == NULL) {
        return false;
    }
    if (req->security != NI_VMESS_SEC_NONE && req->security != NI_VMESS_SEC_AES128GCM) {
        return false;
    }

    /* The connection keys are hashed first: sha256() of the 16-byte key feeds the
     * per-connection KDF, exactly as the reference implementation does. */
    uint8_t hash_cmdkey[32];
    uint8_t hash_cmd_iv[32];
    ni_sha256(cmd_key, 16, hash_cmdkey);
    ni_sha256(cmd_iv, 16, hash_cmd_iv);

    uint8_t raw_body_key[16];
    uint8_t raw_body_iv[16];
    kdf_path(raw_body_key, "VMess Body Key", hash_cmd_iv, sizeof(hash_cmd_iv), nonce,
             NI_VMESS_NONCE_LEN);
    kdf_path(raw_body_iv, "VMess Body IV", hash_cmd_iv, sizeof(hash_cmd_iv), nonce,
             NI_VMESS_NONCE_LEN);
    expand_body_key(raw_body_key, body_key);
    memcpy(body_iv, raw_body_iv, 16);

    uint8_t plain[NI_VMESS_HDR_PLAIN_MAX];
    const size_t plain_len = build_request_plain(req, body_iv, body_key, plain, sizeof(plain));
    if (plain_len == 0) {
        return false;
    }

    uint8_t hdr_key[16];
    uint8_t hdr_iv[16];
    uint8_t len_key[16];
    uint8_t len_iv[16];
    kdf_path(hdr_key, "VMess Header AEAD Key_Header", hash_cmdkey, sizeof(hash_cmdkey), nonce,
             NI_VMESS_NONCE_LEN);
    kdf_path(hdr_iv, "VMess Header AEAD IV_Header", hash_cmdkey, sizeof(hash_cmdkey), nonce,
             NI_VMESS_NONCE_LEN);
    kdf_path(len_key, "VMess Header AEAD Key_Length", hash_cmdkey, sizeof(hash_cmdkey), nonce,
             NI_VMESS_NONCE_LEN);
    kdf_path(len_iv, "VMess Header AEAD IV_Length", hash_cmdkey, sizeof(hash_cmdkey), nonce,
             NI_VMESS_NONCE_LEN);

    const size_t need = 2u + plain_len;
    if (need > cap) {
        return false;
    }
    /* VMess AEAD header, built the way v2ray-core does it: the 2-byte length is
     * encrypted with the length key/IV and the header with the header key/IV, as
     * two independent CFB runs (ni_aes_cfb128_fields documents why). Getting this
     * pair the wrong way round, or running them as one stream, makes the server
     * decrypt a garbage length. */
    uint8_t tmp[2u + NI_VMESS_HDR_PLAIN_MAX];
    tmp[0] = (uint8_t)(plain_len >> 8);
    tmp[1] = (uint8_t)(plain_len & 0xFF);
    memcpy(tmp + 2, plain, plain_len);
    if (!ni_aes_cfb128_fields(hdr_key, hdr_iv, len_key, len_iv, tmp, 2, tmp + 2, plain_len,
                              true)) {
        return false;
    }
    memcpy(out, tmp, need);
    if (out_len != NULL) {
        *out_len = need;
    }
    return true;
}

bool ni_vmess_build_request(const ni_vmess_req_t *req, int64_t cmd_time,
                            const uint8_t rand[NI_VMESS_NONCE_LEN], uint8_t *out, size_t cap,
                            size_t *out_len, ni_vmess_conn_t *conn)
{
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (req == NULL || rand == NULL || out == NULL || conn == NULL) {
        return false;
    }
    if (req->security != NI_VMESS_SEC_NONE && req->security != NI_VMESS_SEC_AES128GCM) {
        return false;
    }
    memset(conn, 0, sizeof(*conn));

    uint8_t uuid[16];
    if (!uuid_to_bytes(req->uuid, uuid)) {
        return false;
    }

    uint8_t authidkey[16];
    uint8_t authidiv[16];
    uint8_t cmdkey[16];
    uint8_t cmd_iv[16];
    kdf_path(authidkey, "AES Auth ID Encryption", uuid, sizeof(uuid), NULL, 0);
    kdf_path(authidiv, "AES Auth ID IV", uuid, sizeof(uuid), NULL, 0);
    kdf_path(cmdkey, "VMess Header AEAD Key", uuid, sizeof(uuid), NULL, 0);
    kdf_path(cmd_iv, "VMess Header AEAD IV", uuid, sizeof(uuid), NULL, 0);

    /* Auth id: the time block (big-endian seconds | 4 random bytes | crc32 of
     * those 12) encrypted with the auth id key and IV. */
    uint8_t blk[16];
    const uint64_t t = (uint64_t)cmd_time ^ (uint64_t)(req->seq * 0x9E3779B1u);
    for (int i = 0; i < 8; i++) {
        blk[i] = (uint8_t)(t >> (56 - i * 8));
    }
    memcpy(blk + 8, rand, 4);
    const uint32_t crc = ni_crc32(blk, 12);
    blk[12] = (uint8_t)(crc >> 24);
    blk[13] = (uint8_t)(crc >> 16);
    blk[14] = (uint8_t)(crc >> 8);
    blk[15] = (uint8_t)crc;
    ni_aes_cfb128(authidkey, 16, authidiv, blk, 16, true);

    /* Connection nonce: 8 unpredictable bytes, sent in clear after the auth id. */
    uint8_t nonce[NI_VMESS_NONCE_LEN];
    memcpy(nonce, rand, NI_VMESS_NONCE_LEN);

    uint8_t hdr[NI_VMESS_HDR_MAX];
    size_t hdr_len = 0;
    if (!ni_vmess_build_header(req, cmdkey, cmd_iv, nonce, hdr, sizeof(hdr), &hdr_len,
                               conn->body_key, conn->body_iv)) {
        return false;
    }
    conn->security = req->security;

    const size_t total = NI_VMESS_AUTH_ID_LEN + NI_VMESS_NONCE_LEN + hdr_len;
    if (total > cap) {
        return false;
    }
    size_t o = 0;
    memcpy(out + o, blk, NI_VMESS_AUTH_ID_LEN);
    o += NI_VMESS_AUTH_ID_LEN;
    memcpy(out + o, nonce, NI_VMESS_NONCE_LEN);
    o += NI_VMESS_NONCE_LEN;
    memcpy(out + o, hdr, hdr_len);
    o += hdr_len;
    if (out_len != NULL) {
        *out_len = o;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Chunks                                                                     */
/* ------------------------------------------------------------------------- */

static void chunk_nonce(uint16_t counter, uint8_t nonce[12])
{
    memset(nonce, 0, 12);
    nonce[10] = (uint8_t)(counter >> 8);
    nonce[11] = (uint8_t)counter;
}

size_t ni_vmess_seal_chunk(const uint8_t key[NI_VMESS_KEY_LEN], uint16_t counter,
                           const uint8_t *plain, size_t len, uint8_t *out, size_t cap)
{
    if (key == NULL || out == NULL || len > NI_VMESS_CHUNK_MAX) {
        return 0;
    }
    if (len > 0 && plain == NULL) {
        return 0;
    }
    if (cap < len + NI_VMESS_OVERHEAD) {
        return 0;
    }
    out[0] = (uint8_t)(len >> 8);
    out[1] = (uint8_t)(len & 0xFF);
    uint8_t nonce[12];
    chunk_nonce(counter, nonce);
    /* No AAD: the reference client seals the payload alone, with the length
     * prefix left outside the tag. */
    if (!ni_aes_gcm_encrypt(key, nonce, NULL, 0, plain, len, out + 2 + NI_VMESS_TAG_LEN,
                            out + 2)) {
        return 0;
    }
    return len + NI_VMESS_OVERHEAD;
}

int ni_vmess_open_chunk(const uint8_t key[NI_VMESS_KEY_LEN], uint16_t counter,
                        const uint8_t *frame, size_t frame_len, uint8_t *out, size_t cap)
{
    if (key == NULL || frame == NULL || out == NULL || frame_len < NI_VMESS_OVERHEAD) {
        return -1;
    }
    const size_t len = ((size_t)frame[0] << 8) | frame[1];
    if (len + NI_VMESS_OVERHEAD > frame_len || len > cap) {
        return -1;
    }
    uint8_t nonce[12];
    chunk_nonce(counter, nonce);
    if (!ni_aes_gcm_decrypt(key, nonce, NULL, 0, frame + 2 + NI_VMESS_TAG_LEN, len, frame + 2,
                            out)) {
        return -1;
    }
    return (int)len;
}

/* ------------------------------------------------------------------------- */
/* Response                                                                   */
/* ------------------------------------------------------------------------- */

int ni_vmess_response_need(const uint8_t *seen, size_t seen_len)
{
    if (seen == NULL || seen_len == 0) {
        return (int)NI_VMESS_RESP_HDR_MIN;
    }
    /* response_v must echo the request's 1. Anything else means the peer did not
     * understand the request (wrong UUID, alterId mismatch, wrong cipher) or is
     * not a VMess server at all — both worth reporting at once instead of
     * waiting for bytes that will never come. */
    if (seen[0] != 1u) {
        return -1;
    }
    if (seen_len < NI_VMESS_RESP_HDR_MIN) {
        return (int)(NI_VMESS_RESP_HDR_MIN - seen_len);
    }
    const size_t total = NI_VMESS_RESP_HDR_MIN + (size_t)seen[3];
    if (seen_len >= total) {
        return 0;
    }
    return (int)(total - seen_len);
}

bool ni_vmess_open_response(const uint8_t *hdr, size_t hdr_len, const ni_vmess_conn_t *conn,
                            ni_vmess_stream_t *out)
{
    if (hdr == NULL || conn == NULL || out == NULL || hdr_len < NI_VMESS_RESP_HDR_MIN) {
        return false;
    }
    if (hdr[0] != 1u) {
        return false;
    }
    const size_t need = NI_VMESS_RESP_HDR_MIN + (size_t)hdr[3];
    if (hdr_len < need) {
        return false;
    }
    memcpy(out->key, conn->body_key, NI_VMESS_KEY_LEN);
    /* "none" still frames the reply in chunks; it just does not encrypt them. The
     * flag keeps that difference in one place instead of two code paths. */
    out->encrypted = conn->security == NI_VMESS_SEC_AES128GCM;
    return true;
}

size_t ni_vmess_seal_stream_chunk(const ni_vmess_stream_t *s, uint16_t counter,
                                  const uint8_t *plain, size_t len, uint8_t *out, size_t cap)
{
    if (s == NULL) {
        return 0;
    }
    if (s->encrypted) {
        return ni_vmess_seal_chunk(s->key, counter, plain, len, out, cap);
    }
    if (out == NULL || cap < len + NI_VMESS_OVERHEAD || (len > 0 && plain == NULL)) {
        return 0;
    }
    out[0] = (uint8_t)(len >> 8);
    out[1] = (uint8_t)(len & 0xFF);
    memset(out + 2, 0, NI_VMESS_TAG_LEN); /* no tag when security is none */
    memcpy(out + 2 + NI_VMESS_TAG_LEN, plain, len);
    return len + NI_VMESS_OVERHEAD;
}

int ni_vmess_open_stream_chunk(const ni_vmess_stream_t *s, uint16_t counter,
                               const uint8_t *frame, size_t frame_len, uint8_t *out, size_t cap)
{
    if (s == NULL) {
        return -1;
    }
    if (s->encrypted) {
        return ni_vmess_open_chunk(s->key, counter, frame, frame_len, out, cap);
    }
    if (frame == NULL || out == NULL || frame_len < NI_VMESS_OVERHEAD) {
        return -1;
    }
    const size_t len = ((size_t)frame[0] << 8) | frame[1];
    if (len + NI_VMESS_OVERHEAD > frame_len || len > cap) {
        return -1;
    }
    memcpy(out, frame + 2 + NI_VMESS_TAG_LEN, len);
    return (int)len;
}
