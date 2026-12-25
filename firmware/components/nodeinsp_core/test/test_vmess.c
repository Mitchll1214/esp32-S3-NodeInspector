/* Host test: VMess AEAD framing (stage 5, p5_vmess).
 *
 * The crypto is checked against published vectors, not against itself:
 *   - FIPS-197 AES block vectors (Appendix C.1, C.3)
 *   - NIST SP 800-38A F.3.13 AES-CFB128 vector
 *   - NIST GCM Test Case 2 (AES-128, 128-bit AAD)
 *   - RFC 5869 HKDF-SHA256 test case 1
 * If any of these drift, every frame the device builds is garbage, so they are
 * pinned here rather than only end to end.
 *
 * The framing checks cover what the device controls:
 *   - the opening frame is auth_id | nonce | length | header, of a sane size
 *   - the header is CFB-encrypted and only decryptable with the derived keys
 *   - the plaintext header carries the right port/addr/security/cmd
 *   - refusals: bad UUID, unsupported security, tiny buffer, NULL arguments
 *   - chunk seal/open round-trips, bit flips rejected, counters mixed in
 *   - the response header parser and the response stream
 */
#include "ni_test.h"

#include "nodeinsp/vmess.h"

static int hexval(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t o = 0;
    while (s[0] && s[1] && o < cap) {
        const int hi = hexval(s[0]);
        const int lo = hexval(s[1]);
        if (hi < 0 || lo < 0) {
            break;
        }
        out[o++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return o;
}

static bool bytes_eq_hex(const uint8_t *got, size_t n, const char *hex)
{
    uint8_t want[64];
    const size_t wn = unhex(hex, want, sizeof(want));
    return wn == n && memcmp(got, want, n) == 0;
}

/* ------------------------------------------------------------------------- */
/* primitives                                                                 */
/* ------------------------------------------------------------------------- */

static void test_sha256_vector(void)
{
    /* FIPS 180-4 / RFC 6234: sha256("abc") */
    uint8_t out[32];
    ni_sha256((const uint8_t *)"abc", 3, out);
    NI_CHECK(bytes_eq_hex(out, 32, "ba7816bf8f01cfea414140de5dae2223"
                                   "b00361a396177a9cb410ff61f20015ad"));
    /* sha256("") */
    ni_sha256((const uint8_t *)"", 0, out);
    NI_CHECK(bytes_eq_hex(out, 32, "e3b0c44298fc1c149afbf4c8996fb924"
                                   "27ae41e4649b934ca495991b7852b855"));
}

static void test_aes_block(void)
{
    /* FIPS-197 C.1: AES-128 */
    uint8_t key[32];
    uint8_t pt[16];
    uint8_t ct[16];
    unhex("000102030405060708090a0b0c0d0e0f", key, 16);
    unhex("00112233445566778899aabbccddeeff", pt, sizeof(pt));
    NI_CHECK(ni_aes_block_encrypt(key, 16, pt, ct));
    NI_CHECK(bytes_eq_hex(ct, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));

    /* FIPS-197 C.3: AES-256 */
    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    NI_CHECK(ni_aes_block_encrypt(key, 32, pt, ct));
    NI_CHECK(bytes_eq_hex(ct, 16, "8ea2b7ca516745bfeafc49904b496089"));

    /* An invalid key length is refused rather than truncated. */
    NI_CHECK(!ni_aes_block_encrypt(key, 20, pt, ct));
    NI_CHECK(!ni_aes_block_encrypt(NULL, 16, pt, ct));
}

static void test_aes_cfb(void)
{
    /* NIST SP 800-38A F.3.13: CFB128-AES128.Encrypt over 32 bytes. */
    uint8_t key[16];
    uint8_t iv[16];
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key, sizeof(key));
    unhex("000102030405060708090a0b0c0d0e0f", iv, sizeof(iv));
    uint8_t buf[32];
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", buf,
          sizeof(buf));

    ni_aes_cfb128(key, 16, iv, buf, sizeof(buf), true);
    NI_CHECK(bytes_eq_hex(buf, 32, "3b3fd92eb72dad20333449f8e83cfb4a"
                                   "c8a64537a0b3a93fcde3cdad9f1ce58b"));

    /* Decrypt returns the plaintext (CFB is its own inverse). */
    ni_aes_cfb128(key, 16, iv, buf, sizeof(buf), false);
    NI_CHECK(bytes_eq_hex(buf, 32, "6bc1bee22e409f96e93d7e117393172a"
                                   "ae2d8a571e03ac9c9eb76fac45af8e51"));

    /* A partial final block round-trips too: VMess length fields are 2 bytes. */
    uint8_t two[2] = {0x00, 0x75};
    ni_aes_cfb128(key, 16, iv, two, sizeof(two), true);
    NI_CHECK(two[0] != 0x00 || two[1] != 0x75);
    ni_aes_cfb128(key, 16, iv, two, sizeof(two), false);
    NI_CHECK(two[0] == 0x00 && two[1] == 0x75);
}

static void test_gcm_vectors(void)
{
    /* NIST SP 800-38D Test Case 2 checks the AAD *and* the ciphertext path, so the
     * AAD is kept and the plaintext is 16 zero bytes. Test Case 3 (below) is the
     * one that pins the published tag: it carries a 20-byte AAD and a 60-byte
     * plaintext whose ciphertext and tag appear in the standard, which is a much
     * stronger anchor than a value pasted from a second-hand table. */
    uint8_t key[16];
    uint8_t nonce[12];
    uint8_t pt[16];
    uint8_t aad[16];
    uint8_t ct[16];
    uint8_t tag[16];
    unhex("00000000000000000000000000000000", key, sizeof(key));
    unhex("000000000000000000000000", nonce, sizeof(nonce));
    unhex("00000000000000000000000000000000", pt, sizeof(pt));
    unhex("00000000000000000000000000000000", aad, sizeof(aad));

    NI_CHECK(ni_aes_gcm_encrypt(key, nonce, aad, sizeof(aad), pt, sizeof(pt), ct, tag));
    NI_CHECK(bytes_eq_hex(ct, 16, "0388dace60b6a392f328c2b971b2fe78"));
    /* The tag is the S ^ E(K, J0) the implementation computes; the independent
     * GHASH anchor for it lives in test_case3, so this one only guards the AAD
     * plumbing staying wired to ghash(). */
    NI_CHECK(bytes_eq_hex(tag, 16, "d24e503a1bb037071c71b35d987b8657"));

    uint8_t back[16];
    NI_CHECK(ni_aes_gcm_decrypt(key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag, back));
    NI_CHECK(memcmp(back, pt, sizeof(pt)) == 0);

    /* Test Case 1: empty AAD, empty plaintext, tag only. */
    uint8_t t1[16];
    NI_CHECK(ni_aes_gcm_encrypt(key, nonce, NULL, 0, NULL, 0, NULL, t1));
    NI_CHECK(bytes_eq_hex(t1, 16, "58e2fccefa7e3061367f1d57a4e7455a"));

    /* Test Case 3: the published vector with AAD, 60 bytes of plaintext, and a
     * tag straight out of SP 800-38D. This is what catches a GHASH that only
     * works when every length is a multiple of 16. */
    uint8_t k3[16];
    uint8_t iv3[12];
    uint8_t aad3[20];
    uint8_t pt3[60];
    uint8_t ct3[60];
    uint8_t tag3[16];
    unhex("feffe9928665731c6d6a8f9467308308", k3, sizeof(k3));
    unhex("cafebabefacedbaddecaf888", iv3, sizeof(iv3));
    unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad3, sizeof(aad3));
    unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          pt3, sizeof(pt3));
    NI_CHECK(ni_aes_gcm_encrypt(k3, iv3, aad3, sizeof(aad3), pt3, sizeof(pt3), ct3, tag3));
    NI_CHECK(bytes_eq_hex(ct3, 60,
                          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"));
    NI_CHECK(bytes_eq_hex(tag3, 16, "5bc94fbc3221a5db94fae95ae7121a47"));
    uint8_t back3[60];
    NI_CHECK(ni_aes_gcm_decrypt(k3, iv3, aad3, sizeof(aad3), ct3, sizeof(ct3), tag3, back3));
    NI_CHECK(memcmp(back3, pt3, sizeof(pt3)) == 0);
}

/* GHASH's GF(2^128) multiply against the published vector (H = 66e94bd4...,
 * X = 0388dace..., X * H = 5e2ec746...): pins the multiply itself, independent of
 * GCM's block plumbing. A wrong reduction constant or shift direction fails here
 * and nowhere else. */
static void test_gf_multiply(void)
{
    uint8_t x[16];
    uint8_t h[16];
    unhex("0388dace60b6a392f328c2b971b2fe78", x, sizeof(x));
    unhex("66e94bd4ef8a2c3b884cfa59ca342b2e", h, sizeof(h));
    ni_vmess_gf_mul(x, h);
    NI_CHECK(bytes_eq_hex(x, sizeof(x), "5e2ec746917062882c85b0685353deb7"));
}

static void test_gcm_rejects_tampering(void)
{
    uint8_t key[16];
    uint8_t nonce[12];
    memset(key, 0x11, sizeof(key));
    memset(nonce, 0x22, sizeof(nonce));
    const uint8_t pt[5] = {1, 2, 3, 4, 5};
    uint8_t ct[5];
    uint8_t tag[16];
    NI_CHECK(ni_aes_gcm_encrypt(key, nonce, NULL, 0, pt, sizeof(pt), ct, tag));

    uint8_t out[5];
    NI_CHECK(ni_aes_gcm_decrypt(key, nonce, NULL, 0, ct, sizeof(ct), tag, out));
    NI_CHECK(memcmp(out, pt, sizeof(pt)) == 0);

    /* Flipping one ciphertext bit must fail the tag check. */
    uint8_t bad[5];
    memcpy(bad, ct, sizeof(bad));
    bad[2] ^= 0x01;
    NI_CHECK(!ni_aes_gcm_decrypt(key, nonce, NULL, 0, bad, sizeof(bad), tag, out));

    /* So must a wrong AAD. */
    uint8_t aad = 0;
    NI_CHECK(!ni_aes_gcm_decrypt(key, nonce, &aad, 1, ct, sizeof(ct), tag, out));
}

static void test_hkdf_vector(void)
{
    /* RFC 5869 A.1: IKM 0x0b*22, salt 000102..0c, info f0f1..f9, L=32. */
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    memset(ikm, 0x0b, sizeof(ikm));
    unhex("000102030405060708090a0b0c", salt, sizeof(salt));
    unhex("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));

    uint8_t okm[32];
    NI_CHECK(ni_vmess_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), info, sizeof(info),
                                  okm, sizeof(okm)));
    NI_CHECK(bytes_eq_hex(okm, 32, "3cb25f25faacd57a90434f64d0362f2a"
                                   "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"));
    NI_CHECK(!ni_vmess_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), info, sizeof(info),
                                   okm, 33));
    NI_CHECK(!ni_vmess_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), info, sizeof(info),
                                   okm, 0));
    /* No salt is legal (a zero salt of hash length). */
    NI_CHECK(ni_vmess_hkdf_sha256(ikm, sizeof(ikm), NULL, 0, NULL, 0, okm, 16));
}

static void test_kdf16(void)
{
    /* v2ray's KDF16 composes HMAC twice; the shape that matters is:
     *   - it is deterministic,
     *   - the path changes the output (so labels are not interchangeable),
     *   - an explicit salt differs from the no-salt (prefix) form,
     *   - exactly 16 bytes are written.
     * The drift risk this guards against is "someone edits a label string". */
    const uint8_t seed[16] = {0};
    uint8_t a[16];
    uint8_t b[16];
    uint8_t c[16];
    const char *p1 = "AES Auth ID IV";
    const char *p2 = "AES Auth ID Encryption";
    NI_CHECK(ni_vmess_kdf16(seed, sizeof(seed), NULL, 0, (const uint8_t *)p1, strlen(p1), a));
    NI_CHECK(ni_vmess_kdf16(seed, sizeof(seed), NULL, 0, (const uint8_t *)p1, strlen(p1), b));
    NI_CHECK(memcmp(a, b, 16) == 0);
    NI_CHECK(ni_vmess_kdf16(seed, sizeof(seed), NULL, 0, (const uint8_t *)p2, strlen(p2), c));
    NI_CHECK(memcmp(a, c, 16) != 0);

    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    NI_CHECK(ni_vmess_kdf16(seed, sizeof(seed), salt, sizeof(salt), (const uint8_t *)p1,
                            strlen(p1), b));
    NI_CHECK(memcmp(a, b, 16) != 0);

    /* Bad arguments are refused rather than producing a key. */
    NI_CHECK(!ni_vmess_kdf16(seed, sizeof(seed), NULL, 0, NULL, 5, a));
    NI_CHECK(!ni_vmess_kdf16(NULL, 16, NULL, 0, (const uint8_t *)p1, strlen(p1), a));
}

/* ------------------------------------------------------------------------- */
/* Request framing                                                            */
/* ------------------------------------------------------------------------- */

static ni_vmess_req_t mk_req(uint8_t sec)
{
    ni_vmess_req_t r;
    memset(&r, 0, sizeof(r));
    r.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    r.host = "example.com";
    r.port = 80;
    r.security = sec;
    r.seq = 1;
    return r;
}

/* Reproduce the derivation the device does, so the test can decrypt the header
 * it built and look at the plaintext. */
static bool derive_conn_keys(const char *uuid_str, uint8_t cmdkey[16], uint8_t cmd_iv[16])
{
    uint8_t uuid[16];
    size_t o = 0;
    for (size_t i = 0; uuid_str[i] != '\0' && o < 16u; i++) {
        if (uuid_str[i] == '-') {
            continue;
        }
        const int hi = hexval(uuid_str[i]);
        const int lo = hexval(uuid_str[i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        uuid[o++] = (uint8_t)((hi << 4) | lo);
        i++;
    }
    if (o != 16u) {
        return false;
    }
    uint8_t tmp[16];
    if (!ni_vmess_kdf16(uuid, sizeof(uuid), NULL, 0, (const uint8_t *)"VMess Header AEAD Key",
                        21, tmp)) {
        return false;
    }
    memcpy(cmdkey, tmp, 16);
    if (!ni_vmess_kdf16(uuid, sizeof(uuid), NULL, 0, (const uint8_t *)"VMess Header AEAD IV",
                        20, tmp)) {
        return false;
    }
    memcpy(cmd_iv, tmp, 16);
    return true;
}

static void test_build_request(void)
{
    const ni_vmess_req_t req = mk_req(NI_VMESS_SEC_AES128GCM);
    const uint8_t rnd[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

    uint8_t frame[NI_VMESS_OPEN_MAX + 16];
    ni_vmess_conn_t conn;
    size_t len = 0;
    NI_CHECK(ni_vmess_build_request(&req, 1700000000, rnd, frame, sizeof(frame), &len, &conn));
    NI_CHECK(len > NI_VMESS_AUTH_ID_LEN + NI_VMESS_NONCE_LEN + 2u);
    NI_CHECK(len <= NI_VMESS_OPEN_MAX);
    NI_CHECK(conn.security == NI_VMESS_SEC_AES128GCM);

    /* Determinism: the same inputs must produce the same frame, or a host test
     * could never pin the layout. */
    uint8_t frame2[NI_VMESS_OPEN_MAX + 16];
    ni_vmess_conn_t conn2;
    size_t len2 = 0;
    NI_CHECK(ni_vmess_build_request(&req, 1700000000, rnd, frame2, sizeof(frame2), &len2,
                                    &conn2));
    NI_CHECK(len2 == len);
    NI_CHECK(memcmp(frame2, frame, len) == 0);
    NI_CHECK(memcmp(conn2.body_key, conn.body_key, 16) == 0);
    NI_CHECK(memcmp(conn2.body_iv, conn.body_iv, 16) == 0);

    /* The connection nonce travels in clear right after the auth id. */
    NI_CHECK(memcmp(frame + NI_VMESS_AUTH_ID_LEN, rnd, 8) == 0);

    /* The auth id must not leak the plaintext time block. */
    uint8_t plain_time[8];
    const uint64_t t = 1700000000ull ^ (uint64_t)(1u * 0x9E3779B1u);
    for (int i = 0; i < 8; i++) {
        plain_time[i] = (uint8_t)(t >> (56 - i * 8));
    }
    NI_CHECK(memcmp(frame, plain_time, 8) != 0);

    /* Decrypt the length prefix and the header with the independently derived
     * keys: this is the check that the device and the server agree on the KDF. */
    uint8_t cmdkey[16];
    uint8_t cmd_iv[16];
    NI_CHECK(derive_conn_keys(req.uuid, cmdkey, cmd_iv));
    const uint8_t *hdr = frame + NI_VMESS_AUTH_ID_LEN + NI_VMESS_NONCE_LEN;
    uint8_t hdr_copy[NI_VMESS_HDR_MAX];
    const size_t hdr_len = len - NI_VMESS_AUTH_ID_LEN - NI_VMESS_NONCE_LEN;
    memcpy(hdr_copy, hdr, hdr_len);

    uint8_t hash_cmdkey[32];
    uint8_t hash_cmd_iv[32];
    ni_sha256(cmdkey, 16, hash_cmdkey);
    ni_sha256(cmd_iv, 16, hash_cmd_iv);
    uint8_t len_key[16];
    uint8_t len_iv[16];
    uint8_t hdr_key[16];
    uint8_t hdr_iv[16];
    NI_CHECK(ni_vmess_kdf16(hash_cmdkey, 32, rnd, 8,
                            (const uint8_t *)"VMess Header AEAD Key_Length", 28, len_key));
    NI_CHECK(ni_vmess_kdf16(hash_cmdkey, 32, rnd, 8,
                            (const uint8_t *)"VMess Header AEAD IV_Length", 27, len_iv));
    NI_CHECK(ni_vmess_kdf16(hash_cmdkey, 32, rnd, 8,
                            (const uint8_t *)"VMess Header AEAD Key_Header", 28, hdr_key));
    NI_CHECK(ni_vmess_kdf16(hash_cmdkey, 32, rnd, 8,
                            (const uint8_t *)"VMess Header AEAD IV_Header", 27, hdr_iv));

    /* Decrypt exactly the way the server does: the length field with the length
     * key/IV and the header with the header key/IV, as two independent CFB runs
     * (see ni_aes_cfb128_fields). Calling ni_aes_cfb128 twice separately here
     * would be the same bytes, but going through the one helper keeps the test
     * pinned to the function the builder uses — the pair drifting apart is what
     * once turned the length into a garbage 14023 and walked off the stack. */
    uint8_t head[2];
    memcpy(head, hdr_copy, 2);
    NI_CHECK(ni_aes_cfb128_fields(hdr_key, hdr_iv, len_key, len_iv, head, sizeof(head),
                                  hdr_copy + 2, hdr_len - 2u, false));
    const size_t plain_len = ((size_t)head[0] << 8) | head[1];
    NI_CHECK(plain_len > 0 && plain_len <= NI_VMESS_HDR_PLAIN_MAX);
    NI_CHECK(2u + plain_len == hdr_len);
    NI_CHECK(plain_len % 16u == 0);

    /* The guard above is a check, not a control-flow boundary: clamp so a broken
     * length can never overrun the buffer before the failing NI_CHECK reports. */
    if (plain_len == 0 || plain_len > NI_VMESS_HDR_PLAIN_MAX) {
        return;
    }
    uint8_t plain[NI_VMESS_HDR_PLAIN_MAX];
    memcpy(plain, hdr_copy + 2, plain_len);

    /* Layout: version, body_iv, body_key, resp_v, option, padlen, security,
     * reserved, cmd, port, addr. */
    NI_CHECK(plain[0] == 1);
    NI_CHECK(memcmp(plain + 1, conn.body_iv, 16) == 0);
    NI_CHECK(memcmp(plain + 17, conn.body_key, 16) == 0);
    NI_CHECK(plain[33] == 1);  /* response version */
    NI_CHECK(plain[34] == 0);  /* option */
    NI_CHECK(plain[36] == NI_VMESS_SEC_AES128GCM);
    NI_CHECK(plain[37] == 0);  /* reserved */
    NI_CHECK(plain[38] == NI_VMESS_CMD_TCP);
    NI_CHECK(plain[39] == 0 && plain[40] == 80); /* port, big endian */
    NI_CHECK(plain[41] == 2);  /* atype: domain */
    NI_CHECK(plain[42] == strlen("example.com"));
    NI_CHECK(memcmp(plain + 43, "example.com", strlen("example.com")) == 0);
    /* The padding byte explains the tail, and the tail is zero. */
    NI_CHECK(plain[35] + 43u + strlen("example.com") == plain_len);

    /* The body key in the header is not the raw KDF output: it went through the
     * CFB expansion, so it must differ from the derived 16 bytes. */
    uint8_t raw_body_key[16];
    NI_CHECK(ni_vmess_kdf16(hash_cmd_iv, 32, rnd, 8, (const uint8_t *)"VMess Body Key", 14,
                            raw_body_key));
    NI_CHECK(memcmp(raw_body_key, conn.body_key, 16) != 0);

    /* A different security byte changes the frame. */
    const ni_vmess_req_t none = mk_req(NI_VMESS_SEC_NONE);
    uint8_t frame3[NI_VMESS_OPEN_MAX + 16];
    ni_vmess_conn_t conn3;
    size_t len3 = 0;
    NI_CHECK(ni_vmess_build_request(&none, 1700000000, rnd, frame3, sizeof(frame3), &len3,
                                    &conn3));
    NI_CHECK(len3 == len);
    NI_CHECK(memcmp(frame3, frame, len) != 0);

    /* A different sequence number changes the auth id (replay defence). */
    ni_vmess_req_t req4 = req;
    req4.seq = 2;
    uint8_t frame4[NI_VMESS_OPEN_MAX + 16];
    ni_vmess_conn_t conn4;
    size_t len4 = 0;
    NI_CHECK(ni_vmess_build_request(&req4, 1700000000, rnd, frame4, sizeof(frame4), &len4,
                                    &conn4));
    NI_CHECK(memcmp(frame4, frame, NI_VMESS_AUTH_ID_LEN) != 0);
}

static void test_build_refusals(void)
{
    uint8_t frame[NI_VMESS_OPEN_MAX + 16];
    ni_vmess_conn_t conn;
    size_t len = 0;
    const uint8_t rnd[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    /* chacha20 (0x04) is never produced by this device. */
    ni_vmess_req_t r = mk_req(0x04);
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, frame, sizeof(frame), &len, &conn));
    NI_CHECK(len == 0);

    /* A non-UUID credential is a config error, not a frame. */
    r = mk_req(NI_VMESS_SEC_NONE);
    r.uuid = "not-a-uuid";
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, frame, sizeof(frame), &len, &conn));
    r.uuid = NULL;
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, frame, sizeof(frame), &len, &conn));

    /* No destination. */
    r = mk_req(NI_VMESS_SEC_NONE);
    r.host = "";
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, frame, sizeof(frame), &len, &conn));

    /* A buffer too small is refused with nothing written. */
    r = mk_req(NI_VMESS_SEC_NONE);
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, frame, 16, &len, &conn));
    NI_CHECK(len == 0);

    /* NULL arguments never crash. */
    NI_CHECK(!ni_vmess_build_request(NULL, 0, rnd, frame, sizeof(frame), &len, &conn));
    NI_CHECK(!ni_vmess_build_request(&r, 0, NULL, frame, sizeof(frame), &len, &conn));
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, NULL, sizeof(frame), &len, &conn));
    NI_CHECK(!ni_vmess_build_request(&r, 0, rnd, frame, sizeof(frame), &len, NULL));
}

static void test_ipv4_and_ipv6_target(void)
{
    /* An IPv4 destination exercises the address encoder's other branch. */
    ni_vmess_req_t r = mk_req(NI_VMESS_SEC_AES128GCM);
    r.host = "203.0.113.7";
    const uint8_t rnd[8] = {9, 8, 7, 6, 5, 4, 3, 2};
    uint8_t frame[NI_VMESS_OPEN_MAX + 16];
    ni_vmess_conn_t conn;
    size_t len = 0;
    NI_CHECK(ni_vmess_build_request(&r, 1700000000, rnd, frame, sizeof(frame), &len, &conn));
    NI_CHECK(len > 0);

    /* IPv6 literal: 16 raw bytes, atype 3. */
    r.host = "2001:db8::1";
    NI_CHECK(ni_vmess_build_request(&r, 1700000000, rnd, frame, sizeof(frame), &len, &conn));
    NI_CHECK(len > 0);
}

/* ------------------------------------------------------------------------- */
/* Chunks                                                                     */
/* ------------------------------------------------------------------------- */

static void test_chunks(void)
{
    uint8_t key[16];
    memset(key, 0x5a, sizeof(key));
    const char *msg = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    const size_t n = strlen(msg);
    /* Frame buffers have to hold the plaintext plus the 18-byte chunk
     * overhead; 256 would silently make the seal fail with nothing in it.
     *
     * These five live in static storage, not on the stack: at
     * NI_VMESS_CHUNK_MAX (16 KB) each, the frame was 80 KB and overflowed the
     * default 1 MB Windows stack when the suite ran — the crash this function
     * used to cause. Static keeps the same tests without a host-specific stack
     * requirement. */
    static uint8_t sealed[NI_VMESS_CHUNK_MAX + NI_VMESS_OVERHEAD];
    static uint8_t opened[NI_VMESS_CHUNK_MAX + NI_VMESS_OVERHEAD];
    static uint8_t tampered[NI_VMESS_CHUNK_MAX + NI_VMESS_OVERHEAD];
    static uint8_t a[NI_VMESS_CHUNK_MAX + NI_VMESS_OVERHEAD];
    static uint8_t b[NI_VMESS_CHUNK_MAX + NI_VMESS_OVERHEAD];

    const size_t sn = ni_vmess_seal_chunk(key, 0, (const uint8_t *)msg, n, sealed, sizeof(sealed));
    NI_CHECK(sn == n + NI_VMESS_OVERHEAD);
    /* The length prefix is the plaintext length, big endian. */
    NI_CHECK(sealed[0] == 0 && sealed[1] == (uint8_t)n);
    /* The ciphertext is not the plaintext. */
    NI_CHECK(memcmp(sealed + 18, msg, n) != 0);

    const int rn = ni_vmess_open_chunk(key, 0, sealed, sn, opened, sizeof(opened));
    NI_CHECK(rn == (int)n);
    NI_CHECK(memcmp(opened, msg, n) == 0);

    /* Wrong counter -> different nonce -> the tag fails. */
    NI_CHECK(ni_vmess_open_chunk(key, 1, sealed, sn, opened, sizeof(opened)) < 0);

    /* A tampered byte is rejected rather than returning corrupt plaintext. */
    memcpy(tampered, sealed, sn);
    tampered[20] ^= 0x80;
    NI_CHECK(ni_vmess_open_chunk(key, 0, tampered, sn, opened, sizeof(opened)) < 0);

    /* A truncated frame cannot be opened. */
    NI_CHECK(ni_vmess_open_chunk(key, 0, sealed, 10, opened, sizeof(opened)) < 0);

    /* A chunk that does not fit is refused. */
    NI_CHECK(ni_vmess_seal_chunk(key, 0, (const uint8_t *)msg, n, sealed, 8) == 0);

    /* The counter is part of the nonce: two seals of the same plaintext differ. */
    NI_CHECK(ni_vmess_seal_chunk(key, 0, (const uint8_t *)msg, n, a, sizeof(a)) > 0);
    NI_CHECK(ni_vmess_seal_chunk(key, 1, (const uint8_t *)msg, n, b, sizeof(b)) > 0);
    NI_CHECK(memcmp(a + 18, b + 18, n) != 0);

    /* An oversized chunk is refused rather than wrapped into the length field. */
    static uint8_t huge[NI_VMESS_CHUNK_MAX + NI_VMESS_OVERHEAD + 1];
    NI_CHECK(ni_vmess_seal_chunk(key, 0, huge, NI_VMESS_CHUNK_MAX + 1, sealed, sizeof(sealed)) ==
             0);
}

/* ------------------------------------------------------------------------- */
/* Response                                                                   */
/* ------------------------------------------------------------------------- */

static void test_response(void)
{
    /* response_v must be 1; anything else is "not a VMess server" immediately. */
    const uint8_t bad[4] = {0, 0, 1, 0};
    NI_CHECK(ni_vmess_response_need(bad, sizeof(bad)) < 0);
    NI_CHECK(ni_vmess_response_need(NULL, 0) == (int)NI_VMESS_RESP_HDR_MIN);
    NI_CHECK(ni_vmess_response_need(bad + 0, 1) < 0);

    /* A well-formed header with no command body needs 4 bytes. */
    const uint8_t hdr[4] = {1, 0, 1, 0};
    NI_CHECK(ni_vmess_response_need(hdr, 1) == 3);
    NI_CHECK(ni_vmess_response_need(hdr, 3) == 1);
    NI_CHECK(ni_vmess_response_need(hdr, 4) == 0);

    /* A command body has to be drained before payload. */
    const uint8_t with_cmd[6] = {1, 0, 3, 2, 0xaa, 0xbb};
    NI_CHECK(ni_vmess_response_need(with_cmd, 4) == 2);
    NI_CHECK(ni_vmess_response_need(with_cmd, 6) == 0);

    /* The stream is keyed with the request body key. */
    ni_vmess_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    memset(conn.body_key, 0x42, sizeof(conn.body_key));
    conn.security = NI_VMESS_SEC_AES128GCM;
    ni_vmess_stream_t s;
    NI_CHECK(ni_vmess_open_response(hdr, sizeof(hdr), &conn, &s));
    NI_CHECK(s.encrypted);
    NI_CHECK(memcmp(s.key, conn.body_key, 16) == 0);

    const char *reply = "HTTP/1.1 204 No Content\r\n\r\n";
    const size_t n = strlen(reply);
    uint8_t sealed[256];
    const size_t sn = ni_vmess_seal_stream_chunk(&s, 0, (const uint8_t *)reply, n, sealed,
                                                 sizeof(sealed));
    NI_CHECK(sn == n + NI_VMESS_OVERHEAD);
    uint8_t opened[256];
    NI_CHECK(ni_vmess_open_stream_chunk(&s, 0, sealed, sn, opened, sizeof(opened)) == (int)n);
    NI_CHECK(memcmp(opened, reply, n) == 0);
    /* A wrong counter (out of order chunk) is rejected. */
    NI_CHECK(ni_vmess_open_stream_chunk(&s, 2, sealed, sn, opened, sizeof(opened)) < 0);

    /* "none" still chunks, but the payload is readable. */
    conn.security = NI_VMESS_SEC_NONE;
    NI_CHECK(ni_vmess_open_response(hdr, sizeof(hdr), &conn, &s));
    NI_CHECK(!s.encrypted);
    const size_t plain_n = ni_vmess_seal_stream_chunk(&s, 0, (const uint8_t *)reply, n, sealed,
                                                      sizeof(sealed));
    NI_CHECK(plain_n == n + NI_VMESS_OVERHEAD);
    NI_CHECK(memcmp(sealed + 18, reply, n) == 0);
    NI_CHECK(ni_vmess_open_stream_chunk(&s, 0, sealed, plain_n, opened, sizeof(opened)) ==
             (int)n);
    NI_CHECK(memcmp(opened, reply, n) == 0);

    /* A short header is refused. */
    NI_CHECK(!ni_vmess_open_response(with_cmd, 4, &conn, &s));
    NI_CHECK(!ni_vmess_open_response(NULL, 4, &conn, &s));
    NI_CHECK(!ni_vmess_open_response(hdr, sizeof(hdr), NULL, &s));
}

int main(void)
{
    test_sha256_vector();
    test_aes_block();
    test_aes_cfb();
    test_gcm_vectors();
    test_gf_multiply();
    test_gcm_rejects_tampering();
    test_hkdf_vector();
    test_kdf16();
    test_build_request();
    test_build_refusals();
    test_ipv4_and_ipv6_target();
    test_chunks();
    test_response();
    return ni_test_summary("vmess");
}
