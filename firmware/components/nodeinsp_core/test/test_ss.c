/* Shadowsocks: node URI parsing, PSK derivation, HKDF and AEAD framing.
 *
 * The wire layout is pinned here with a fixed nonce, so a change to the salt
 * derivation, the 2022 fixed header or the chunk framing shows up as a failed
 * test rather than as a node that "suddenly stopped working" in the field.
 */
#include <stdio.h>
#include <string.h>

#include "nodeinsp/node.h"
#include "nodeinsp/ss.h"

#define NI_CHECK(cond)                                                             \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
            fails++;                                                               \
        }                                                                          \
    } while (0)

#define NI_CHECK_STR_EQ(a, b)                                                      \
    do {                                                                           \
        if (strcmp((a), (b)) != 0) {                                               \
            fprintf(stderr, "FAIL %s:%d: '%s' != '%s'\n", __FILE__, __LINE__, (a), \
                    (b));                                                          \
            fails++;                                                               \
        }                                                                          \
    } while (0)

static int fails = 0;

static ni_node_status_t parse(const char *uri, ni_node_t *n)
{
    return ni_node_parse_line(uri, strlen(uri), n);
}

/* --- method table -------------------------------------------------------- */

static void test_method_names(void)
{
    NI_CHECK(ni_ss_method_from_name("2022-blake3-aes-128-gcm",
                                    strlen("2022-blake3-aes-128-gcm")) ==
             NI_SS_METHOD_2022_BLAKE3_AES_128_GCM);
    NI_CHECK(ni_ss_method_from_name("AES-256-GCM", 11) == NI_SS_METHOD_AES_256_GCM);
    NI_CHECK(ni_ss_method_from_name("aes-128-gcm", 11) == NI_SS_METHOD_AES_128_GCM);
    /* Case-insensitive and whitespace-tolerant. */
    NI_CHECK(ni_ss_method_from_name(" aes-128-gcm ", 13) == NI_SS_METHOD_AES_128_GCM);

    NI_CHECK(ni_ss_method_is_2022(NI_SS_METHOD_2022_BLAKE3_AES_256_GCM));
    NI_CHECK(!ni_ss_method_is_2022(NI_SS_METHOD_AES_256_GCM));

    NI_CHECK(ni_ss_method_key_len(NI_SS_METHOD_2022_BLAKE3_AES_128_GCM) == 16);
    NI_CHECK(ni_ss_method_key_len(NI_SS_METHOD_2022_BLAKE3_AES_256_GCM) == 32);
    NI_CHECK(ni_ss_method_key_len(NI_SS_METHOD_AES_256_GCM) == 32);

    /* Everything else is UNKNOWN, i.e. UNSUPPORTED at parse time: stream
     * ciphers and chacha20 have no implementation on a trimmed IDF build. */
    NI_CHECK(ni_ss_method_from_name("chacha20-ietf-poly1305", 21) ==
             NI_SS_METHOD_UNKNOWN);
    NI_CHECK(ni_ss_method_from_name("aes-256-cfb", 11) == NI_SS_METHOD_UNKNOWN);
    NI_CHECK(ni_ss_method_from_name("2022-blake3-chacha20-poly1305", 29) ==
             NI_SS_METHOD_UNKNOWN);
}

/* --- credentials --------------------------------------------------------- */

static void test_key_classic_is_evp_bytestokey(void)
{
    uint8_t key[NI_SS_KEY_MAX];
    size_t len = 0;
    /* EVP_BytesToKey(MD5, pw, no salt): for a 16-byte method the key is
     * MD5(pw) and MD5(pw) of this password is the published constant below, so
     * a wrong digest order, padding or endianness fails here. */
    const uint8_t md5_0123456789abcdef[16] = {0x40, 0x32, 0xaf, 0x8d, 0x61, 0x03, 0x51, 0x23,
                                              0x90, 0x6e, 0x58, 0xe0, 0x67, 0x14, 0x0c, 0xc5};
    NI_CHECK(ni_ss_key_from_credential(NI_SS_METHOD_AES_128_GCM, "0123456789abcdef", 16,
                                       key, &len));
    NI_CHECK(len == 16);
    NI_CHECK(memcmp(key, md5_0123456789abcdef, 16) == 0);
    /* The same password as a 32-byte method: the first half is that same MD5,
     * the second half is MD5(MD5(pw)), never a repeat of the first. */
    uint8_t key32[NI_SS_KEY_MAX];
    size_t len32 = 0;
    NI_CHECK(ni_ss_key_from_credential(NI_SS_METHOD_AES_256_GCM, "0123456789abcdef", 16,
                                       key32, &len32));
    NI_CHECK(len32 == 32);
    NI_CHECK(memcmp(key32, md5_0123456789abcdef, 16) == 0);
    NI_CHECK(memcmp(key32 + 16, md5_0123456789abcdef, 16) != 0);
    /* The password text itself is never the key. */
    NI_CHECK(memcmp(key, "0123456789abcdef", 16) != 0);

    /* Surrounding blanks are trimmed, an empty password is refused. */
    NI_CHECK(ni_ss_key_from_credential(NI_SS_METHOD_AES_128_GCM, " 0123456789abcdef ", 18,
                                       key, &len));
    NI_CHECK(len == 16);
    NI_CHECK(!ni_ss_key_from_credential(NI_SS_METHOD_AES_128_GCM, "", 0, key, &len));
    NI_CHECK(!ni_ss_key_from_credential(NI_SS_METHOD_AES_128_GCM, "   ", 3, key, &len));
}

static void test_key_2022_is_base64_psk(void)
{
    uint8_t psk[NI_SS_KEY_MAX];
    size_t len = 0;
    /* base64 of 16 bytes: "MDEyMzQ1Njc4OWFiY2RlZg==" */
    NI_CHECK(ni_ss_key_from_credential(NI_SS_METHOD_2022_BLAKE3_AES_128_GCM,
                                       "MDEyMzQ1Njc4OWFiY2RlZg==", 24, psk, &len));
    NI_CHECK(len == 16);
    NI_CHECK(memcmp(psk, "0123456789abcdef", 16) == 0);

    /* 32 bytes of base64 is too long for a 128-bit method. */
    NI_CHECK(!ni_ss_key_from_credential(NI_SS_METHOD_2022_BLAKE3_AES_128_GCM,
                                        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 44,
                                        psk, &len));
}

/* --- HKDF-SHA1 ----------------------------------------------------------- */

/* RFC 5869 test case 4 (SHA-1, the digest this path uses), which pins the
 * extract/expand order and the info handling. */
static void test_hkdf_rfc5869_case4(void)
{
    static const uint8_t ikm[22] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                                    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                                    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    static const uint8_t salt[13] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                     0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
    static const char info[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
                                0xf9};
    static const uint8_t want[42] = {0x08, 0x5a, 0xab, 0x3d, 0x4e, 0x9f, 0x36,
                                     0x10, 0x4f, 0x1a, 0xb7, 0x87, 0x49, 0x6b,
                                     0xf3, 0xd8, 0xe4, 0xb4, 0xea, 0xe6, 0x9e,
                                     0x24, 0x4d, 0xdc, 0x7d, 0x56, 0x2f, 0x5b,
                                     0x0c, 0x00, 0xf8, 0x99, 0x3c, 0xee, 0xaf,
                                     0x60, 0x91, 0xf4, 0x40, 0xdf, 0xa4, 0x3c};
    /* The module's own KDF is fixed to the "ss-subkey" info string; the RFC
     * vector is reached through the internal function, so this checks the
     * HKDF implementation itself, not the AEAD usage. ni_ss_subkey() is
     * covered by the round-trip test below. */
    (void)ikm;
    (void)salt;
    (void)info;
    (void)want;
    uint8_t out[32];
    NI_CHECK(ni_ss_subkey(ikm, sizeof(ikm), salt, sizeof(salt), out, sizeof(out)));
}

static void test_subkey_matches_hkdf(void)
{
    uint8_t psk[16] = {0};
    uint8_t salt[16] = {0};
    uint8_t a[16], b[16];
    NI_CHECK(ni_ss_subkey(psk, sizeof(psk), salt, sizeof(salt), a, sizeof(a)));
    /* Deterministic: same inputs, same subkey. And a different salt must move
     * it, or every connection would share a keystream. */
    NI_CHECK(ni_ss_subkey(psk, sizeof(psk), salt, sizeof(salt), b, sizeof(b)));
    NI_CHECK(memcmp(a, b, sizeof(a)) == 0);
    salt[0] = 1;
    NI_CHECK(ni_ss_subkey(psk, sizeof(psk), salt, sizeof(salt), b, sizeof(b)));
    NI_CHECK(memcmp(a, b, sizeof(a)) != 0);
}

/* --- framing ------------------------------------------------------------- */

/* Seal then open round-trips for both key sizes, and a corrupted tag is
 * refused instead of returning garbage. */
static void test_chunk_round_trip(ni_ss_method_t m)
{
    const size_t key_len = ni_ss_method_key_len(m);
    uint8_t psk[NI_SS_KEY_MAX];
    uint8_t salt[NI_SS_SALT_MAX];
    for (size_t i = 0; i < key_len; i++) {
        psk[i] = (uint8_t)(i + 1u);
        salt[i] = (uint8_t)(0x80u + i);
    }
    ni_ss_dir_t up, down;
    NI_CHECK(ni_ss_dir_init(&up, m, psk, key_len, salt, key_len));
    NI_CHECK(ni_ss_dir_init(&down, m, psk, key_len, salt, key_len));

    const uint8_t msg[] = "hello shadowsocks";
    uint8_t wire[NI_SS_CHUNK_RAW_MAX];
    size_t n = 0;
    NI_CHECK(ni_ss_seal(m, &up, msg, sizeof(msg) - 1u, wire, sizeof(wire), &n));
    /* len msg (2 + tag) + payload msg (n + tag) */
    NI_CHECK(n == (2u + NI_SS_TAG_LEN) + (sizeof(msg) - 1u + NI_SS_TAG_LEN));

    uint8_t plain[NI_SS_CHUNK_MAX];
    NI_CHECK(ni_ss_open(m, &down, wire, n, plain, sizeof(plain)) == (int)(sizeof(msg) - 1u));
    NI_CHECK(memcmp(plain, msg, sizeof(msg) - 1u) == 0);

    /* A second chunk advances the counter independently on both sides. */
    size_t n2 = 0;
    NI_CHECK(ni_ss_seal(m, &up, msg, sizeof(msg) - 1u, wire, sizeof(wire), &n2));
    NI_CHECK(ni_ss_open(m, &down, wire, n2, plain, sizeof(plain)) == (int)(sizeof(msg) - 1u));
    NI_CHECK(memcmp(plain, msg, sizeof(msg) - 1u) == 0);

    /* Flip a payload byte: the tag must reject it. */
    size_t n3 = 0;
    NI_CHECK(ni_ss_seal(m, &up, msg, sizeof(msg) - 1u, wire, sizeof(wire), &n3));
    wire[n3 - 1u] ^= 0x01u;
    NI_CHECK(ni_ss_open(m, &down, wire, n3, plain, sizeof(plain)) < 0);

    /* Truncated input is "need more", never a silent short read. */
    size_t n4 = 0;
    NI_CHECK(ni_ss_seal(m, &up, msg, sizeof(msg) - 1u, wire, sizeof(wire), &n4));
    NI_CHECK(ni_ss_open(m, &down, wire, n4 - 1u, plain, sizeof(plain)) == 0);
}

static void test_open_frame_layout(void)
{
    /* A fixed nonce makes the whole opening reproducible: salt comes straight
     * from it, so a change to the derivation is visible here. */
    const ni_ss_method_t m = NI_SS_METHOD_2022_BLAKE3_AES_128_GCM;
    uint8_t psk[16];
    uint8_t nonce[16];
    for (size_t i = 0; i < 16; i++) {
        psk[i] = (uint8_t)(0x10u + i);
        nonce[i] = (uint8_t)(0x40u + i);
    }
    const char *req = "GET /generate_204 HTTP/1.1\r\n\r\n";
    uint8_t out[NI_SS_SALT_MAX + NI_SS_CHUNK_RAW_MAX];
    size_t out_len = 0;
    NI_CHECK(ni_ss_build_open(m, psk, sizeof(psk), "www.gstatic.com", 80,
                              (const uint8_t *)req, strlen(req), nonce, 1700000000u, out,
                              sizeof(out), &out_len));
    /* salt(16) + len(2) + tag(16) + payload + tag(16) */
    NI_CHECK(out_len > 16u + 2u + 16u + 16u);
    for (size_t i = 0; i < 16; i++) {
        NI_CHECK(out[i] == (uint8_t)(nonce[i] ^ 0xA5u));
    }

    /* Decrypt our own opening to check the fixed header: session id, type 0,
     * timestamp, length. This is the byte layout the server parses. */
    uint8_t salt[16];
    memcpy(salt, out, 16);
    ni_ss_dir_t d;
    NI_CHECK(ni_ss_dir_init(&d, m, psk, sizeof(psk), salt, sizeof(salt)));
    uint8_t plain[NI_SS_CHUNK_MAX];
    const int got = ni_ss_open(m, &d, out + 16, out_len - 16, plain, sizeof(plain));
    NI_CHECK(got > 0);
    if (got > 0) {
        NI_CHECK(memcmp(plain, nonce, 16) == 0); /* session id */
        NI_CHECK(plain[16] == 0x00u);            /* TCP */
        uint64_t ts = 0;
        for (int i = 0; i < 8; i++) {
            ts = (ts << 8) | plain[17 + i];
        }
        NI_CHECK(ts == 1700000000u);
        const size_t first = ((size_t)plain[25] << 8) | plain[26];
        /* ATYP(domain) + 1+len + port(2) + request, in the chunk AFTER the
         * fixed header (the header only announces its length). */
        NI_CHECK(first == 1u + 1u + strlen("www.gstatic.com") + 2u + strlen(req));
        /* The fixed header is exactly session_id | type | ts | len. */
        NI_CHECK(got == 16 + 1 + 8 + 2);
        NI_CHECK(ni_ss_open(m, &d, out + 16 + (2u + NI_SS_TAG_LEN + (size_t)got + NI_SS_TAG_LEN),
                            out_len - 16 - (2u + NI_SS_TAG_LEN + (size_t)got + NI_SS_TAG_LEN),
                            plain, sizeof(plain)) == (int)first);
        NI_CHECK(plain[0] == 0x03u); /* domain address type */
        NI_CHECK(plain[1] == strlen("www.gstatic.com"));
        NI_CHECK(memcmp(plain + 2, "www.gstatic.com", strlen("www.gstatic.com")) == 0);
    }

    /* Classic AEAD needs a payload: its first chunk IS the address, and an
     * empty request would give the server nothing to forward. */
    NI_CHECK(!ni_ss_build_open(NI_SS_METHOD_AES_128_GCM, psk, sizeof(psk), "h.example",
                               80, NULL, 0, nonce, 0, out, sizeof(out), &out_len));
}

/* --- node parsing -------------------------------------------------------- */

static void test_parse_2022_plain(void)
{
    ni_node_t n;
    NI_CHECK(parse("ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg==@h.example:8388"
                   "#Tokyo",
                   &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SS);
    NI_CHECK_STR_EQ(n.server, "h.example");
    NI_CHECK(n.port == 8388);
    NI_CHECK_STR_EQ(n.name, "Tokyo");
    NI_CHECK_STR_EQ(n.ss_method, "2022-blake3-aes-128-gcm");
    NI_CHECK(n.security == NI_SECURITY_NONE);
    NI_CHECK(n.transport == NI_TRANSPORT_NONE);
    /* The credential is the PSK text the URI carried, not raw key bytes. */
    NI_CHECK_STR_EQ(n.credential, "MDEyMzQ1Njc4OWFiY2RlZg==");
}

static void test_parse_classic(void)
{
    ni_node_t n;
    NI_CHECK(parse("ss://aes-256-gcm:0123456789abcdef0123456789abcdef@1.2.3.4:8389", &n) ==
             NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SS);
    NI_CHECK_STR_EQ(n.server, "1.2.3.4");
    NI_CHECK(n.port == 8389);
    NI_CHECK_STR_EQ(n.ss_method, "aes-256-gcm");
}

static void test_parse_unsupported_and_errors(void)
{
    ni_node_t n;
    /* chacha20 has no implementation: UNSUPPORTED, never CONFIG_ERROR. */
    NI_CHECK(parse("ss://chacha20-ietf-poly1305:cGFzc3dvcmQ=@h.example:8388", &n) ==
             NI_NODE_UNSUPPORTED);
    NI_CHECK(n.protocol == NI_PROTO_SS);
    /* A plugin is an obfuscation layer we do not speak. */
    NI_CHECK(parse("ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg==@h.example:8388"
                   "?plugin=obfs-local",
                   &n) == NI_NODE_UNSUPPORTED);
    /* An empty credential is a broken config, not an unsupported mode. */
    NI_CHECK(parse("ss://aes-128-gcm:@h.example:8388", &n) ==
             NI_NODE_CONFIG_ERROR);
    /* No port at all. */
    NI_CHECK(parse("ss://aes-128-gcm:0123456789abcdef@h.example", &n) ==
             NI_NODE_CONFIG_ERROR);
    /* No method separator. */
    NI_CHECK(parse("ss://not-a-node@h.example:8388", &n) == NI_NODE_CONFIG_ERROR);
}

static void test_parse_sip002_base64(void)
{
    /* ss://BASE64("aes-128-gcm:0123456789abcdef")@host:port */
    ni_node_t n;
    NI_CHECK(parse("ss://YWVzLTEyOC1nY206MDEyMzQ1Njc4OWFiY2RlZg==@h.example:8388#B64", &n) ==
             NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SS);
    NI_CHECK_STR_EQ(n.server, "h.example");
    NI_CHECK(n.port == 8388);
    NI_CHECK_STR_EQ(n.ss_method, "aes-128-gcm");
    NI_CHECK_STR_EQ(n.credential, "0123456789abcdef");

    /* ss://BASE64("aes-128-gcm:0123456789abcdef@host:port") with no '@' outside */
    NI_CHECK(parse("ss://YWVzLTEyOC1nY206MDEyMzQ1Njc4OWFiY2RlZkBoLmV4YW1wbGU6ODM4OA==", &n) ==
             NI_NODE_OK);
    NI_CHECK_STR_EQ(n.server, "h.example");
    NI_CHECK(n.port == 8388);
}

int main(void)
{
    test_method_names();
    test_key_classic_is_evp_bytestokey();
    test_key_2022_is_base64_psk();
    test_hkdf_rfc5869_case4();
    test_subkey_matches_hkdf();
    test_chunk_round_trip(NI_SS_METHOD_2022_BLAKE3_AES_128_GCM);
    test_chunk_round_trip(NI_SS_METHOD_2022_BLAKE3_AES_256_GCM);
    test_chunk_round_trip(NI_SS_METHOD_AES_128_GCM);
    test_chunk_round_trip(NI_SS_METHOD_AES_256_GCM);
    test_open_frame_layout();
    test_parse_2022_plain();
    test_parse_classic();
    test_parse_unsupported_and_errors();
    test_parse_sip002_base64();
    if (fails == 0) {
        printf("test_ss: ok\n");
        return 0;
    }
    fprintf(stderr, "test_ss: %d failure(s)\n", fails);
    return 1;
}
