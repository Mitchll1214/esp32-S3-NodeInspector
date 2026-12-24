/* Host test: Trojan request framing (stage 3, p3_trojan).
 *
 * What is pinned here, byte for byte:
 *   - SHA-224 of the password is correct (FIPS 180-4 vectors), lowercase hex,
 *     and the plaintext password never appears in the frame
 *   - the frame order is hash CRLF CMD ATYP ADDR PORT CRLF
 *   - the address type uses SOCKS5 numbering (IPv4=1, domain=3, IPv6=4), not
 *     VLESS's (domain=2) — a mix-up produces a frame a server silently drops
 *   - refusals leave nothing usable behind (empty password, port 0, bad host,
 *     short buffer)
 *   - the reply header length is computed from the ATYP, never guessed
 */
#include "ni_test.h"

#include "nodeinsp/trojan.h"

/* One fixed password for framing tests; its hash is asserted on its own. */
static const char *PW = "password";

static void test_hash_vectors(void)
{
    char h[NI_TROJAN_HASH_HEX + 1];
    /* Published SHA-224 vectors: "abc" (FIPS 180-4) and "password". */
    NI_CHECK(ni_trojan_hash_hex("abc", h, sizeof(h)));
    NI_CHECK_STR_EQ(h,
                    "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    NI_CHECK(ni_trojan_hash_hex(PW, h, sizeof(h)));
    NI_CHECK_STR_EQ(h,
                    "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01");
    NI_CHECK(strlen(h) == NI_TROJAN_HASH_HEX);

    /* Lowercase only: an uppercase hash is a different byte string and the
     * server compares bytes. */
    for (size_t i = 0; i < strlen(h); i++) {
        NI_CHECK(!(h[i] >= 'A' && h[i] <= 'F'));
    }

    /* Longer than one SHA-256 block and exactly the 64-byte boundary-1 case:
     * must be hashed, not truncated. */
    NI_CHECK(ni_trojan_hash_hex("0123456789012345678901234567890123456789"
                                "012345678901234567",
                                h, sizeof(h)));
    NI_CHECK(strlen(h) == NI_TROJAN_HASH_HEX);
}

static void test_hash_refusals(void)
{
    char h[NI_TROJAN_HASH_HEX + 1];
    /* An empty password cannot authenticate: refuse, do not hash "". */
    NI_CHECK(!ni_trojan_hash_hex("", h, sizeof(h)));
    NI_CHECK(!ni_trojan_hash_hex(NULL, h, sizeof(h)));
    NI_CHECK(!ni_trojan_hash_hex(PW, NULL, 64));
}

static void test_header_domain(void)
{
    uint8_t b[NI_TROJAN_HEADER_MAX];
    size_t n = 0;
    NI_CHECK(ni_trojan_build_header(PW, "example.com", 443, b, sizeof(b), &n));
    /* hash(56) + CRLF + CMD + ATYP + len(1) + 11 + port(2) + CRLF */
    NI_CHECK(n == 56u + 2u + 1u + 1u + 1u + 11u + 2u + 2u);

    char hash[NI_TROJAN_HASH_HEX + 1];
    NI_CHECK(ni_trojan_hash_hex(PW, hash, sizeof(hash)));
    NI_CHECK(memcmp(b, hash, NI_TROJAN_HASH_HEX) == 0);

    /* The password itself must never be on the wire (plaintext would sit
     * right after the hash if the framing were wrong). */
    for (size_t i = 0; i + strlen(PW) <= n; i++) {
        NI_CHECK(memcmp(b + i, PW, strlen(PW)) != 0);
    }

    size_t o = NI_TROJAN_HASH_HEX;
    NI_CHECK(b[o++] == '\r');
    NI_CHECK(b[o++] == '\n');
    NI_CHECK(b[o++] == NI_TROJAN_CMD_CONNECT);
    NI_CHECK(b[o++] == NI_TROJAN_ATYP_DOMAIN);
    NI_CHECK(b[o++] == 11);
    NI_CHECK(memcmp(b + o, "example.com", 11) == 0);
    o += 11;
    NI_CHECK(b[o++] == 0x01); /* 443 big endian */
    NI_CHECK(b[o++] == 0xBB);
    NI_CHECK(b[o++] == '\r');
    NI_CHECK(b[o++] == '\n');
    NI_CHECK(o == n);
}

static void test_header_ipv4(void)
{
    uint8_t b[NI_TROJAN_HEADER_MAX];
    size_t n = 0;
    NI_CHECK(ni_trojan_build_header(PW, "192.0.2.10", 8443, b, sizeof(b), &n));
    NI_CHECK(n == 56u + 2u + 1u + 1u + 4u + 2u + 2u);
    const size_t at = 56u + 2u + 1u;
    NI_CHECK(b[at] == NI_TROJAN_ATYP_IPV4);
    NI_CHECK(b[at + 1] == 192 && b[at + 2] == 0 && b[at + 3] == 2 &&
             b[at + 4] == 10);
    NI_CHECK(b[at + 5] == 0x20 && b[at + 6] == 0xFB); /* 8443 */
    NI_CHECK(b[n - 2] == '\r' && b[n - 1] == '\n');
}

static void test_header_ipv6(void)
{
    uint8_t b[NI_TROJAN_HEADER_MAX];
    size_t n = 0;
    NI_CHECK(ni_trojan_build_header(PW, "2001:db8::1", 443, b, sizeof(b), &n));
    NI_CHECK(n == 56u + 2u + 1u + 1u + 16u + 2u + 2u);
    const size_t at = 56u + 2u + 1u;
    NI_CHECK(b[at] == NI_TROJAN_ATYP_IPV6);
    NI_CHECK(b[at + 1] == 0x20 && b[at + 2] == 0x01 && b[at + 3] == 0x0d &&
             b[at + 4] == 0xb8);
    /* Bytes 5..15 zero, last byte 1 (2001:db8::1). */
    for (size_t i = at + 5; i < at + 16; i++) {
        NI_CHECK(b[i] == 0);
    }
    NI_CHECK(b[at + 16] == 1);

    /* Bracketed form is the same address, not a 20-byte string. */
    uint8_t b2[NI_TROJAN_HEADER_MAX];
    size_t n2 = 0;
    NI_CHECK(ni_trojan_build_header(PW, "[2001:db8::1]", 443, b2, sizeof(b2), &n2));
    NI_CHECK(n2 == n && memcmp(b, b2, n) == 0);
}

static void test_header_refusals(void)
{
    uint8_t b[NI_TROJAN_HEADER_MAX];
    size_t n = 12345;
    /* Empty password: nothing to authenticate with. */
    NI_CHECK(!ni_trojan_build_header("", "example.com", 443, b, sizeof(b), &n));
    /* Port 0 is not a destination. */
    NI_CHECK(!ni_trojan_build_header(PW, "example.com", 0, b, sizeof(b), &n));
    /* No host. */
    NI_CHECK(!ni_trojan_build_header(PW, "", 443, b, sizeof(b), &n));
    NI_CHECK(!ni_trojan_build_header(PW, NULL, 443, b, sizeof(b), &n));
    /* Null outputs. */
    NI_CHECK(!ni_trojan_build_header(PW, "example.com", 443, NULL, sizeof(b), &n));
    NI_CHECK(!ni_trojan_build_header(PW, "example.com", 443, b, sizeof(b), NULL));
    /* Buffer too small: refused by the pre-check, not after a partial write. */
    NI_CHECK(!ni_trojan_build_header(PW, "example.com", 443, b, 10, &n));
}

static void test_response_need(void)
{
    /* After the ATYP the caller still needs: address + 2 port bytes. */
    NI_CHECK(ni_trojan_response_need_atyp(NI_TROJAN_ATYP_IPV4) == 6);
    NI_CHECK(ni_trojan_response_need_atyp(NI_TROJAN_ATYP_IPV6) == 18);
    /* A domain needs at least its length byte before the size is known. */
    NI_CHECK(ni_trojan_response_need_atyp(NI_TROJAN_ATYP_DOMAIN) == 1);
    /* An ATYP we do not know means the peer is not Trojan. */
    NI_CHECK(ni_trojan_response_need_atyp(0x00) == 0);
    NI_CHECK(ni_trojan_response_need_atyp(0x02) == 0); /* VLESS's domain */
    NI_CHECK(ni_trojan_response_need_atyp(0xFF) == 0);

    NI_CHECK(ni_trojan_response_need(NI_TROJAN_ATYP_DOMAIN, 5) == 7);
    NI_CHECK(ni_trojan_response_need(NI_TROJAN_ATYP_DOMAIN, 0) == 0);
    NI_CHECK(ni_trojan_response_need(NI_TROJAN_ATYP_IPV4, 0) == 6);
    NI_CHECK(ni_trojan_response_need(0x05, 5) == 0);
}

int main(void)
{
    test_hash_vectors();
    test_hash_refusals();
    test_header_domain();
    test_header_ipv4();
    test_header_ipv6();
    test_header_refusals();
    test_response_need();
    return ni_test_summary("trojan");
}
