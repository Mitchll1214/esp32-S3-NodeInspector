/* Host test: VLESS request framing (stage 3, p3_vless).
 *
 * Byte-exact contracts, verified against the VLESS wire format:
 *   - header layering: version, uuid, addon_len, cmd, port, atype, address
 *   - the atype matches the address family actually written
 *   - a bad credential / port / host is refused, not sent half-built
 *   - the server response header length is computed, not guessed
 *   - the WS upgrade is verified (101 + correct Sec-WebSocket-Accept), so a
 *     captive portal cannot pass as a node
 */
#include "ni_test.h"

#include "nodeinsp/vless.h"

static const char *UUID = "b831381d-6324-4d53-ad4f-8cda48b30811";

/* The 16 raw bytes the UUID above must decode to. */
static const uint8_t UUID_BYTES[16] = {
    0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53,
    0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08, 0x11,
};

static void test_header_domain(void)
{
    uint8_t buf[NI_VLESS_HEADER_MAX];
    size_t n = 0;
    NI_CHECK(ni_vless_build_header(UUID, "example.com", 443, buf, sizeof(buf), &n));
    /* version + uuid + addon_len + cmd + port(2) + atype + len + 11 chars */
    NI_CHECK(n == 1u + 16u + 1u + 1u + 2u + 1u + 1u + 11u);

    size_t o = 0;
    NI_CHECK(buf[o++] == 0x00); /* version */
    NI_CHECK(memcmp(buf + o, UUID_BYTES, 16) == 0);
    o += 16;
    NI_CHECK(buf[o++] == 0x00); /* addon length: none */
    NI_CHECK(buf[o++] == 0x01); /* command: TCP */
    NI_CHECK(buf[o++] == 0x01); /* port 443 big endian */
    NI_CHECK(buf[o++] == 0xBB);
    NI_CHECK(buf[o++] == NI_VLESS_ATYPE_DOMAIN);
    NI_CHECK(buf[o++] == 11);
    NI_CHECK(memcmp(buf + o, "example.com", 11) == 0);
    NI_CHECK(o + 11 == n);
}

static void test_header_ipv4(void)
{
    uint8_t buf[NI_VLESS_HEADER_MAX];
    size_t n = 0;
    NI_CHECK(ni_vless_build_header(UUID, "192.0.2.10", 8443, buf, sizeof(buf), &n));
    NI_CHECK(n == 1u + 16u + 1u + 1u + 2u + 1u + 4u);
    const size_t at = 1u + 16u + 1u + 1u + 2u;
    NI_CHECK(buf[at] == NI_VLESS_ATYPE_IPV4);
    /* The address is written as 4 binary octets, not text. */
    NI_CHECK(buf[at + 1] == 192 && buf[at + 2] == 0 && buf[at + 3] == 2 &&
             buf[at + 4] == 10);
}

static void test_header_ipv6(void)
{
    uint8_t buf[NI_VLESS_HEADER_MAX];
    size_t n = 0;
    /* Bracketed form, as a URI carries it. */
    NI_CHECK(ni_vless_build_header(UUID, "[2001:db8::1]", 443, buf, sizeof(buf), &n));
    NI_CHECK(n == 1u + 16u + 1u + 1u + 2u + 1u + 16u);
    const size_t at = 1u + 16u + 1u + 1u + 2u;
    NI_CHECK(buf[at] == NI_VLESS_ATYPE_IPV6);
    NI_CHECK(buf[at + 1] == 0x20 && buf[at + 2] == 0x01);  /* 2001 */
    NI_CHECK(buf[at + 3] == 0x0d && buf[at + 4] == 0xb8);  /* 0db8 */
    NI_CHECK(buf[at + 15] == 0x00 && buf[at + 16] == 0x01); /* ::1 */
}

static void test_atype_classification(void)
{
    NI_CHECK(ni_vless_atype_for("example.com") == NI_VLESS_ATYPE_DOMAIN);
    NI_CHECK(ni_vless_atype_for("192.0.2.10") == NI_VLESS_ATYPE_IPV4);
    NI_CHECK(ni_vless_atype_for("[2001:db8::1]") == NI_VLESS_ATYPE_IPV6);
    /* Out-of-range octets are a name, not an address: the frame would be
     * wrong if this were accepted as IPv4. */
    NI_CHECK(ni_vless_atype_for("999.0.0.1") == NI_VLESS_ATYPE_DOMAIN);
    NI_CHECK(ni_vless_atype_for("1.2.3") == NI_VLESS_ATYPE_DOMAIN);
    NI_CHECK(ni_vless_atype_for("") == 0);
    NI_CHECK(ni_vless_atype_for(NULL) == 0);
    NI_CHECK(ni_vless_atype_for("[::1") == 0); /* unbalanced bracket */
}

static void test_header_rejects_bad(void)
{
    uint8_t buf[NI_VLESS_HEADER_MAX];
    size_t n = 123;
    /* A credential that is not a UUID must never reach the wire. */
    NI_CHECK(!ni_vless_build_header("not-a-uuid", "example.com", 443, buf, sizeof(buf), &n));
    NI_CHECK(!ni_vless_build_header("", "example.com", 443, buf, sizeof(buf), &n));
    NI_CHECK(!ni_vless_build_header(NULL, "example.com", 443, buf, sizeof(buf), &n));
    /* Port 0 is not a connectable target. */
    NI_CHECK(!ni_vless_build_header(UUID, "example.com", 0, buf, sizeof(buf), &n));
    NI_CHECK(!ni_vless_build_header(UUID, "", 443, buf, sizeof(buf), &n));
    /* Too small a buffer: refuse rather than write a partial header. */
    NI_CHECK(!ni_vless_build_header(UUID, "example.com", 443, buf, 10, &n));
    NI_CHECK(!ni_vless_build_header(UUID, "example.com", 443, NULL, 100, &n));
    NI_CHECK(!ni_vless_build_header(UUID, "example.com", 443, buf, sizeof(buf), NULL));
}

static void test_header_accepts_uppercase_uuid(void)
{
    /* Hex case does not change the identity: both spellings must produce the
     * same 16 bytes, or the same node would authenticate differently. */
    uint8_t a[NI_VLESS_HEADER_MAX], b[NI_VLESS_HEADER_MAX];
    size_t na = 0, nb = 0;
    NI_CHECK(ni_vless_build_header(UUID, "example.com", 443, a, sizeof(a), &na));
    NI_CHECK(ni_vless_build_header("B831381D-6324-4D53-AD4F-8CDA48B30811", "example.com",
                                   443, b, sizeof(b), &nb));
    NI_CHECK(na == nb && memcmp(a, b, na) == 0);
}

static void test_response_need(void)
{
    /* Nothing seen: the minimum header is 2 bytes. */
    NI_CHECK(ni_vless_response_need(NULL, 0) == 2);
    NI_CHECK(ni_vless_response_need((const uint8_t *)"\x00", 1) == 2);
    /* Version 0, addon length 0: 2-byte header. */
    NI_CHECK(ni_vless_response_need((const uint8_t *)"\x00\x00", 2) == 2);
    /* Version 0, addon length 5: 7-byte header. */
    const uint8_t v5[2] = {0x00, 0x05};
    NI_CHECK(ni_vless_response_need(v5, 2) == 7);
    /* A reply that does not echo version 0 is not VLESS. */
    const uint8_t bad[2] = {0x01, 0x00};
    NI_CHECK(ni_vless_response_need(bad, 2) == 0);
}

static void test_ws_request(void)
{
    uint8_t buf[NI_VLESS_WS_REQ_MAX];
    const char *key = "dGhlIHNhbXBsZSBub25jZQ==";
    const size_t n = ni_vless_ws_request("example.com", "/ws", key, buf, sizeof(buf));
    NI_CHECK(n > 0);
    buf[n] = '\0';
    NI_CHECK(strstr((const char *)buf, "GET /ws HTTP/1.1\r\n") == (const char *)buf);
    NI_CHECK(strstr((const char *)buf, "Host: example.com\r\n") != NULL);
    NI_CHECK(strstr((const char *)buf, "Upgrade: websocket\r\n") != NULL);
    NI_CHECK(strstr((const char *)buf, "Connection: Upgrade\r\n") != NULL);
    NI_CHECK(strstr((const char *)buf, "Sec-WebSocket-Version: 13\r\n") != NULL);
    /* Must be terminated by a blank line, or the server waits forever. */
    NI_CHECK(n >= 4 && memcmp(buf + n - 4, "\r\n\r\n", 4) == 0);

    /* An empty path means the root, never a malformed request line. */
    const size_t n2 = ni_vless_ws_request("h", "", key, buf, sizeof(buf));
    NI_CHECK(n2 > 0);
    buf[n2] = '\0';
    NI_CHECK(strstr((const char *)buf, "GET / HTTP/1.1") != NULL);

    /* Too small a buffer, or a missing key, is refused. */
    NI_CHECK(ni_vless_ws_request("example.com", "/ws", key, buf, 10) == 0);
    NI_CHECK(ni_vless_ws_request("example.com", "/ws", "", buf, sizeof(buf)) == 0);
    NI_CHECK(ni_vless_ws_request("example.com", "/ws", NULL, buf, sizeof(buf)) == 0);
}

static void test_ws_accept(void)
{
    /* RFC 6455 §1.3 worked example: this key must yield this accept value. */
    const char *key = "dGhlIHNhbXBsZSBub25jZQ==";
    const char *resp =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "\r\n";
    NI_CHECK(ni_vless_ws_accept_ok(resp, strlen(resp), key));

    /* Wrong accept value: a proxy or captive portal. */
    const char *bad =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";
    NI_CHECK(!ni_vless_ws_accept_ok(bad, strlen(bad), key));

    /* Right accept value but not a 101. */
    const char *http200 =
        "HTTP/1.1 200 OK\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    NI_CHECK(!ni_vless_ws_accept_ok(http200, strlen(http200), key));

    /* No accept header at all. */
    const char *none = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
    NI_CHECK(!ni_vless_ws_accept_ok(none, strlen(none), key));

    /* An accept value in the *body* must not satisfy the check. */
    const char *trap =
        "HTTP/1.1 101 Switching Protocols\r\n\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    NI_CHECK(!ni_vless_ws_accept_ok(trap, strlen(trap), key));

    /* A different key cannot validate the same response. */
    NI_CHECK(!ni_vless_ws_accept_ok(resp, strlen(resp), "other-key"));

    NI_CHECK(!ni_vless_ws_accept_ok(NULL, 0, key));
    NI_CHECK(!ni_vless_ws_accept_ok(resp, strlen(resp), NULL));
}

static void test_ws_frame(void)
{
    uint8_t mask[4] = {0x37, 0xfa, 0x21, 0x3d};
    uint8_t out[2u + 4u + 125u];
    const uint8_t payload[] = "Hello";
    const size_t n = ni_vless_ws_frame(payload, 5, mask, out, sizeof(out));
    NI_CHECK(n == 2u + 4u + 5u);
    NI_CHECK(out[0] == 0x82);            /* FIN + binary */
    NI_CHECK(out[1] == (0x80 | 5));      /* MASK + length 5 */
    NI_CHECK(memcmp(out + 2, mask, 4) == 0);
    /* Payload is XOR-masked, not copied verbatim. */
    for (int i = 0; i < 5; i++) {
        NI_CHECK(out[6 + i] == (uint8_t)(payload[i] ^ mask[i & 3]));
    }
    NI_CHECK(memcmp(out + 6, payload, 5) != 0);

    /* Oversized payload / short buffer: refuse rather than emit a bad frame. */
    uint8_t big[126];
    memset(big, 'A', sizeof(big));
    NI_CHECK(ni_vless_ws_frame(big, 126, mask, out, sizeof(out)) == 0);
    NI_CHECK(ni_vless_ws_frame(payload, 5, mask, out, 5) == 0);
    NI_CHECK(ni_vless_ws_frame(payload, 5, NULL, out, sizeof(out)) == 0);
}

int main(void)
{
    test_header_domain();
    test_header_ipv4();
    test_header_ipv6();
    test_atype_classification();
    test_header_rejects_bad();
    test_header_accepts_uppercase_uuid();
    test_response_need();
    test_ws_request();
    test_ws_accept();
    test_ws_frame();
    return ni_test_summary("vless");
}
