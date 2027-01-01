/* Host test: unified node model + proxy URI parsing (stage 2).
 *
 * The contracts that matter here:
 *   - http / https / socks4 / socks4a / socks5 parse into the same struct
 *   - a bare `host:port` line is the plain proxy shape and defaults to HTTP
 *   - a transport the device cannot speak, or an unreadable security layer,
 *     is UNSUPPORTED, never CONFIG_ERROR and never folded into plain TCP
 *     (PRD §6.3: UNSUPPORTED must not be counted as INVALID)
 *   - vless://, ss:// and every other foreign scheme is NOT_TARGET and never
 *     enters the check queue
 *   - fingerprint ignores the display name, endpoint ignores the credential
 */
#include <string.h>

#include "ni_test.h"
#include "nodeinsp/node.h"

static ni_node_status_t parse(const char *s, ni_node_t *n)
{
    ni_node_status_t st = ni_node_parse_line(s, strlen(s), n);
    return st;
}

static void test_http_proxy_with_auth(void)
{
    ni_node_t n;
    const char *uri = "http://alice:s3cr%40t@proxy.example.org:8080"
                      "?sni=sni.example.org#Tokyo%20Node";
    NI_CHECK(parse(uri, &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_HTTP);
    NI_CHECK(n.transport == NI_TRANSPORT_NONE);
    NI_CHECK(n.security == NI_SECURITY_NONE);
    NI_CHECK(n.port == 8080);
    NI_CHECK_STR_EQ(n.server, "proxy.example.org");
    /* The whole userinfo is one credential: the checker splits user/pass. */
    NI_CHECK_STR_EQ(n.credential, "alice:s3cr@t");
    NI_CHECK_STR_EQ(n.sni, "sni.example.org");
    NI_CHECK_STR_EQ(n.name, "Tokyo Node");
    NI_CHECK(n.fingerprint != 0);
    NI_CHECK(n.endpoint != 0);

    /* No userinfo is legal for an HTTP proxy: nothing to authenticate. */
    NI_CHECK(parse("http://proxy.example.org:3128", &n) == NI_NODE_OK);
    NI_CHECK_STR_EQ(n.credential, "");
}

static void test_proxy_default_port_by_scheme(void)
{
    ni_node_t n;
    NI_CHECK(parse("http://h.example", &n) == NI_NODE_OK);
    NI_CHECK(n.port == 80);
    NI_CHECK(parse("https://h.example", &n) == NI_NODE_OK);
    NI_CHECK(n.port == 443);
    NI_CHECK(n.protocol == NI_PROTO_HTTPS);
    NI_CHECK(n.security == NI_SECURITY_TLS);
    NI_CHECK(parse("socks4://h.example", &n) == NI_NODE_OK);
    NI_CHECK(n.port == 1080);
    NI_CHECK(parse("socks4a://h.example", &n) == NI_NODE_OK);
    NI_CHECK(parse("socks5h://h.example", &n) == NI_NODE_OK);
    NI_CHECK(parse("socks://h.example", &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SOCKS5);
    NI_CHECK(n.port == 1080);
}

static void test_http_tls_by_query(void)
{
    ni_node_t n;
    /* `tls=1` turns a plain http:// line into a TLS tunnel without changing
     * the scheme: the proxy still speaks HTTP CONNECT inside TLS. */
    NI_CHECK(parse("http://u:p@h.example:8443?tls=1&alpn=h2", &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_HTTP);
    NI_CHECK(n.security == NI_SECURITY_TLS);
    NI_CHECK_STR_EQ(n.alpn, "h2");
    NI_CHECK(parse("http://h.example:8443?security=tls&insecure=1", &n) == NI_NODE_OK);
    NI_CHECK(n.security == NI_SECURITY_TLS);
    NI_CHECK(n.allow_insecure);
}

static void test_socks5_credentials(void)
{
    ni_node_t n;
    NI_CHECK(parse("socks5://bob:pa%3Ass@10.0.0.1:1080#S", &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SOCKS5);
    NI_CHECK(n.transport == NI_TRANSPORT_NONE);
    NI_CHECK(n.security == NI_SECURITY_NONE);
    NI_CHECK(n.port == 1080);
    NI_CHECK_STR_EQ(n.server, "10.0.0.1");
    NI_CHECK_STR_EQ(n.credential, "bob:pa:ss");
    NI_CHECK_STR_EQ(n.name, "S");
    /* A SOCKS server that needs no auth is legal too. */
    NI_CHECK(parse("socks4a://5.6.7.8:1080", &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SOCKS4A);
    NI_CHECK_STR_EQ(n.credential, "");
}

static void test_bad_port_is_config_error(void)
{
    ni_node_t n;
    NI_CHECK(parse("http://h.example:70000", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "bad port");
    /* the protocol stays attributable even when the URI is unusable */
    NI_CHECK(n.protocol == NI_PROTO_HTTP);
}

static void test_missing_host_is_config_error(void)
{
    ni_node_t n;
    NI_CHECK(parse("socks5://user:pass@:1080", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "missing host");
    NI_CHECK(n.protocol == NI_PROTO_SOCKS5);
}

static void test_bare_endpoint(void)
{
    ni_node_t n;
    /* A scheme-less `host:port` row is not a proxy line: nothing says what it
     * speaks, so it is a config error named as such and the container drops
     * it as prose (same verdict as the Rust core). */
    NI_CHECK(parse("198.51.100.7:3128", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "no scheme");
    NI_CHECK(parse("[2001:db8::1]:8080", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "no scheme");
    /* No ':' at all is the same answer, not a different one. */
    NI_CHECK(parse("198.51.100.7", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "no scheme");
}

static void test_foreign_schemes_not_target(void)
{
    ni_node_t n;
    /* Every scheme the device does not speak is counted, never checked: its
     * authority section is not ours to validate. */
    NI_CHECK(parse("vless://x@1.2.3.4:443?security=tls#v", &n) == NI_NODE_NOT_TARGET);
    NI_CHECK(n.protocol == NI_PROTO_OTHER);
    NI_CHECK(parse("trojan://pw@t.example:443", &n) == NI_NODE_NOT_TARGET);
    NI_CHECK(parse("ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.10:8388#ss", &n) ==
             NI_NODE_NOT_TARGET);
    NI_CHECK(parse("hysteria2://pw@hy.example:443#hy", &n) == NI_NODE_NOT_TARGET);
    NI_CHECK(parse("tuic://uuid:pass@tuic.example.com:443#t", &n) == NI_NODE_NOT_TARGET);
    /* The endpoint is still recorded for statistics when the shape allows. */
    NI_CHECK_STR_EQ(n.server, "tuic.example.com");
    NI_CHECK(n.port == 443);
}

static void test_garbage_and_blank_lines(void)
{
    ni_node_t n;
    NI_CHECK(parse("", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK(parse("   ", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK(parse("# comment", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK(parse("nonsense", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "no scheme");
    /* leading BOM and CRLF are tolerated (Windows-saved proxy lists) */
    NI_CHECK(parse("\xEF\xBB\xBFsocks5://h.example:1080\r", &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SOCKS5);
}

static void test_b64(void)
{
    uint8_t buf[64];
    NI_CHECK(ni_b64_decode("aGVsbG8=", 8, buf, sizeof(buf)) == 5);
    NI_CHECK(memcmp(buf, "hello", 5) == 0);
    /* url-safe alphabet and missing padding */
    NI_CHECK(ni_b64_decode("_-8", 3, buf, sizeof(buf)) == 2);
    /* whitespace inside base64 (wrapped subscription files) */
    NI_CHECK(ni_b64_decode("aGVs\nbG8=", 9, buf, sizeof(buf)) == 5);
    /* rejects bad characters and truncates nothing silently */
    NI_CHECK(ni_b64_decode("a*b", 3, buf, sizeof(buf)) == -1);
    NI_CHECK(ni_b64_decode("aGVsbG8=", 8, buf, 4) == -1);
}

static void test_fingerprint_semantics(void)
{
    ni_node_t a, b;
    parse("http://u:p@h.example:8080?sni=a.example#name-one", &a);
    parse("http://u:p@h.example:8080?sni=a.example#name-two", &b);
    /* display name must not change identity */
    NI_CHECK(a.fingerprint == b.fingerprint);
    NI_CHECK(a.endpoint == b.endpoint);

    /* same endpoint, different credential -> different node, same endpoint */
    parse("http://u:other@h.example:8080?sni=a.example", &b);
    NI_CHECK(a.fingerprint != b.fingerprint);
    NI_CHECK(a.endpoint == b.endpoint);

    /* same endpoint, different scheme -> different node (different wire) */
    parse("socks5://u:p@h.example:8080?sni=a.example", &b);
    NI_CHECK(a.fingerprint != b.fingerprint);
    NI_CHECK(a.endpoint == b.endpoint);
}

static void test_fingerprint_covers_connection_parameters(void)
{
    /* Two nodes that differ only in a field the device puts on the wire must
     * not share a fingerprint: sharing one let a node inherit another's
     * verdict (BUG-01). */
    ni_node_t base, other;
    const char *uri = "http://u:p@h.example:8080";
    NI_CHECK(parse(uri, &base) == NI_NODE_OK);

    const char *extra[] = {"?sni=s.example", "?tls=1", "?alpn=h2",
                           "?allowInsecure=1"};
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        char with[192];
        snprintf(with, sizeof(with), "%s%s", uri, extra[i]);
        NI_CHECK(parse(with, &other) == NI_NODE_OK);
        NI_CHECK(base.fingerprint != other.fingerprint);
        /* Same server and port: endpoint grouping is unchanged. */
        NI_CHECK(base.endpoint == other.endpoint);
    }
}

static void test_unknown_transport_and_security_are_unsupported(void)
{
    ni_node_t n;
    /* A proxy transport this build cannot speak is UNSUPPORTED, never checked
     * as plain TCP: folding it into TCP let a ws node be "checked" as HTTP. */
    NI_CHECK(parse("http://h.example:8080?type=ws&path=%2Fws", &n) ==
             NI_NODE_UNSUPPORTED);
    NI_CHECK(n.transport == NI_TRANSPORT_WS);
    NI_CHECK_STR_EQ(n.reason, "transport");
    NI_CHECK(parse("socks5://h.example:1080?type=grpc", &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(parse("http://h.example:8080?type=h2", &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.transport == NI_TRANSPORT_UNKNOWN);

    /* An unreadable security layer is UNSUPPORTED too, never a silent
     * downgrade to none (which would check a wrapped node as plaintext). */
    NI_CHECK(parse("http://h.example:8080?security=reality", &n) ==
             NI_NODE_UNSUPPORTED);
    NI_CHECK(n.security == NI_SECURITY_REALITY);
    NI_CHECK_STR_EQ(n.reason, "reality");
    NI_CHECK(parse("http://h.example:8080?security=xtls", &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.security == NI_SECURITY_UNKNOWN);
    NI_CHECK_STR_EQ(n.reason, "security unknown");

    /* Legal case variants still parse as the layer they name. */
    NI_CHECK(parse("http://h.example:8443?security=TLS&type=tcp", &n) == NI_NODE_OK);
    NI_CHECK(n.transport == NI_TRANSPORT_NONE);
    NI_CHECK(n.security == NI_SECURITY_TLS);
}

static void test_mask_secret(void)
{
    char out[32];
    ni_mask_secret("hunter2-and-more", out, sizeof(out));
    NI_CHECK(strncmp(out, "hunt", 4) == 0);
    NI_CHECK(strlen(out) <= 12);
    NI_CHECK(strstr(out, "hunter2") == NULL);
    ni_mask_secret("", out, sizeof(out));
    NI_CHECK_STR_EQ(out, "");
}

static void test_uri_never_logs_secret_in_reason(void)
{
    ni_node_t n;
    parse("socks5://topsecret@h.example:70000", &n);
    NI_CHECK(strstr(n.reason, "topsecret") == NULL);
}

int main(void)
{
    test_http_proxy_with_auth();
    test_proxy_default_port_by_scheme();
    test_http_tls_by_query();
    test_socks5_credentials();
    test_bad_port_is_config_error();
    test_missing_host_is_config_error();
    test_bare_endpoint();
    test_foreign_schemes_not_target();
    test_garbage_and_blank_lines();
    test_b64();
    test_fingerprint_semantics();
    test_fingerprint_covers_connection_parameters();
    test_unknown_transport_and_security_are_unsupported();
    test_mask_secret();
    test_uri_never_logs_secret_in_reason();
    return ni_test_summary("node");
}
