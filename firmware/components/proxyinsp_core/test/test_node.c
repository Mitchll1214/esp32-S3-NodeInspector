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

#include "pi_test.h"
#include "proxyinsp/node.h"

static pi_node_status_t parse(const char *s, pi_node_t *n)
{
    pi_node_status_t st = pi_node_parse_line(s, strlen(s), n);
    return st;
}

static void test_http_proxy_with_auth(void)
{
    pi_node_t n;
    const char *uri = "http://alice:s3cr%40t@proxy.example.org:8080"
                      "?sni=sni.example.org#Tokyo%20Node";
    PI_CHECK(parse(uri, &n) == PI_NODE_OK);
    PI_CHECK(n.protocol == PI_PROTO_HTTP);
    PI_CHECK(n.transport == PI_TRANSPORT_NONE);
    PI_CHECK(n.security == PI_SECURITY_NONE);
    PI_CHECK(n.port == 8080);
    PI_CHECK_STR_EQ(n.server, "proxy.example.org");
    /* The whole userinfo is one credential: the checker splits user/pass. */
    PI_CHECK_STR_EQ(n.credential, "alice:s3cr@t");
    PI_CHECK_STR_EQ(n.sni, "sni.example.org");
    PI_CHECK_STR_EQ(n.name, "Tokyo Node");
    PI_CHECK(n.fingerprint != 0);
    PI_CHECK(n.endpoint != 0);

    /* No userinfo is legal for an HTTP proxy: nothing to authenticate. */
    PI_CHECK(parse("http://proxy.example.org:3128", &n) == PI_NODE_OK);
    PI_CHECK_STR_EQ(n.credential, "");
}

static void test_proxy_default_port_by_scheme(void)
{
    pi_node_t n;
    PI_CHECK(parse("http://h.example", &n) == PI_NODE_OK);
    PI_CHECK(n.port == 80);
    PI_CHECK(parse("https://h.example", &n) == PI_NODE_OK);
    PI_CHECK(n.port == 443);
    PI_CHECK(n.protocol == PI_PROTO_HTTPS);
    PI_CHECK(n.security == PI_SECURITY_TLS);
    PI_CHECK(parse("socks4://h.example", &n) == PI_NODE_OK);
    PI_CHECK(n.port == 1080);
    PI_CHECK(parse("socks4a://h.example", &n) == PI_NODE_OK);
    PI_CHECK(parse("socks5h://h.example", &n) == PI_NODE_OK);
    PI_CHECK(parse("socks://h.example", &n) == PI_NODE_OK);
    PI_CHECK(n.protocol == PI_PROTO_SOCKS5);
    PI_CHECK(n.port == 1080);
}

static void test_http_tls_by_query(void)
{
    pi_node_t n;
    /* `tls=1` turns a plain http:// line into a TLS tunnel without changing
     * the scheme: the proxy still speaks HTTP CONNECT inside TLS. */
    PI_CHECK(parse("http://u:p@h.example:8443?tls=1&alpn=h2", &n) == PI_NODE_OK);
    PI_CHECK(n.protocol == PI_PROTO_HTTP);
    PI_CHECK(n.security == PI_SECURITY_TLS);
    PI_CHECK_STR_EQ(n.alpn, "h2");
    PI_CHECK(parse("http://h.example:8443?security=tls&insecure=1", &n) == PI_NODE_OK);
    PI_CHECK(n.security == PI_SECURITY_TLS);
    PI_CHECK(n.allow_insecure);
}

static void test_socks5_credentials(void)
{
    pi_node_t n;
    PI_CHECK(parse("socks5://bob:pa%3Ass@10.0.0.1:1080#S", &n) == PI_NODE_OK);
    PI_CHECK(n.protocol == PI_PROTO_SOCKS5);
    PI_CHECK(n.transport == PI_TRANSPORT_NONE);
    PI_CHECK(n.security == PI_SECURITY_NONE);
    PI_CHECK(n.port == 1080);
    PI_CHECK_STR_EQ(n.server, "10.0.0.1");
    PI_CHECK_STR_EQ(n.credential, "bob:pa:ss");
    PI_CHECK_STR_EQ(n.name, "S");
    /* A SOCKS server that needs no auth is legal too. */
    PI_CHECK(parse("socks4a://5.6.7.8:1080", &n) == PI_NODE_OK);
    PI_CHECK(n.protocol == PI_PROTO_SOCKS4A);
    PI_CHECK_STR_EQ(n.credential, "");
}

static void test_bad_port_is_config_error(void)
{
    pi_node_t n;
    PI_CHECK(parse("http://h.example:70000", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK_STR_EQ(n.reason, "bad port");
    /* the protocol stays attributable even when the URI is unusable */
    PI_CHECK(n.protocol == PI_PROTO_HTTP);
}

static void test_missing_host_is_config_error(void)
{
    pi_node_t n;
    PI_CHECK(parse("socks5://user:pass@:1080", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK_STR_EQ(n.reason, "missing host");
    PI_CHECK(n.protocol == PI_PROTO_SOCKS5);
}

static void test_bare_endpoint(void)
{
    pi_node_t n;
    /* A scheme-less `host:port` row is not a proxy line: nothing says what it
     * speaks, so it is a config error named as such and the container drops
     * it as prose (same verdict as the Rust core). */
    PI_CHECK(parse("198.51.100.7:3128", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK_STR_EQ(n.reason, "no scheme");
    PI_CHECK(parse("[2001:db8::1]:8080", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK_STR_EQ(n.reason, "no scheme");
    /* No ':' at all is the same answer, not a different one. */
    PI_CHECK(parse("198.51.100.7", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK_STR_EQ(n.reason, "no scheme");
}

static void test_foreign_schemes_not_target(void)
{
    pi_node_t n;
    /* Every scheme the device does not speak is counted, never checked: its
     * authority section is not ours to validate. */
    PI_CHECK(parse("vless://x@1.2.3.4:443?security=tls#v", &n) == PI_NODE_NOT_TARGET);
    PI_CHECK(n.protocol == PI_PROTO_OTHER);
    PI_CHECK(parse("trojan://pw@t.example:443", &n) == PI_NODE_NOT_TARGET);
    PI_CHECK(parse("ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.10:8388#ss", &n) ==
             PI_NODE_NOT_TARGET);
    PI_CHECK(parse("hysteria2://pw@hy.example:443#hy", &n) == PI_NODE_NOT_TARGET);
    PI_CHECK(parse("tuic://uuid:pass@tuic.example.com:443#t", &n) == PI_NODE_NOT_TARGET);
    /* The endpoint is still recorded for statistics when the shape allows. */
    PI_CHECK_STR_EQ(n.server, "tuic.example.com");
    PI_CHECK(n.port == 443);
}

static void test_garbage_and_blank_lines(void)
{
    pi_node_t n;
    PI_CHECK(parse("", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK(parse("   ", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK(parse("# comment", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK(parse("nonsense", &n) == PI_NODE_CONFIG_ERROR);
    PI_CHECK_STR_EQ(n.reason, "no scheme");
    /* leading BOM and CRLF are tolerated (Windows-saved proxy lists) */
    PI_CHECK(parse("\xEF\xBB\xBFsocks5://h.example:1080\r", &n) == PI_NODE_OK);
    PI_CHECK(n.protocol == PI_PROTO_SOCKS5);
}

static void test_b64(void)
{
    uint8_t buf[64];
    PI_CHECK(pi_b64_decode("aGVsbG8=", 8, buf, sizeof(buf)) == 5);
    PI_CHECK(memcmp(buf, "hello", 5) == 0);
    /* url-safe alphabet and missing padding */
    PI_CHECK(pi_b64_decode("_-8", 3, buf, sizeof(buf)) == 2);
    /* whitespace inside base64 (wrapped subscription files) */
    PI_CHECK(pi_b64_decode("aGVs\nbG8=", 9, buf, sizeof(buf)) == 5);
    /* rejects bad characters and truncates nothing silently */
    PI_CHECK(pi_b64_decode("a*b", 3, buf, sizeof(buf)) == -1);
    PI_CHECK(pi_b64_decode("aGVsbG8=", 8, buf, 4) == -1);
}

static void test_fingerprint_semantics(void)
{
    pi_node_t a, b;
    parse("http://u:p@h.example:8080?sni=a.example#name-one", &a);
    parse("http://u:p@h.example:8080?sni=a.example#name-two", &b);
    /* display name must not change identity */
    PI_CHECK(a.fingerprint == b.fingerprint);
    PI_CHECK(a.endpoint == b.endpoint);

    /* same endpoint, different credential -> different node, same endpoint */
    parse("http://u:other@h.example:8080?sni=a.example", &b);
    PI_CHECK(a.fingerprint != b.fingerprint);
    PI_CHECK(a.endpoint == b.endpoint);

    /* same endpoint, different scheme -> different node (different wire) */
    parse("socks5://u:p@h.example:8080?sni=a.example", &b);
    PI_CHECK(a.fingerprint != b.fingerprint);
    PI_CHECK(a.endpoint == b.endpoint);
}

static void test_fingerprint_covers_connection_parameters(void)
{
    /* Two nodes that differ only in a field the device puts on the wire must
     * not share a fingerprint: sharing one let a node inherit another's
     * verdict (BUG-01). */
    pi_node_t base, other;
    const char *uri = "http://u:p@h.example:8080";
    PI_CHECK(parse(uri, &base) == PI_NODE_OK);

    const char *extra[] = {"?sni=s.example", "?tls=1", "?alpn=h2",
                           "?allowInsecure=1"};
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        char with[192];
        snprintf(with, sizeof(with), "%s%s", uri, extra[i]);
        PI_CHECK(parse(with, &other) == PI_NODE_OK);
        PI_CHECK(base.fingerprint != other.fingerprint);
        /* Same server and port: endpoint grouping is unchanged. */
        PI_CHECK(base.endpoint == other.endpoint);
    }
}

static void test_unknown_transport_and_security_are_unsupported(void)
{
    pi_node_t n;
    /* A proxy transport this build cannot speak is UNSUPPORTED, never checked
     * as plain TCP: folding it into TCP let a ws node be "checked" as HTTP. */
    PI_CHECK(parse("http://h.example:8080?type=ws&path=%2Fws", &n) ==
             PI_NODE_UNSUPPORTED);
    PI_CHECK(n.transport == PI_TRANSPORT_WS);
    PI_CHECK_STR_EQ(n.reason, "transport");
    PI_CHECK(parse("socks5://h.example:1080?type=grpc", &n) == PI_NODE_UNSUPPORTED);
    PI_CHECK(parse("http://h.example:8080?type=h2", &n) == PI_NODE_UNSUPPORTED);
    PI_CHECK(n.transport == PI_TRANSPORT_UNKNOWN);

    /* An unreadable security layer is UNSUPPORTED too, never a silent
     * downgrade to none (which would check a wrapped node as plaintext). */
    PI_CHECK(parse("http://h.example:8080?security=reality", &n) ==
             PI_NODE_UNSUPPORTED);
    PI_CHECK(n.security == PI_SECURITY_REALITY);
    PI_CHECK_STR_EQ(n.reason, "reality");
    PI_CHECK(parse("http://h.example:8080?security=xtls", &n) == PI_NODE_UNSUPPORTED);
    PI_CHECK(n.security == PI_SECURITY_UNKNOWN);
    PI_CHECK_STR_EQ(n.reason, "security unknown");

    /* Legal case variants still parse as the layer they name. */
    PI_CHECK(parse("http://h.example:8443?security=TLS&type=tcp", &n) == PI_NODE_OK);
    PI_CHECK(n.transport == PI_TRANSPORT_NONE);
    PI_CHECK(n.security == PI_SECURITY_TLS);
}

static void test_mask_secret(void)
{
    char out[32];
    pi_mask_secret("hunter2-and-more", out, sizeof(out));
    PI_CHECK(strncmp(out, "hunt", 4) == 0);
    PI_CHECK(strlen(out) <= 12);
    PI_CHECK(strstr(out, "hunter2") == NULL);
    pi_mask_secret("", out, sizeof(out));
    PI_CHECK_STR_EQ(out, "");
}

static void test_uri_never_logs_secret_in_reason(void)
{
    pi_node_t n;
    parse("socks5://topsecret@h.example:70000", &n);
    PI_CHECK(strstr(n.reason, "topsecret") == NULL);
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
    return pi_test_summary("node");
}
