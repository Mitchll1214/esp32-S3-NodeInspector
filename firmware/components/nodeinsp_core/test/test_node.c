/* Host test: unified node model + URI parsing (stage 2).
 *
 * The contracts that matter here:
 *   - the four target protocols parse into the same struct
 *   - a recognised-but-uncheckable mode is UNSUPPORTED, never CONFIG_ERROR
 *     (PRD §6.3: UNSUPPORTED must not be counted as INVALID)
 *   - ss:// and friends are NOT_TARGET and never enter the check queue
 *   - fingerprint ignores the display name, endpoint ignores the credential
 */
#include <string.h>

#include "ni_test.h"
#include "nodeinsp/node.h"

#define UUID1 "b831381d-6324-4d53-ad4f-8cda48b30811"

static ni_node_status_t parse(const char *s, ni_node_t *n)
{
    ni_node_status_t st = ni_node_parse_line(s, strlen(s), n);
    return st;
}

static void test_vless_ws_tls(void)
{
    ni_node_t n;
    const char *uri =
        "vless://" UUID1 "@example.org:443"
        "?encryption=none&security=tls&sni=sni.example.org&type=ws"
        "&host=ws.example.org&path=%2Fws%3Fed%3D2048#Tokyo%20Node";
    NI_CHECK(parse(uri, &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_VLESS);
    NI_CHECK(n.transport == NI_TRANSPORT_WS);
    NI_CHECK(n.security == NI_SECURITY_TLS);
    NI_CHECK(n.port == 443);
    NI_CHECK_STR_EQ(n.server, "example.org");
    NI_CHECK_STR_EQ(n.credential, UUID1);
    NI_CHECK_STR_EQ(n.sni, "sni.example.org");
    NI_CHECK_STR_EQ(n.ws_host, "ws.example.org");
    NI_CHECK_STR_EQ(n.ws_path, "/ws?ed=2048");
    NI_CHECK_STR_EQ(n.name, "Tokyo Node");
    NI_CHECK(n.fingerprint != 0);
    NI_CHECK(n.endpoint != 0);
}

static void test_vless_tcp_plain(void)
{
    ni_node_t n;
    NI_CHECK(parse("vless://" UUID1 "@10.0.0.1:8080?encryption=none&security=none"
                   "&type=tcp#t", &n) == NI_NODE_OK);
    NI_CHECK(n.transport == NI_TRANSPORT_NONE);
    NI_CHECK(n.security == NI_SECURITY_NONE);
    NI_CHECK(n.port == 8080);
    NI_CHECK_STR_EQ(n.server, "10.0.0.1");
}

static void test_vless_default_port_by_security(void)
{
    ni_node_t n;
    NI_CHECK(parse("vless://" UUID1 "@h.example?security=tls", &n) == NI_NODE_OK);
    NI_CHECK(n.port == 443);
    NI_CHECK(parse("vless://" UUID1 "@h.example?security=none", &n) == NI_NODE_OK);
    NI_CHECK(n.port == 80);
}

static void test_vless_reality_is_unsupported_not_error(void)
{
    ni_node_t n;
    const char *uri = "vless://" UUID1 "@r.example:443?security=reality"
                      "&pbk=abc&sid=11&fp=chrome&type=tcp&flow=xtls-rprx-vision";
    NI_CHECK(parse(uri, &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.security == NI_SECURITY_REALITY);
    NI_CHECK_STR_EQ(ni_node_status_name(n.status), "UNSUPPORTED");
    NI_CHECK(strcmp(ni_node_status_name(n.status), "CONFIG_ERROR") != 0);
}

static void test_vless_bad_uuid_is_config_error(void)
{
    ni_node_t n;
    NI_CHECK(parse("vless://not-a-uuid@h:443?security=tls", &n) ==
             NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "bad uuid");
    /* a missing credential is also a config error, not "unsupported" */
    NI_CHECK(parse("vless://@h:443?security=tls", &n) == NI_NODE_CONFIG_ERROR);
}

static void test_vless_bad_port(void)
{
    ni_node_t n;
    NI_CHECK(parse("vless://" UUID1 "@h:70000?security=tls", &n) ==
             NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "bad port");
}

static void test_vless_flow_and_grpc_unsupported(void)
{
    ni_node_t n;
    NI_CHECK(parse("vless://" UUID1 "@h:443?security=tls&type=ws&flow=xtls-rprx-vision",
                   &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(parse("vless://" UUID1 "@h:443?security=tls&type=grpc&serviceName=x",
                   &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(parse("vless://" UUID1 "@h:443?security=tls&type=xhttp&path=/x",
                   &n) == NI_NODE_UNSUPPORTED);
}

static void test_trojan_tls(void)
{
    ni_node_t n;
    const char *uri = "trojan://pa%40ss@t.example:8443?sni=t.example&type=tcp"
                      "#Trojan%20One";
    NI_CHECK(parse(uri, &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_TROJAN);
    NI_CHECK(n.security == NI_SECURITY_TLS);
    NI_CHECK(n.port == 8443);
    NI_CHECK_STR_EQ(n.credential, "pa@ss");
    NI_CHECK_STR_EQ(n.name, "Trojan One");

    /* trojan without tls is a broken config for this protocol */
    NI_CHECK(parse("trojan://pw@t.example:80?security=none", &n) ==
             NI_NODE_CONFIG_ERROR);
}

static void test_vmess_aead_tcp(void)
{
    /* base64 of {"ps":"vm","add":"v.example","port":"443","id":"<uuid>",
     *           "aid":"0","net":"ws","path":"/vm","host":"v.example",
     *           "tls":"tls","scy":"auto"} */
    const char *b64 =
        "eyJwcyI6InZtIiwiYWRkIjoidi5leGFtcGxlIiwicG9ydCI6IjQ0MyIsImlkIjoiYjgz"
        "MTM4MWQtNjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwiYWlkIjoiMCIsIm5ldCI6"
        "IndzIiwicGF0aCI6Ii92bSIsImhvc3QiOiJ2LmV4YW1wbGUiLCJ0bHMiOiJ0bHMiLCJz"
        "Y3kiOiJhdXRvIn0=";
    char uri[256];
    snprintf(uri, sizeof(uri), "vmess://%s", b64);
    ni_node_t n;
    NI_CHECK(parse(uri, &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_VMESS);
    NI_CHECK(n.transport == NI_TRANSPORT_WS);
    NI_CHECK(n.security == NI_SECURITY_TLS);
    NI_CHECK(n.port == 443);
    NI_CHECK(n.alter_id == 0);
    NI_CHECK_STR_EQ(n.server, "v.example");
    NI_CHECK_STR_EQ(n.ws_path, "/vm");
    NI_CHECK_STR_EQ(n.credential, UUID1);
}

static void test_vmess_aid_unsupported(void)
{
    const char *b64 =
        "eyJhZGQiOiJ2LmV4YW1wbGUiLCJwb3J0IjoxMDAwMCwiaWQiOiJiODMxMzgxZC02MzI0"
        "LTRkNTMtYWQ0Zi04Y2RhNDhiMzA4MTEiLCJhaWQiOjEsIm5ldCI6InRjcCJ9";
    char uri[256];
    snprintf(uri, sizeof(uri), "vmess://%s", b64);
    ni_node_t n;
    NI_CHECK(parse(uri, &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.alter_id == 1);
    NI_CHECK_STR_EQ(n.reason, "vmess alterId>0");
}

static void test_vmess_bad_base64(void)
{
    ni_node_t n;
    NI_CHECK(parse("vmess://!!!not-base64!!!", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "vmess base64");
}

static void test_hysteria2_cloud_only(void)
{
    ni_node_t n;
    NI_CHECK(parse("hysteria2://secret@hy.example:443?sni=hy.example&insecure=1#HY",
                   &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.protocol == NI_PROTO_HYSTERIA2);
    NI_CHECK(n.transport == NI_TRANSPORT_QUIC);
    NI_CHECK(n.port == 443);
    NI_CHECK_STR_EQ(n.credential, "secret");
    /* hy2:// is the same scheme alias */
    NI_CHECK(parse("hy2://secret@hy.example:443", &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.protocol == NI_PROTO_HYSTERIA2);

    /* D7 closed with "cloud only": the verdict is UNSUPPORTED, never INVALID
     * and never CONFIG_ERROR, so the node is reported honestly and handed to
     * the cloud worker instead of being dropped as dead. */
    NI_CHECK(parse("hysteria2://secret@hy.example:443#HY", &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.status != NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "quic (cloud required)");
    /* A missing password stays a config error: that node is unusable anywhere,
     * cloud included, so it must not be shelved as merely "unsupported". */
    NI_CHECK(parse("hysteria2://hy.example:443#HY", &n) == NI_NODE_CONFIG_ERROR);
    /* obfs is carried through (the cloud worker needs it), not rejected. */
    NI_CHECK(parse("hy2://pw@hy.example:443?obfs=salamander&sni=h.example#O", &n) ==
             NI_NODE_UNSUPPORTED);
    NI_CHECK_STR_EQ(n.alpn, "salamander");
    NI_CHECK_STR_EQ(n.sni, "h.example");
}

static void test_other_schemes_not_target(void)
{
    ni_node_t n;
    /* ss is no longer 'recognised but never checked': a supported AEAD method
     * with an EVP_BytesToKey-derivable password parses as a normal node. */
    NI_CHECK(parse("ss://aes-128-gcm:0123456789abcdef@1.2.3.4:8388#ss", &n) == NI_NODE_OK);
    NI_CHECK(n.protocol == NI_PROTO_SS);
    NI_CHECK_STR_EQ(n.server, "1.2.3.4");
    NI_CHECK_STR_EQ(n.ss_method, "aes-128-gcm");
    NI_CHECK(parse("socks://x@5.6.7.8:1080", &n) == NI_NODE_NOT_TARGET);
    NI_CHECK(n.protocol == NI_PROTO_OTHER);
}

static void test_garbage_and_blank_lines(void)
{
    ni_node_t n;
    NI_CHECK(parse("", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK(parse("   ", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK(parse("# comment", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK(parse("nonsense", &n) == NI_NODE_CONFIG_ERROR);
    NI_CHECK_STR_EQ(n.reason, "no scheme");
    /* leading BOM and CRLF are tolerated (Windows-saved subscriptions) */
    NI_CHECK(parse("\xEF\xBB\xBFvless://" UUID1 "@h:443?security=tls\r", &n) ==
             NI_NODE_OK);
}

static void test_b64_and_uuid(void)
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

    NI_CHECK(ni_uuid_valid(UUID1));
    NI_CHECK(ni_uuid_valid("B831381D-6324-4D53-AD4F-8CDA48B30811"));
    NI_CHECK(!ni_uuid_valid("b831381d-6324-4d53-ad4f-8cda48b3081"));
    NI_CHECK(!ni_uuid_valid("b831381d63244d53ad4f8cda48b30811xx"));
}

static void test_fingerprint_semantics(void)
{
    ni_node_t a, b;
    parse("vless://" UUID1 "@h.example:443?security=tls&type=ws&path=/a#name-one", &a);
    parse("vless://" UUID1 "@h.example:443?security=tls&type=ws&path=/a#name-two", &b);
    /* display name must not change identity */
    NI_CHECK(a.fingerprint == b.fingerprint);
    NI_CHECK(a.endpoint == b.endpoint);

    /* same endpoint, different path -> different node, same endpoint */
    parse("vless://" UUID1 "@h.example:443?security=tls&type=ws&path=/b", &b);
    NI_CHECK(a.fingerprint != b.fingerprint);
    NI_CHECK(a.endpoint == b.endpoint);

    /* same endpoint, different credential -> different node */
    parse("vless://b831381d-6324-4d53-ad4f-8cda48b30812@h.example:443"
          "?security=tls&type=ws&path=/a", &b);
    NI_CHECK(a.fingerprint != b.fingerprint);
    NI_CHECK(a.endpoint == b.endpoint);
}

static void test_fingerprint_covers_connection_parameters(void)
{
    /* Two nodes that differ only in a field the device puts on the wire must
     * not share a fingerprint: sharing one let a node inherit another's
     * verdict (BUG-01). */
    ni_node_t base, other;
    const char *uri = "vless://" UUID1 "@h.example:443?security=tls"
                      "&type=ws&path=/a";
    NI_CHECK(parse(uri, &base) == NI_NODE_OK);

    const char *extra[] = {"&sni=s.example", "&host=cdn.example", "&alpn=h2",
                           "&allowInsecure=1"};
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
    /* A transport this build cannot speak is UNSUPPORTED, never checked as
     * plain TCP: folding it into TCP let an h2 node be "checked" as TCP. */
    NI_CHECK(parse("vless://" UUID1 "@h:443?security=tls&type=h2", &n) ==
             NI_NODE_UNSUPPORTED);
    NI_CHECK(n.transport == NI_TRANSPORT_UNKNOWN);
    NI_CHECK_STR_EQ(n.reason, "transport unknown");

    /* An unreadable security layer is UNSUPPORTED too, never a silent
     * downgrade to none (which would check a wrapped node as plaintext). */
    NI_CHECK(parse("vless://" UUID1 "@h:443?security=xtls&type=tcp", &n) ==
             NI_NODE_UNSUPPORTED);
    NI_CHECK(n.security == NI_SECURITY_UNKNOWN);
    NI_CHECK_STR_EQ(n.reason, "security unknown");

    /* Legal case variants still parse as the layer they name. */
    NI_CHECK(parse("vless://" UUID1 "@h:443?security=TLS&type=WS&path=/w&host=c",
                   &n) == NI_NODE_OK);
    NI_CHECK(n.transport == NI_TRANSPORT_WS);
    NI_CHECK(n.security == NI_SECURITY_TLS);
}

static void test_vmess_unknown_transport_and_security(void)
{
    char uri[256];
    ni_node_t n;
    /* net=h2: BUG-03 in the VMess path, which had no fallback check at all. */
    snprintf(uri, sizeof(uri), "vmess://%s",
             "eyJhZGQiOiJ2LmV4YW1wbGUiLCJwb3J0Ijo0NDMsImlkIjoiYjgzMTM4MWQt"
             "NjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwibmV0IjoiaDIifQ==");
    NI_CHECK(parse(uri, &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.transport == NI_TRANSPORT_UNKNOWN);
    NI_CHECK_STR_EQ(n.reason, "transport unknown");

    /* tls=xtls: an unknown wrapper is UNSUPPORTED, not read as plaintext. */
    snprintf(uri, sizeof(uri), "vmess://%s",
             "eyJhZGQiOiJ2LmV4YW1wbGUiLCJwb3J0Ijo0NDMsImlkIjoiYjgzMTM4MWQt"
             "NjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwibmV0IjoidGNwIiwidGxz"
             "IjoieHRscyJ9");
    NI_CHECK(parse(uri, &n) == NI_NODE_UNSUPPORTED);
    NI_CHECK(n.security == NI_SECURITY_UNKNOWN);
    NI_CHECK_STR_EQ(n.reason, "security unknown");

    /* "WS" is the same transport as "ws". */
    snprintf(uri, sizeof(uri), "vmess://%s",
             "eyJhZGQiOiJ2LmV4YW1wbGUiLCJwb3J0Ijo0NDMsImlkIjoiYjgzMTM4MWQt"
             "NjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwibmV0IjoiV1MiLCJwYXRo"
             "IjoiL3ciLCJob3N0IjoiaC5leGFtcGxlIn0=");
    NI_CHECK(parse(uri, &n) == NI_NODE_OK);
    NI_CHECK(n.transport == NI_TRANSPORT_WS);
    NI_CHECK_STR_EQ(n.ws_path, "/w");
}

static void test_mask_secret(void)
{
    char out[32];
    ni_mask_secret(UUID1, out, sizeof(out));
    NI_CHECK(strncmp(out, "b831", 4) == 0);
    NI_CHECK(strchr(out, '8') == NULL || strncmp(out, "b831", 4) == 0);
    NI_CHECK(strlen(out) <= 12);
    NI_CHECK(strstr(out, UUID1) == NULL);
    ni_mask_secret("", out, sizeof(out));
    NI_CHECK_STR_EQ(out, "");
}

static void test_uri_never_logs_secret_in_reason(void)
{
    ni_node_t n;
    parse("vless://" UUID1 "@h:443?security=reality", &n);
    NI_CHECK(strstr(n.reason, UUID1) == NULL);
}

int main(void)
{
    test_vless_ws_tls();
    test_vless_tcp_plain();
    test_vless_default_port_by_security();
    test_vless_reality_is_unsupported_not_error();
    test_vless_bad_uuid_is_config_error();
    test_vless_bad_port();
    test_vless_flow_and_grpc_unsupported();
    test_trojan_tls();
    test_vmess_aead_tcp();
    test_vmess_aid_unsupported();
    test_vmess_bad_base64();
    test_hysteria2_cloud_only();
    test_other_schemes_not_target();
    test_garbage_and_blank_lines();
    test_b64_and_uuid();
    test_fingerprint_semantics();
    test_fingerprint_covers_connection_parameters();
    test_unknown_transport_and_security_are_unsupported();
    test_vmess_unknown_transport_and_security();
    test_mask_secret();
    test_uri_never_logs_secret_in_reason();
    return ni_test_summary("node");
}
