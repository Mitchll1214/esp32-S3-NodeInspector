/* Unified node model + URI/base64 parsing (stage 2).
 *
 * Everything here is pure C and host-testable: no ESP-IDF, no allocation.
 * Callers pass a fixture-sized output struct; the parser fills it and reports
 * a status that maps 1:1 onto the check-result vocabulary in the PRD:
 *
 *   VALID       -> config parsed, recognised protocol + supported transport
 *   UNSUPPORTED -> protocol recognised but transport/crypto not checkable here
 *                  (REALITY, xhttp, gRPC, non-AEAD VMess, chacha20 SS, ...)
 *   CONFIG_ERROR-> target protocol but the URI is malformed / incomplete
 *
 * `UNSUPPORTED` is never reported as `INVALID`: the PRD forbids collapsing
 * "we cannot check this" into "this node is dead".
 */
#ifndef NODEINSP_NODE_H
#define NODEINSP_NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NI_PROTO_UNKNOWN = 0,
    NI_PROTO_VLESS,
    NI_PROTO_TROJAN,
    NI_PROTO_VMESS,
    NI_PROTO_HYSTERIA2,
    NI_PROTO_SS,        /* Shadowsocks AEAD (aes-*-gcm, 2022-blake3-aes-*-gcm) */
    NI_PROTO_OTHER,     /* socks/http/tuic/... recognised scheme, not ours */
} ni_protocol_t;

typedef enum {
    NI_TRANSPORT_NONE = 0, /* plain TCP (or raw UDP for Hysteria2) */
    NI_TRANSPORT_WS,
    NI_TRANSPORT_GRPC,
    NI_TRANSPORT_XHTTP,
    NI_TRANSPORT_KCP,
    NI_TRANSPORT_HTTP_UPGRADE,
    NI_TRANSPORT_QUIC,
    /* A transport name this build does not speak. Never folded into NONE: a
     * node we cannot speak must classify UNSUPPORTED, not be checked as TCP. */
    NI_TRANSPORT_UNKNOWN,
} ni_transport_t;

typedef enum {
    NI_SECURITY_NONE = 0,
    NI_SECURITY_TLS,
    NI_SECURITY_REALITY,
    /* A `security=` value this build does not understand. Never silently
     * downgraded to NONE: an unknown layer means we cannot check the node. */
    NI_SECURITY_UNKNOWN,
} ni_security_t;

/* Parse/classification status. Values are stable: the web UI and the sync
 * queue store them. */
typedef enum {
    NI_NODE_OK = 0,
    NI_NODE_UNSUPPORTED,
    NI_NODE_CONFIG_ERROR,
    NI_NODE_NOT_TARGET,     /* ss://, socks:// ...: counted, never checked */
    NI_NODE_UNKNOWN_SCHEME,
    NI_NODE_DUPLICATE,
} ni_node_status_t;

typedef struct {
    /* identity */
    char name[48];
    char server[80];          /* host or literal IP */
    uint16_t port;
    /* credential: UUID for VLESS/VMess, password for Trojan/Hysteria2 */
    char credential[96];
    /* transport + security */
    ni_transport_t transport;
    ni_security_t security;
    char sni[80];
    char ws_path[64];
    char ws_host[64];
    char alpn[32];
    bool allow_insecure;      /* parse-level flag; device policy is D4 */
    uint8_t vless_flow;       /* 0 = none, 1 = xtls-rprx-vision, 2 = other */
    /* protocol-specific extras the checker needs */
    uint16_t alter_id;        /* VMess; only 0 is checkable */
    char vmess_security[16];  /* "auto"/"aes-128-gcm"/"none" */
    uint8_t vmess_cipher;     /* 0 auto, 1 aes-128-gcm, 2 chacha20, 3 none */
    char vless_encryption[8];
    /* Shadowsocks: the method name verbatim ("2022-blake3-aes-128-gcm",
     * "aes-256-gcm", ...). The checker derives the key length from it; the
     * parser has already rejected anything the core cannot speak. */
    char ss_method[40];
    /* classification */
    ni_protocol_t protocol;
    ni_node_status_t status;
    char reason[48];          /* short, log-safe; never contains a secret */
    /* derived */
    uint32_t fingerprint;     /* crc32 over protocol|server|port|credential|transport|security|path */
    uint32_t endpoint;        /* crc32 over server|port */
} ni_node_t;

/* CRC-32 (IEEE) used for fingerprints. Exposed for tests. */
uint32_t ni_crc32(const void *data, size_t len);

/* base64 decode. Accepts standard and URL-safe alphabets, ignores whitespace,
 * accepts missing padding. Returns decoded length, or -1 on bad input or when
 * `out_cap` is too small (nothing partial is reported). */
int ni_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);

/* Strict 8-4-4-4-12 UUID check (case-insensitive hex). */
bool ni_uuid_valid(const char *s);

/*
 * Parse one line of a subscription (a URI or a bare vmess:// base64 JSON).
 * `line` need not be NUL-terminated; `len` bounds it. Leading/trailing spaces
 * and \r are tolerated. Returns the status stored in `out`.
 *
 * On NI_NODE_OK / NI_NODE_UNSUPPORTED / NI_NODE_NOT_TARGET the identity fields
 * are filled; on CONFIG_ERROR they may be partial.
 */
ni_node_status_t ni_node_parse_line(const char *line, size_t len, ni_node_t *out);

/* Parse a vmess:// payload (base64 JSON) into `out`. Exposed for tests. */
ni_node_status_t ni_node_parse_vmess(const char *b64, size_t b64_len, ni_node_t *out);

/* Human-readable names (stable, used in JSON and logs). */
const char *ni_protocol_name(ni_protocol_t p);
const char *ni_transport_name(ni_transport_t t);
const char *ni_security_name(ni_security_t s);
const char *ni_node_status_name(ni_node_status_t s);

/* Mask a credential for logs: first 4 chars then "*". Writes at most cap-1
 * chars; caps at 12 output chars so a UUID cannot leak through a log line. */
void ni_mask_secret(const char *secret, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_NODE_H */
