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
#ifndef PROXYINSP_NODE_H
#define PROXYINSP_NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PI_PROTO_UNKNOWN = 0,
    PI_PROTO_HTTP,      /* plaintext HTTP proxy: CONNECT / absolute-URI */
    PI_PROTO_HTTPS,     /* HTTP proxy behind a TLS tunnel */
    PI_PROTO_SOCKS4,    /* SOCKS4: IPv4 addresses only */
    PI_PROTO_SOCKS4A,   /* SOCKS4a: identical wire format, names resolved by the proxy */
    PI_PROTO_SOCKS5,    /* SOCKS5 (incl. socks://, socks5h://): user/pass auth */
    PI_PROTO_OTHER,     /* a scheme this device does not speak: counted only */
} pi_protocol_t;

typedef enum {
    PI_TRANSPORT_NONE = 0, /* plain TCP (or raw UDP for Hysteria2) */
    PI_TRANSPORT_WS,
    PI_TRANSPORT_GRPC,
    PI_TRANSPORT_XHTTP,
    PI_TRANSPORT_KCP,
    PI_TRANSPORT_HTTP_UPGRADE,
    PI_TRANSPORT_QUIC,
    /* A transport name this build does not speak. Never folded into NONE: a
     * node we cannot speak must classify UNSUPPORTED, not be checked as TCP. */
    PI_TRANSPORT_UNKNOWN,
} pi_transport_t;

typedef enum {
    PI_SECURITY_NONE = 0,
    PI_SECURITY_TLS,
    PI_SECURITY_REALITY,
    /* A `security=` value this build does not understand. Never silently
     * downgraded to NONE: an unknown layer means we cannot check the node. */
    PI_SECURITY_UNKNOWN,
} pi_security_t;

/* Parse/classification status. Values are stable: the web UI and the sync
 * queue store them. */
typedef enum {
    PI_NODE_OK = 0,
    PI_NODE_UNSUPPORTED,
    PI_NODE_CONFIG_ERROR,
    PI_NODE_NOT_TARGET,     /* a scheme this device does not speak: counted only */
    PI_NODE_UNKNOWN_SCHEME,
    PI_NODE_DUPLICATE,
} pi_node_status_t;

typedef struct {
    /* identity */
    char name[48];
    char server[80];          /* host or literal IP */
    uint16_t port;
    /* credential: "user:pass" for a proxy that needs auth, empty otherwise */
    char credential[96];
    /* transport + security */
    pi_transport_t transport;
    pi_security_t security;
    char sni[80];
    char alpn[32];
    bool allow_insecure;      /* parse-level flag; device policy is D4 */
    /* classification */
    pi_protocol_t protocol;
    pi_node_status_t status;
    char reason[48];          /* short, log-safe; never contains a secret */
    /* derived */
    uint32_t fingerprint;     /* crc32 over protocol|server|port|credential|transport|security|path */
    uint32_t endpoint;        /* crc32 over server|port */
} pi_node_t;

/* CRC-32 (IEEE) used for fingerprints. Exposed for tests. */
uint32_t pi_crc32(const void *data, size_t len);

/* base64 decode. Accepts standard and URL-safe alphabets, ignores whitespace,
 * accepts missing padding. Returns decoded length, or -1 on bad input or when
 * `out_cap` is too small (nothing partial is reported). */
int pi_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);

/* Strict 8-4-4-4-12 UUID check (case-insensitive hex). */
bool pi_uuid_valid(const char *s);

/*
 * Parse one line of a proxy list: an `http://`, `https://`, `socks4://`,
 * `socks4a://`, `socks5://` (or `socks://`, `socks5h://`) URI. `line` need not
 * be NUL-terminated; `len` bounds it. Leading/trailing spaces and \r are
 * tolerated. Returns the status stored in `out`.
 *
 * A line without a `scheme://` prefix — including a bare `host:port` — is a
 * CONFIG_ERROR named "no scheme": nothing on such a line says what it speaks,
 * and the container never forwards one.
 *
 * On PI_NODE_OK / PI_NODE_UNSUPPORTED / PI_NODE_NOT_TARGET the identity fields
 * are filled; on CONFIG_ERROR they may be partial.
 */
pi_node_status_t pi_node_parse_line(const char *line, size_t len, pi_node_t *out);

/* Human-readable names (stable, used in JSON and logs). */
const char *pi_protocol_name(pi_protocol_t p);
const char *pi_transport_name(pi_transport_t t);
const char *pi_security_name(pi_security_t s);
const char *pi_node_status_name(pi_node_status_t s);

/* Mask a credential for logs: first 4 chars then "*". Writes at most cap-1
 * chars; caps at 12 output chars so a UUID cannot leak through a log line. */
void pi_mask_secret(const char *secret, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_NODE_H */
