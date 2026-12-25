/* VLESS request framing (stage 3, p3_vless).
 *
 * Pure C, allocation-free: the device layer owns the socket/TLS stream, this
 * module produces the exact bytes VLESS requires. That split is deliberate —
 * the frame layout is the part that can be verified on a host, byte for byte,
 * without a server.
 *
 * Wire format (VLESS, as specified by the reference implementation):
 *
 *   version(1)  = 0
 *   uuid(16)    = the credential, raw bytes
 *   addon_len(1) + addon bytes   (we always send 0: no custom addons)
 *   command(1)  = 1 (TCP), 3 (UDP)
 *   port(2)     = big endian
 *   atype(1)    = 1 IPv4 | 2 domain | 3 IPv6
 *   address     = 4 / (len + n) / 16 bytes
 *   <payload follows>
 *
 * The server replies with version(1) + addon_len(1) + addons before the first
 * data byte; that response header must be consumed before the tunnel is used,
 * so ni_vless_response_need() tells the caller how many bytes to read first.
 *
 * Supported here (and nothing else): TCP command to a domain or IP target.
 * REALITY, Vision flow and non-TCP commands are rejected upstream as
 * UNSUPPORTED by the parser; this module refuses to encode them too, so a
 * future caller cannot quietly produce a frame the device cannot complete.
 */
#ifndef NODEINSP_VLESS_H
#define NODEINSP_VLESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodeinsp/node.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NI_VLESS_VERSION 0x00u
#define NI_VLESS_CMD_TCP 0x01u
#define NI_VLESS_CMD_UDP 0x03u

/* Address type byte in the request header. */
typedef enum {
    NI_VLESS_ATYPE_IPV4 = 1,
    NI_VLESS_ATYPE_DOMAIN = 2,
    NI_VLESS_ATYPE_IPV6 = 3,
} ni_vless_atype_t;

/* Most bytes a VLESS request header can take: version+uuid+addon_len+cmd+
 * port+atype + a length byte + a 255-byte domain. A buffer of this size
 * always suffices. */
#define NI_VLESS_HEADER_MAX (1u + 16u + 1u + 1u + 2u + 1u + 1u + 255u)

/* The L3 test target: what the tunnel is asked to open. */
#define NI_VLESS_TARGET_MAX 255

/*
 * Encode a VLESS request header for a TCP connection to `host`:`port`.
 *
 * `uuid` must be the canonical 8-4-4-4-12 form (the parser guarantees this for
 * OK nodes); it is decoded to 16 raw bytes. `host` may be a dotted IPv4, a
 * colon-containing IPv6 literal, or a domain name; the right atype is chosen
 * automatically so the caller never has to classify it.
 *
 * Writes at most `cap` bytes into `out` and stores the length in *out_len.
 * Returns false (and writes nothing) when the credential is not a valid UUID,
 * the port is 0, the host is empty/too long, or `cap` is too small.
 */
bool ni_vless_build_header(const char *uuid, const char *host, uint16_t port,
                           uint8_t *out, size_t cap, size_t *out_len);

/* Which atype a host string gets, or 0 when it is not an acceptable target.
 * Exposed so tests (and the UI) can explain a rejection. */
ni_vless_atype_t ni_vless_atype_for(const char *host);

/* Encode `host` as a VLESS/SOCKS address body: 4 bytes for IPv4, 1 length byte
 * + text for a domain, 16 bytes for IPv6 (brackets stripped). Writes at most
 * `cap` bytes and stores the length in *out_len. Returns false when the host is
 * not an acceptable target or the buffer is too small.
 *
 * Shared with the Trojan framer: both protocols carry the same address shapes,
 * so there is exactly one implementation of "what is an address" on this
 * device — and exactly one place a parsing bug could hide. */
bool ni_socks_addr_encode(const char *host, uint8_t *out, size_t cap,
                          size_t *out_len);

/*
 * How many bytes of the server's response header to read before payload:
 * version(1) + addon_len(1) + addon bytes. Given the first byte(s) already
 * read, `ni_vless_response_need()` says the total header length. The caller
 * reads `first` (0/1/2 bytes) and then uses this to know the rest.
 *
 * Returns the total response-header size (>= 2), or 0 when the bytes seen are
 * already invalid (a version byte we do not accept). The reference server
 * echoes version 0; anything else means the peer is not speaking VLESS.
 */
size_t ni_vless_response_need(const uint8_t *seen, size_t seen_len);

/*
 * A WebSocket upgrade request for VLESS-over-WS. VLESS itself is then framed
 * inside WS binary frames, which the device layer writes; this helper only
 * builds the HTTP/1.1 handshake that must precede them.
 *
 * `host_header` is the Host: value (the node's server or ws_host), `path` the
 * WS path from the URI, `key` a caller-supplied 16-byte base64 nonce (the
 * device layer fills it with random bytes; tests pass a fixed one).
 *
 * Returns the request length, or 0 when `cap` is too small or an argument is
 * unusable.
 */
#define NI_VLESS_WS_KEY_MAX 32
#define NI_VLESS_WS_REQ_MAX 512
/* Longest ws_path this module builds a request for; node.h keeps ws_path[64]. */
#define NI_VLESS_WS_PATH_MAX 64
size_t ni_vless_ws_request(const char *host_header, const char *path,
                           const char *ws_key, uint8_t *out, size_t cap);

/*
 * Check the server's 101 response: returns true only when the status line is
 * "HTTP/1.1 101" and the Sec-WebSocket-Accept value matches what the RFC 6455
 * handshake requires for `ws_key`. Verified here rather than trusted, so a
 * captive portal or a misconfigured reverse proxy cannot pass as the node.
 */
bool ni_vless_ws_accept_ok(const char *response, size_t len, const char *ws_key);

/* Encode one client-to-server WS binary frame (masked, as clients must).
 * Returns the frame length, or 0 when `cap` is too small. */
size_t ni_vless_ws_frame(const uint8_t *payload, size_t len, uint8_t mask[4],
                         uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_VLESS_H */
