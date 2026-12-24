/* Trojan request framing (stage 3, p3_trojan).
 *
 * Pure C, allocation-free. The device layer owns the TLS stream; this module
 * produces the bytes that go *inside* it, so the frame layout is verifiable on
 * a host without a server.
 *
 * Wire format (Trojan, after the TLS handshake — TLS is mandatory for Trojan):
 *
 *   hex(SHA224(password))   56 lowercase hex bytes
 *   CRLF                    2
 *   CMD                     1  (0x01 connect, 0x03 UDP associate)
 *   ATYP                    1  (0x01 IPv4, 0x03 domain, 0x04 IPv6)
 *   DST.ADDR                varies
 *   DST.PORT                2, big endian
 *   CRLF                    2
 *   <payload>
 *
 * Note the address type bytes differ from VLESS: Trojan follows SOCKS5, where
 * IPv4 is 1, domain is 3 and IPv6 is 4. Getting this wrong produces a frame a
 * server silently rejects, so the mapping is stated once and tested.
 *
 * The server replies with the same SOCKS5-shaped address header (ATYP + addr +
 * port, *without* the password/CRLF/CMD prefix) followed by payload;
 * ni_trojan_response_need() tells the caller how many bytes that header takes
 * once the ATYP is known.
 */
#ifndef NODEINSP_TROJAN_H
#define NODEINSP_TROJAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NI_TROJAN_HASH_HEX 56u /* SHA-224 renders as 56 hex chars */

/* SOCKS5 command bytes Trojan uses. */
#define NI_TROJAN_CMD_CONNECT 0x01u
#define NI_TROJAN_CMD_UDP 0x03u

/* SOCKS5 address type bytes (NOT the VLESS numbering). */
typedef enum {
    NI_TROJAN_ATYP_IPV4 = 0x01,
    NI_TROJAN_ATYP_DOMAIN = 0x03,
    NI_TROJAN_ATYP_IPV6 = 0x04,
} ni_trojan_atyp_t;

/* Largest Trojan request header: hash + CRLF + CMD + ATYP + 1+255 domain + port
 * + CRLF. */
#define NI_TROJAN_HEADER_MAX (NI_TROJAN_HASH_HEX + 2u + 1u + 1u + 1u + 255u + 2u + 2u)

/* Render SHA-224(password) as 56 lowercase hex characters, NUL-terminated.
 * `out_cap` must be at least NI_TROJAN_HASH_HEX + 1. Returns false when the
 * buffer is too small or the password is empty (an empty credential cannot
 * authenticate and must not be sent). */
bool ni_trojan_hash_hex(const char *password, char out[57], size_t out_cap);

/*
 * Encode a Trojan CONNECT request to `host`:`port`.
 *
 * Writes at most `cap` bytes into `out`, stores the length in *out_len.
 * Returns false when the password is empty/too long, the host is not an
 * acceptable target, the port is 0, or `cap` is too small — in every case
 * nothing partial is left for the caller to send by mistake.
 */
bool ni_trojan_build_header(const char *password, const char *host, uint16_t port,
                            uint8_t *out, size_t cap, size_t *out_len);

/*
 * Length of the server's reply header for one response, given the ATYP byte
 * that starts it. Returns 0 for an ATYP we do not recognise (the peer is not
 * speaking Trojan). The caller has already consumed the ATYP byte, so the
 * result is the number of *remaining* bytes to read (address + port).
 */
size_t ni_trojan_response_need(uint8_t atyp, uint8_t domain_len);

/*
 * Same as above but for the case where only the ATYP is known: returns the
 * number of bytes still to read after it, or 0 for an unknown ATYP and when a
 * domain length byte has not been seen yet (the caller must read at least that
 * byte first). Kept separate so a caller cannot feed an uninitialised length.
 */
size_t ni_trojan_response_need_atyp(uint8_t atyp);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_TROJAN_H */
