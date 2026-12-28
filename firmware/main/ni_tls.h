/*
 * Node Inspector — raw TLS transport for protocol checks (stage 3 prep).
 *
 * Why not esp_tls: VLESS/Trojan/VMess need to (a) send the correct SNI while
 * skipping certificate verification (D4, decided by the user), and (b) know
 * afterwards what the peer certificate looked like (present / self-signed /
 * not verified). esp_transport_ssl exposes neither switch in a stable way, so
 * the device layer drives mbedTLS directly. The transport is still only I/O:
 * everything protocol-specific lives in nodeinsp_core.
 *
 * Memory: one session owns one mbedtls_ssl_context plus caller-provided
 * buffers; nothing here is static-sized for 16-32 KB records.
 *
 * CA material: the IDF certificate bundle is only exposed as an esp-tls
 * attach function, not as PEM bytes, so the device uses a pinned PEM when the
 * project embeds one (ni_tls_ca.c defines ni_tls_ca_pem / ni_tls_ca_pem_len).
 * Without it TLS still works and verification reports SKIPPED — which is the
 * default policy (D4) for proxy nodes anyway.
 */
#ifndef NI_TLS_H
#define NI_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Optional pinned CA PEM, provided by a project file (weak, empty by default). */
extern const char *const ni_tls_ca_pem;
extern const size_t ni_tls_ca_pem_len;

typedef enum {
    NI_TLS_VERIFY_OK = 0,      /* chain verified */
    NI_TLS_VERIFY_SKIPPED,     /* verification off (D4 default) */
    NI_TLS_VERIFY_FAILED,      /* verification on and failed */
    NI_TLS_VERIFY_NO_CERT,     /* peer sent nothing */
} ni_tls_verify_t;

typedef struct {
    int fd;
    char sni[128];
    uint32_t connect_timeout_ms;
    uint32_t io_timeout_ms;
    bool verify;               /* admin "strict mode" */
    /* Resolved peer address as text, for logs and the check record. */
    char peer_ip[48];
    ni_tls_verify_t verify_state;
    /* Certificate summary: subject CN and issuer CN when available. */
    char cert_subject[96];
    char cert_issuer[96];
    bool cert_self_signed;
    /* Deadline budget (ms, from esp_timer): a handshake or read that overruns
     * it is reported as a timeout, never as an endless wait. */
    int64_t started_ms;
    uint32_t budget_ms;
    bool plain;                /* plain TCP: no TLS layer on this session */
    void *ctx;                 /* opaque mbedtls context bundle (NULL if plain) */
} ni_tls_t;

/*
 * Resolve `host` (name or literal) and open a TCP connection, then run a TLS
 * handshake with `sni` (empty -> host). Returns NULL on any failure; `err` is
 * filled with a short, log-safe reason ("dns", "tcp_refused", "tcp_timeout",
 * "tls_handshake", "tls_verify", "oom").
 */
ni_tls_t *ni_tls_open(const char *host, uint16_t port, const char *sni,
                      bool verify, uint32_t timeout_ms, const char **err);

/*
 * Open a plain TCP session: resolve + connect only, no TLS handshake.
 * For nodes whose URI says security=none (vless://...?security=none or a
 * trojan:// node without TLS) the tunnel is raw TCP; running a TLS handshake
 * against it would always fail with "tls_handshake" and make a perfectly
 * usable node look dead. The returned handle is used exactly like a TLS one
 * (ni_tls_read / ni_tls_write_all / ni_tls_close); `verify_state` stays
 * SKIPPED and `tls` is false in the check record.
 */
ni_tls_t *ni_tls_open_plain(const char *host, uint16_t port, uint32_t timeout_ms,
                            const char **err);

/* Returns >0 bytes read, 0 on clean close, -1 on error. */
int ni_tls_read(ni_tls_t *t, void *buf, size_t len);

/* Writes all bytes or returns -1. */
int ni_tls_write_all(ni_tls_t *t, const void *buf, size_t len);

/* send() then recv() once: enough to confirm a protocol accepted our data. */
int ni_tls_probe(ni_tls_t *t, const void *req, size_t req_len, void *resp,
                 size_t resp_cap);

void ni_tls_close(ni_tls_t *t);

const char *ni_tls_verify_name(ni_tls_verify_t v);

#ifdef __cplusplus
}
#endif

#endif /* NI_TLS_H */
