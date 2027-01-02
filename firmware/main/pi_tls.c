/*
 * ProxyInspector — raw mbedTLS transport for protocol checks (stage 3).
 *
 * Implements pi_tls.h. See that header for the rationale (direct mbedTLS so
 * the device owns SNI, the verification switch and the certificate summary).
 * Everything here is I/O plus connection setup; protocol framing and verdicts
 * live in proxyinsp_core and are host-tested.
 *
 * Memory: one pi_tls_t owns one mbedtls_ssl_context and one entropy/DRBG
 * pair; mbedTLS allocates its own record buffers (fixed ceiling via
 * MBEDTLS_SSL_IN_CONTENT_LEN in sdkconfig). Reads are capped at PI_TLS_IN_MAX
 * so a check can never ask for an unbounded amount; when an allocation fails
 * the call returns "oom" and the caller records a device-side failure rather
 * than rebooting (§12.3).
 */
#include "pi_tls.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_crt_bundle.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

static const char *TAG = "pi_tls";

/* Most bytes a single pi_tls_read() call returns. */
#define PI_TLS_IN_MAX 16384

typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert; /* pinned PEM, parsed per session */
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    bool cacert_loaded;
    bool bundle_attached; /* IDF CA bundle attached to this session's conf */
    bool ssl_ready;
    bool conf_ready;
    bool drbg_ready;
} tls_ctx_t;

/* Pinned CA material. Weak so a build without pi_tls_ca.c still links; NULL
 * length means "no CA", which makes verification report SKIPPED rather than
 * fail a check (D4 default policy). */
__attribute__((weak)) const char *const pi_tls_ca_pem = NULL;
__attribute__((weak)) const size_t pi_tls_ca_pem_len = 0;

/*
 * Parse the pinned CA (if any) into the session's own chain object. Always
 * leaves `cacert` in a valid, freeable state so pi_tls_close() has no special
 * cases. Returns true when a chain usable for verification was loaded.
 */
static bool load_ca(tls_ctx_t *c)
{
    mbedtls_x509_crt_init(&c->cacert);
    c->cacert_loaded = false;
    if (pi_tls_ca_pem == NULL || pi_tls_ca_pem_len == 0) {
        return false;
    }
    /* A parse failure is not fatal: D4 makes verification the admin's strict
     * mode, and a check must not fail because of the device's own CA copy. */
    c->cacert_loaded = mbedtls_x509_crt_parse(
                           &c->cacert,
                           (const unsigned char *)pi_tls_ca_pem,
                           pi_tls_ca_pem_len) == 0;
    return c->cacert_loaded;
}

static int elapsed_since(int64_t start_ms, uint32_t budget_ms)
{
    const int64_t now = esp_timer_get_time() / 1000;
    const int64_t spent = now - start_ms;
    if (spent >= (int64_t)budget_ms) {
        return 1;
    }
    return 0;
}

static int send_cb(void *ctx, const unsigned char *buf, size_t len)
{
    pi_tls_t *t = (pi_tls_t *)ctx;
    size_t sent = 0;
    while (sent < len) {
        const int n = send(t->fd, buf + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR)) {
                continue;
            }
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        sent += (size_t)n;
        if (elapsed_since(t->started_ms, t->budget_ms)) {
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
    }
    return (int)len;
}

static int recv_cb(void *ctx, unsigned char *buf, size_t len)
{
    pi_tls_t *t = (pi_tls_t *)ctx;
    for (;;) {
        const int n = recv(t->fd, buf, len, 0);
        if (n >= 0) {
            return n;
        }
        if (errno == EINTR) {
            continue;
        }
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
}

static void close_fd(int *fd)
{
    if (*fd >= 0) {
        shutdown(*fd, 0);
        close(*fd);
        *fd = -1;
    }
}

/* Returns 0 on success, else fills *err with a log-safe reason. */
static int tcp_connect(const char *host, uint16_t port, uint32_t timeout_ms,
                       int *out_fd, const char **err)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    const int rc = getaddrinfo(host, port_str, &hints, &res);
    if (rc != 0 || res == NULL) {
        *err = "dns";
        return -1;
    }

    int fd = -1;
    const int64_t deadline = esp_timer_get_time() / 1000 + (int64_t)timeout_ms;
    bool timeout = false;
    bool refused = false;

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        /* Non-blocking connect so the timeout is honoured. */
        const int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int c = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (c < 0 && errno != EINPROGRESS) {
            refused = true;
            close_fd(&fd);
            continue;
        }
        if (c < 0) {
            for (;;) {
                fd_set wset;
                FD_ZERO(&wset);
                FD_SET(fd, &wset);
                const int64_t remain = deadline - esp_timer_get_time() / 1000;
                if (remain <= 0) {
                    timeout = true;
                    break;
                }
                struct timeval tv;
                tv.tv_sec = (long)(remain / 1000);
                tv.tv_usec = (long)((remain % 1000) * 1000);
                const int s = select(fd + 1, NULL, &wset, NULL, &tv);
                if (s > 0) {
                    int so_err = 0;
                    socklen_t sl = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 &&
                        so_err == 0) {
                        break; /* connected */
                    }
                    refused = true;
                    break;
                }
                if (s == 0) {
                    timeout = true;
                    break;
                }
                if (errno != EINTR) {
                    refused = true;
                    break;
                }
            }
        }
        if (refused || timeout) {
            close_fd(&fd);
            if (timeout) {
                break;
            }
            continue;
        }
        /* Restore blocking mode with a finite receive timeout so a wedged peer
         * cannot pin the checker forever. */
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        struct timeval rtv;
        rtv.tv_sec = (long)(timeout_ms / 1000u);
        rtv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &rtv, sizeof(rtv));
        break;
    }

    freeaddrinfo(res);
    if (fd < 0) {
        *err = timeout ? "tcp_timeout" : "tcp_refused";
        return -1;
    }
    *out_fd = fd;
    return 0;
}

static void fill_verify_state(pi_tls_t *t, tls_ctx_t *c)
{
    t->verify_state = PI_TLS_VERIFY_SKIPPED;
    t->cert_self_signed = false;
    t->cert_subject[0] = '\0';
    t->cert_issuer[0] = '\0';

    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&c->ssl);
    if (peer == NULL) {
        t->verify_state = PI_TLS_VERIFY_NO_CERT;
        return;
    }

    /* Write the DN straight into its field: mbedtls_x509_dn_gets truncates at
     * the destination size, and a fixed 128-byte scratch copied into a 96-byte
     * field is a possible truncation gcc rejects under -Werror. A DN longer
     * than the field still yields a usable prefix. */
    const int sn = mbedtls_x509_dn_gets(t->cert_subject,
                                        sizeof(t->cert_subject), &peer->subject);
    const int in = mbedtls_x509_dn_gets(t->cert_issuer, sizeof(t->cert_issuer),
                                        &peer->issuer);
    /* X.509 v3 "self-issued" is a subject/issuer match; mbedTLS 3.x does not
     * ship mbedtls_x509_crt_is_self_signed (that is a 4.x API). The certificate
     * summary only reports this to the UI, so compare the DN strings instead of
     * doing a full signature self-check. */
    t->cert_self_signed =
        sn > 0 && in > 0 && strcmp(t->cert_subject, t->cert_issuer) == 0;

    if (!t->verify) {
        t->verify_state = PI_TLS_VERIFY_SKIPPED;
        return;
    }
    t->verify_state = (mbedtls_ssl_get_verify_result(&c->ssl) == 0)
                          ? PI_TLS_VERIFY_OK
                          : PI_TLS_VERIFY_FAILED;
}

pi_tls_t *pi_tls_open(const char *host, uint16_t port, const char *sni,
                      bool verify, uint32_t timeout_ms, const char **err)
{
    const char *dummy = "";
    if (err == NULL) {
        err = &dummy;
    }
    *err = "";
    if (host == NULL || host[0] == '\0' || port == 0) {
        *err = "config";
        return NULL;
    }
    if (timeout_ms < 1000u) {
        timeout_ms = 1000u;
    }

    int fd = -1;
    if (tcp_connect(host, port, timeout_ms, &fd, err) != 0) {
        return NULL;
    }

    pi_tls_t *t = calloc(1, sizeof(*t));
    tls_ctx_t *c = calloc(1, sizeof(*c));
    if (t == NULL || c == NULL) {
        free(t);
        free(c);
        close_fd(&fd);
        *err = "oom";
        return NULL;
    }
    t->fd = fd;
    t->verify = verify;
    t->started_ms = esp_timer_get_time() / 1000;
    t->budget_ms = timeout_ms;
    t->ctx = c;
    snprintf(t->sni, sizeof(t->sni), "%s", (sni != NULL && sni[0] != '\0') ? sni : host);
    snprintf(t->peer_ip, sizeof(t->peer_ip), "%s", host);

    if (!load_ca(c)) {
        /* No CA material on this build: verification cannot pass; the check
         * records SKIPPED and the admin sees it in the check history. */
        ESP_LOGD(TAG, "no CA material embedded; verify=false only");
    }

    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    mbedtls_entropy_init(&c->entropy);
    mbedtls_ctr_drbg_init(&c->drbg);

    /* Length derived from the literal so renaming the label cannot silently
     * truncate it (the old name was 12 bytes, this one is 14). */
    static const char drbg_pers[] = "proxyinsp-tls";
    if (mbedtls_ctr_drbg_seed(&c->drbg, mbedtls_entropy_func, &c->entropy,
                              (const unsigned char *)drbg_pers,
                              sizeof(drbg_pers) - 1) != 0) {
        *err = "oom";
        pi_tls_close(t);
        return NULL;
    }
    c->drbg_ready = true;

    int rc = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        *err = "tls_config";
        pi_tls_close(t);
        return NULL;
    }
    c->conf_ready = true;

    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->drbg);
    if (c->cacert_loaded) {
        mbedtls_ssl_conf_ca_chain(&c->conf, &c->cacert, NULL);
    } else if (verify) {
        /* No pinned PEM on this build: fall back to the IDF certificate bundle
         * (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=y) so "verified" actually checks a
         * real chain instead of there being nothing to check against. */
        if (esp_crt_bundle_attach(&c->conf) == ESP_OK) {
            c->bundle_attached = true;
        } else {
            ESP_LOGW(TAG, "certificate bundle attach failed; verification has no CA");
        }
    }
    /* Verification needs trust anchors to say anything. Without them a required
     * handshake fails against the device's own missing CA, which would report a
     * perfectly good node as "tls_untrusted". Degrade to SKIPPED instead so the
     * record says "we could not check the chain", never "the chain is bad". */
    const bool can_verify = c->cacert_loaded || c->bundle_attached;
    t->verify = verify && can_verify;
    mbedtls_ssl_conf_authmode(&c->conf, t->verify ? MBEDTLS_SSL_VERIFY_REQUIRED
                                                  : MBEDTLS_SSL_VERIFY_NONE);

    rc = mbedtls_ssl_setup(&c->ssl, &c->conf);
    if (rc != 0) {
        *err = "oom";
        pi_tls_close(t);
        return NULL;
    }
    c->ssl_ready = true;

    mbedtls_ssl_set_hostname(&c->ssl, t->sni);
    mbedtls_ssl_set_bio(&c->ssl, t, send_cb, recv_cb, NULL);

    for (;;) {
        rc = mbedtls_ssl_handshake(&c->ssl);
        if (rc == 0) {
            break;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            /* A slow peer is not a bad node: keep waiting until the budget. */
            if (elapsed_since(t->started_ms, t->budget_ms)) {
                *err = "tcp_timeout";
                pi_tls_close(t);
                return NULL;
            }
            continue;
        }
        if (rc == MBEDTLS_ERR_SSL_TIMEOUT) {
            *err = "tcp_timeout";
        } else {
            *err = "tls_handshake";
        }
        pi_tls_close(t);
        return NULL;
    }

    fill_verify_state(t, c);
    /* `t->verify`, not the requested `verify`: without trust anchors the
     * session was degraded to SKIPPED above, and reporting the device's missing
     * CA as a node certificate failure would be a false accusation. */
    if (t->verify && t->verify_state != PI_TLS_VERIFY_OK) {
        *err = "tls_verify";
        pi_tls_close(t);
        return NULL;
    }
    return t;
}

/*
 * Plain TCP session: resolve + connect, no TLS layer at all.
 *
 * The handle is a fully usable pi_tls_t (read / write / close all branch on
 * `plain`), so the protocol ladders above need no second transport type. Only
 * the fields that describe a network endpoint are filled; `ctx` stays NULL and
 * `verify_state` is SKIPPED because there is no certificate to judge.
 */
pi_tls_t *pi_tls_open_plain(const char *host, uint16_t port, uint32_t timeout_ms,
                            const char **err)
{
    const char *dummy = "";
    if (err == NULL) {
        err = &dummy;
    }
    *err = "";
    if (host == NULL || host[0] == '\0' || port == 0) {
        *err = "config";
        return NULL;
    }
    if (timeout_ms < 1000u) {
        timeout_ms = 1000u;
    }

    int fd = -1;
    if (tcp_connect(host, port, timeout_ms, &fd, err) != 0) {
        return NULL;
    }

    pi_tls_t *t = calloc(1, sizeof(*t));
    if (t == NULL) {
        close_fd(&fd);
        *err = "oom";
        return NULL;
    }
    t->fd = fd;
    t->plain = true;
    t->verify = false;
    t->started_ms = esp_timer_get_time() / 1000;
    t->budget_ms = timeout_ms;
    t->ctx = NULL;
    t->verify_state = PI_TLS_VERIFY_SKIPPED;
    snprintf(t->sni, sizeof(t->sni), "%s", host);
    snprintf(t->peer_ip, sizeof(t->peer_ip), "%s", host);
    return t;
}

int pi_tls_read(pi_tls_t *t, void *buf, size_t len)
{
    if (t == NULL || len == 0) {
        return -1;
    }
    if (t->plain) {
        /* Plain TCP: no record layer, just the socket. The socket carries
         * SO_RCVTIMEO, and the session budget is checked as well so a peer
         * trickling bytes cannot outlast the check. */
        for (;;) {
            if (elapsed_since(t->started_ms, t->budget_ms)) {
                return -1;
            }
            const int n = recv(t->fd, buf, len, 0);
            if (n >= 0) {
                return n;
            }
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
    }
    if (t->ctx == NULL) {
        return -1;
    }
    tls_ctx_t *c = (tls_ctx_t *)t->ctx;
    if (len > PI_TLS_IN_MAX) {
        len = PI_TLS_IN_MAX;
    }
    for (;;) {
        const int n = mbedtls_ssl_read(&c->ssl, buf, len);
        if (n >= 0) {
            return n;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (elapsed_since(t->started_ms, t->budget_ms)) {
                return -1;
            }
            continue;
        }
        return (n == 0) ? 0 : -1;
    }
}

int pi_tls_write_all(pi_tls_t *t, const void *buf, size_t len)
{
    if (t == NULL) {
        return -1;
    }
    if (t->plain) {
        const uint8_t *p = buf;
        size_t done = 0;
        while (done < len) {
            const int n = send(t->fd, p + done, len - done, 0);
            if (n > 0) {
                done += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return -1;
        }
        return (int)done;
    }
    if (t->ctx == NULL) {
        return -1;
    }
    tls_ctx_t *c = (tls_ctx_t *)t->ctx;
    const uint8_t *p = buf;
    size_t done = 0;
    while (done < len) {
        const int n = mbedtls_ssl_write(&c->ssl, p + done, len - done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (elapsed_since(t->started_ms, t->budget_ms)) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return (int)done;
}

int pi_tls_probe(pi_tls_t *t, const void *req, size_t req_len, void *resp,
                 size_t resp_cap)
{
    if (pi_tls_write_all(t, req, req_len) != (int)req_len) {
        return -1;
    }
    return pi_tls_read(t, resp, resp_cap);
}

void pi_tls_close(pi_tls_t *t)
{
    if (t == NULL) {
        return;
    }
    if (t->ctx != NULL) {
        tls_ctx_t *c = (tls_ctx_t *)t->ctx;
        if (c->ssl_ready) {
            mbedtls_ssl_close_notify(&c->ssl);
            mbedtls_ssl_free(&c->ssl);
        }
        if (c->conf_ready) {
            mbedtls_ssl_config_free(&c->conf);
        }
        /* Initialised by load_ca(); freeing an empty chain is valid. */
        mbedtls_x509_crt_free(&c->cacert);
        if (c->drbg_ready) {
            mbedtls_ctr_drbg_free(&c->drbg);
        }
        mbedtls_entropy_free(&c->entropy);
        free(c);
        t->ctx = NULL;
    }
    close_fd(&t->fd);
    free(t);
}

const char *pi_tls_verify_name(pi_tls_verify_t v)
{
    switch (v) {
    case PI_TLS_VERIFY_OK:
        return "ok";
    case PI_TLS_VERIFY_SKIPPED:
        return "skipped";
    case PI_TLS_VERIFY_FAILED:
        return "failed";
    case PI_TLS_VERIFY_NO_CERT:
        return "no_cert";
    }
    return "?";
}
