/*
 * Node Inspector — small HTTPS client for the device layer.
 *
 * Wraps esp_http_client with the rules the project relies on:
 *   - bounded response size (never buffers an unbounded body in RAM)
 *   - header capture (ETag / Last-Modified) for conditional fetches
 *   - certificate verification against the IDF bundle (API + sources are HTTPS)
 *   - secrets are never logged; only method, host and status are
 */
#ifndef NI_HTTP_CLIENT_H
#define NI_HTTP_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NI_HTTP_OK = 0,      /* 2xx and body accepted */
    NI_HTTP_NOT_MODIFIED,
    NI_HTTP_HTTP_ERROR,  /* non-2xx status */
    NI_HTTP_NETWORK,     /* DNS/timeout/connection */
    NI_HTTP_TLS,         /* handshake/certificate failure */
    NI_HTTP_TOO_LARGE,   /* body exceeded max_bytes */
    NI_HTTP_INTERNAL,
} ni_http_result_t;

typedef struct {
    int status;              /* HTTP status, 0 when no response */
    uint32_t bytes;          /* body bytes stored */
    bool truncated;          /* body exceeded max_bytes (still a success) */
    /* Echo of the response headers used for conditional GETs. */
    char etag[64];
    char last_modified[40];
} ni_http_resp_t;

typedef struct {
    const char *url;
    const char *const *headers; /* {"Name: value", ..., NULL} */
    /* Optional request body (POST). */
    const char *body;
    size_t body_len;
    /* Hard cap on stored body bytes. */
    size_t max_bytes;
    /* Buffer for the body; must hold max_bytes + 1 (NUL terminated). */
    char *out;
    size_t out_cap;
    uint32_t timeout_ms;
} ni_http_req_t;

/*
 * Performs one request. `resp` may be NULL. Never logs headers or bodies.
 * The body is NUL-terminated when `out` is non-NULL.
 */
ni_http_result_t ni_http_fetch(const ni_http_req_t *req, ni_http_resp_t *resp);

const char *ni_http_result_name(ni_http_result_t r);

#ifdef __cplusplus
}
#endif

#endif /* NI_HTTP_CLIENT_H */
