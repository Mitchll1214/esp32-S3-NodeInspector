#include "ni_http_client.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"

static const char *TAG = "ni_http";

/* Set by the event handler for the request in flight. */
typedef struct {
    char *out;
    size_t out_cap;
    size_t max_bytes;
    size_t received;
    bool truncated;
    bool network_error;
} ctx_t;

static esp_err_t on_event(esp_http_client_event_t *ev)
{
    ctx_t *c = (ctx_t *)ev->user_data;
    if (c == NULL) {
        return ESP_OK;
    }
    switch (ev->event_id) {
    case HTTP_EVENT_ON_DATA:
        if (ev->data_len <= 0) {
            return ESP_OK;
        }
        if (c->received >= c->max_bytes) {
            /* Keep the connection honest: we already have the cap we will
             * report as truncated, so drop the rest instead of growing. */
            c->truncated = true;
            return ESP_OK;
        }
        {
            size_t room = c->max_bytes - c->received;
            size_t take = (size_t)ev->data_len < room ? (size_t)ev->data_len : room;
            /* The caller reserves out_cap = max_bytes + 1 for the NUL, so the
             * body always fits below out_cap. A strict "<" here would skip the
             * memcpy for the final chunk while still counting its bytes, and
             * the truncated tail would leave uninitialised bytes in the body. */
            if (c->out != NULL && c->received + take <= c->out_cap) {
                memcpy(c->out + c->received, ev->data, take);
            }
            c->received += take;
            if (take < (size_t)ev->data_len) {
                c->truncated = true;
            }
        }
        break;
    case HTTP_EVENT_ON_FINISH:
        if (c->out != NULL && c->out_cap > 0) {
            size_t end = c->received < c->out_cap - 1 ? c->received : c->out_cap - 1;
            c->out[end] = '\0';
        }
        break;
    case HTTP_EVENT_ERROR:
        c->network_error = true;
        break;
    default:
        break;
    }
    return ESP_OK;
}

void ni_http_headers_free(char **h)
{
    if (h == NULL) {
        return;
    }
    for (size_t i = 0; h[i] != NULL; i++) {
        free(h[i]);
    }
    free(h);
}

/* Copies response header `name` into dst; false when absent (dst stays ""). */
static bool read_header(esp_http_client_handle_t cli, const char *name,
                        char *dst, size_t cap)
{
    dst[0] = '\0';
    char *val = NULL;
    if (esp_http_client_get_header(cli, name, &val) != ESP_OK || val == NULL) {
        return false;
    }
    snprintf(dst, cap, "%s", val);
    return true;
}

ni_http_result_t ni_http_fetch(const ni_http_req_t *req, ni_http_resp_t *resp)
{
    if (resp != NULL) {
        memset(resp, 0, sizeof(*resp));
    }
    if (req == NULL || req->url == NULL || req->url[0] == '\0') {
        return NI_HTTP_INTERNAL;
    }

    const bool is_post = (req->body != NULL);
    /* C++ (unlike C) has no designated initialisers, so every field of the
     * IDF config struct is set explicitly instead. */
    esp_http_client_config_t cfg = {};
    cfg.url = req->url;
    cfg.method = is_post ? HTTP_METHOD_POST : HTTP_METHOD_GET;
    cfg.event_handler = on_event;
    cfg.timeout_ms = (int)req->timeout_ms;
    cfg.buffer_size = 2048;
    /* API and subscriptions are HTTPS: verify against the IDF bundle.
     * There is deliberately no "skip verification" switch. */
    cfg.crt_bundle_attach = esp_crt_bundle_attach;
    cfg.keep_alive_enable = false;
    cfg.disable_auto_redirect = false;
    esp_http_client_handle_t cli = esp_http_client_init(&cfg);
    if (cli == NULL) {
        return NI_HTTP_INTERNAL;
    }

    ctx_t ctx = {};
    ctx.out = req->out;
    ctx.out_cap = req->out_cap;
    ctx.max_bytes = req->max_bytes;
    if (req->out != NULL && req->out_cap > 0) {
        req->out[0] = '\0';
    }
    /* Bind the receive context to the request. Without this the event handler
     * sees ev->user_data == NULL and returns before copying a single byte, so
     * every body arrived as 0 bytes and was reported as "empty". */
    if (esp_http_client_set_user_data(cli, &ctx) != ESP_OK) {
        esp_http_client_cleanup(cli);
        return NI_HTTP_INTERNAL;
    }

    /* Every header is echoed back by the server; capture the two we use for
     * conditional fetches before the request runs. */
    for (size_t i = 0; req->headers != NULL && req->headers[i] != NULL; i++) {
        const char *colon = strchr(req->headers[i], ':');
        if (colon == NULL) {
            continue;
        }
        size_t nlen = (size_t)(colon - req->headers[i]);
        char name[48];
        if (nlen >= sizeof(name)) {
            continue;
        }
        memcpy(name, req->headers[i], nlen);
        name[nlen] = '\0';
        const char *val = colon + 1;
        while (*val == ' ') {
            val++;
        }
        esp_http_client_set_header(cli, name, val);
    }
    if (is_post) {
        esp_http_client_set_header(cli, "Content-Type", "application/json");
        esp_http_client_set_post_field(cli, req->body, (int)req->body_len);
    }

    esp_err_t err = esp_http_client_perform(cli);

    ni_http_result_t result;
    int status = 0;
    if (err != ESP_OK) {
        /* esp_http_client reports TLS failures and transport failures through
         * the same status; the handler flag tells them apart from an HTTP
         * response that simply never arrived. */
        status = esp_http_client_get_status_code(cli);
        if (status > 0) {
            result = NI_HTTP_HTTP_ERROR;
        } else {
            ESP_LOGW(TAG, "request failed: %s", esp_err_to_name(err));
            result = NI_HTTP_NETWORK;
        }
    } else {
        status = esp_http_client_get_status_code(cli);
        if (status == 304) {
            result = NI_HTTP_NOT_MODIFIED;
        } else if (status >= 200 && status < 300) {
            result = NI_HTTP_OK;
        } else {
            result = NI_HTTP_HTTP_ERROR;
        }
    }

    char etag[64] = {0};
    char lm[40] = {0};
    if (!read_header(cli, "ETag", etag, sizeof(etag))) {
        etag[0] = '\0';
    }
    if (!read_header(cli, "Last-Modified", lm, sizeof(lm))) {
        lm[0] = '\0';
    }

    esp_http_client_cleanup(cli);

    if (resp != NULL) {
        resp->status = status;
        resp->bytes = (uint32_t)ctx.received;
        resp->truncated = ctx.truncated;
        snprintf(resp->etag, sizeof(resp->etag), "%s", etag);
        snprintf(resp->last_modified, sizeof(resp->last_modified), "%s", lm);
    }
    return result;
}

const char *ni_http_result_name(ni_http_result_t r)
{
    switch (r) {
    case NI_HTTP_OK: return "ok";
    case NI_HTTP_NOT_MODIFIED: return "not_modified";
    case NI_HTTP_HTTP_ERROR: return "http_error";
    case NI_HTTP_NETWORK: return "network";
    case NI_HTTP_TLS: return "tls";
    case NI_HTTP_TOO_LARGE: return "too_large";
    case NI_HTTP_INTERNAL: return "internal";
    default: return "?";
    }
}
