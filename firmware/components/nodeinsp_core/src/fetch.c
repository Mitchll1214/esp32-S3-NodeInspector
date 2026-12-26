#include "nodeinsp/fetch.h"

#include <stdio.h>
#include <string.h>

const char *ni_fetch_result_name(ni_fetch_result_t r)
{
    switch (r) {
    case NI_FETCH_RES_OK: return "ok";
    case NI_FETCH_RES_NOT_MODIFIED: return "not_modified";
    case NI_FETCH_RES_HTTP_ERROR: return "http_error";
    case NI_FETCH_RES_NETWORK: return "network";
    case NI_FETCH_RES_TLS: return "tls";
    case NI_FETCH_RES_TOO_LARGE: return "too_large";
    case NI_FETCH_RES_EMPTY: return "empty";
    default: return "?";
    }
}

uint32_t ni_source_body_cap(const ni_source_t *s)
{
    if (s == NULL) {
        return 0;
    }
    return s->max_download < NI_FETCH_BODY_MAX ? s->max_download : NI_FETCH_BODY_MAX;
}

static uint32_t source_interval(const ni_source_t *s)
{
    /* Sanitisation clamps this to >= 60 s, but a row decoded from a foreign
     * file may bypass it: never treat a zero interval as "always due". */
    return s->fetch_interval_s < 60u ? 60u : s->fetch_interval_s;
}

static bool last_attempt_failed(const ni_source_t *s)
{
    switch (s->status) {
    case NI_SRC_STATUS_HTTP_ERROR:
    case NI_SRC_STATUS_NETWORK_ERROR:
    case NI_SRC_STATUS_TLS_ERROR:
    case NI_SRC_STATUS_TOO_LARGE:
    case NI_SRC_STATUS_PARSE_ERROR:
    case NI_SRC_STATUS_EMPTY:
        return true;
    default:
        return false;
    }
}

uint32_t ni_source_wait_s(const ni_source_t *s, uint32_t now)
{
    if (s == NULL || !s->enabled) {
        return 0;
    }
    /* A pasted list has nothing to download: the scheduler must never pick it
     * (its outcome is produced by the operator's paste, not by a fetch). */
    if (ni_source_is_local(s)) {
        return 0;
    }
    if (s->last_fetch == NI_FETCH_NEVER) {
        return 0;
    }
    uint32_t interval = source_interval(s);
    if (last_attempt_failed(s)) {
        interval *= NI_FETCH_BACKOFF_FACTOR;
        if (interval > NI_FETCH_BACKOFF_MAX_S) {
            interval = NI_FETCH_BACKOFF_MAX_S;
        }
    }
    /* Wrap-safe comparison: a clock that jumped backwards or a stored stamp
     * from the future must not park the source for a week. */
    const uint32_t elapsed = now - s->last_fetch;
    if (elapsed >= interval) {
        return 0;
    }
    /* A stamp far in the future (now < last_fetch) counts as elapsed. */
    if (now < s->last_fetch) {
        return 0;
    }
    return interval - elapsed;
}

bool ni_source_due(const ni_source_t *s, uint32_t now)
{
    return s != NULL && s->enabled && ni_source_wait_s(s, now) == 0;
}

int ni_source_pick(const ni_source_t *rows, int n, uint32_t now, int last_index)
{
    if (rows == NULL || n <= 0) {
        return -1;
    }
    /* Round robin from the row after the last one used, so one slow source
     * cannot starve the others when several are due at once. */
    int best = -1;
    uint32_t best_wait = 0;
    for (int i = 0; i < n; i++) {
        const int idx = (last_index + 1 + i) % n;
        const ni_source_t *s = &rows[idx];
        if (!ni_source_due(s, now)) {
            continue;
        }
        const uint32_t wait = ni_source_wait_s(s, now);
        if (best < 0 || wait < best_wait) {
            best = idx;
            best_wait = wait;
        }
    }
    return best;
}

ni_src_status_t ni_fetch_map(ni_fetch_result_t r, int http_status, bool truncated,
                             const char **err)
{
    const char *reason = "";
    ni_src_status_t st;
    switch (r) {
    case NI_FETCH_RES_OK:
        if (truncated) {
            /* The body was cut at the source cap. It is still usable data, but
             * the operator must see it: mark the row so the UI can warn. */
            st = NI_SRC_STATUS_OK;
            reason = "truncated at max_download";
        } else {
            st = NI_SRC_STATUS_OK;
        }
        break;
    case NI_FETCH_RES_NOT_MODIFIED:
        st = NI_SRC_STATUS_NOT_MODIFIED;
        break;
    case NI_FETCH_RES_HTTP_ERROR: {
        st = NI_SRC_STATUS_HTTP_ERROR;
        static char buf[32];
        if (http_status == 429) {
            reason = "rate limited";
        } else if (http_status > 0) {
            snprintf(buf, sizeof(buf), "http %d", http_status);
            reason = buf;
        } else {
            reason = "http error";
        }
        break;
    }
    case NI_FETCH_RES_NETWORK:
        st = NI_SRC_STATUS_NETWORK_ERROR;
        reason = "network unreachable";
        break;
    case NI_FETCH_RES_TLS:
        st = NI_SRC_STATUS_TLS_ERROR;
        reason = "tls failed";
        break;
    case NI_FETCH_RES_TOO_LARGE:
        st = NI_SRC_STATUS_TOO_LARGE;
        reason = "body over max_download";
        break;
    case NI_FETCH_RES_EMPTY:
        st = NI_SRC_STATUS_EMPTY;
        reason = "empty body";
        break;
    default:
        st = NI_SRC_STATUS_NETWORK_ERROR;
        reason = "unknown";
        break;
    }
    if (err != NULL) {
        *err = reason;
    }
    return st;
}

bool ni_fetch_retryable(ni_fetch_result_t r, int http_status)
{
    switch (r) {
    case NI_FETCH_RES_NETWORK:
    case NI_FETCH_RES_TLS:
        return true;
    case NI_FETCH_RES_HTTP_ERROR:
        /* Client errors are permanent for this URL. 408/425/429 and 5xx are
         * transient (rate limits and GitHub hiccups). */
        if (http_status == 408 || http_status == 425 || http_status == 429) {
            return true;
        }
        return http_status >= 500;
    default:
        return false;
    }
}

int ni_source_conditional_headers(const ni_source_t *s, const char *lm_date,
                                  char *out, unsigned out_cap, unsigned *offsets,
                                  unsigned max_headers, unsigned *out_used)
{
    if (out_used != NULL) {
        *out_used = 0;
    }
    if (s == NULL || out == NULL || out_cap == 0 || max_headers == 0) {
        return -1;
    }
    out[0] = '\0';
    /* Validators are only trusted after a successful fetch: a header echoed
     * back on a 500/error attempt must not make the next GET a 304. */
    if (s->status != NI_SRC_STATUS_OK && s->status != NI_SRC_STATUS_NOT_MODIFIED) {
        return 0;
    }
    unsigned used = 0;
    int count = 0;
    if (s->etag[0] != '\0') {
        const int n = snprintf(out, out_cap, "If-None-Match: %s", s->etag);
        if (n < 0 || (unsigned)n >= out_cap) {
            return -1;
        }
        if (offsets != NULL) {
            offsets[count] = 0;
        }
        used = (unsigned)n + 1u;
        count++;
    }
    if (s->last_modified != 0 && lm_date != NULL && lm_date[0] != '\0' &&
        (unsigned)count < max_headers) {
        if (used >= out_cap) {
            return -1;
        }
        const int n = snprintf(out + used, out_cap - used, "If-Modified-Since: %s",
                               lm_date);
        if (n < 0 || used + (unsigned)n >= out_cap) {
            return -1;
        }
        if (offsets != NULL) {
            offsets[count] = used;
        }
        used += (unsigned)n + 1u;
        count++;
    }
    if (out_used != NULL) {
        *out_used = used;
    }
    return count;
}
