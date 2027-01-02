#include "proxyinsp/probe.h"

#include <stddef.h>
#include <string.h>

/* The URL rules themselves live in the core cache layer (pi_source_validate):
 * a probe must judge the same string a fetch would, so it never re-implements
 * "is this http(s)" and cannot drift from it. */

bool pi_probe_eligible(const pi_source_t *s)
{
    /* A local source has no address (its body is pasted in the UI) and a
     * disabled source is not going to be fetched while parked: dialing either
     * would report a failure the device caused, not the source. */
    if (s == NULL || pi_source_is_local(s)) {
        return false;
    }
    return s->enabled;
}

const char *pi_probe_blocker(const pi_source_t *s)
{
    if (s == NULL) {
        return "missing";
    }
    if (pi_source_is_local(s)) {
        return "local source: nothing to dial";
    }
    if (!s->enabled) {
        return "source disabled";
    }
    return pi_source_validate(s);
}

pi_probe_verdict_t pi_probe_classify(int http, bool tls_failure, size_t body_len,
                                    bool has_content, const char **reason)
{
    const char *why = "";
    pi_probe_verdict_t v;
    if (tls_failure) {
        v = PI_PROBE_TLS;
        why = "tls: certificate or handshake";
    } else if (http <= 0) {
        v = PI_PROBE_NETWORK;
        why = "unreachable: dns or connect failed";
    } else if (http >= 200 && http < 300) {
        if (body_len == 0 || !has_content) {
            v = PI_PROBE_EMPTY;
            why = "reachable but the body is empty";
        } else {
            v = PI_PROBE_OK;
            why = "ok";
        }
    } else {
        v = PI_PROBE_HTTP_ERROR;
        why = "reachable but the status is not 2xx";
    }
    if (reason != NULL) {
        *reason = why;
    }
    return v;
}

const char *pi_probe_verdict_name(uint8_t v)
{
    switch (v) {
    case PI_PROBE_OK: return "ok";
    case PI_PROBE_EMPTY: return "empty";
    case PI_PROBE_HTTP_ERROR: return "http";
    case PI_PROBE_NETWORK: return "network";
    case PI_PROBE_TLS: return "tls";
    case PI_PROBE_SKIPPED: return "skipped";
    case PI_PROBE_NONE:
    default: return "none";
    }
}

void pi_probe_stats_add(pi_probe_stats_t *st, uint8_t verdict, uint32_t latency_ms,
                        uint32_t now)
{
    if (st == NULL) {
        return;
    }
    st->runs++;
    if (verdict == PI_PROBE_OK) {
        st->ok++;
    } else if (verdict == PI_PROBE_SKIPPED) {
        st->skipped++;
    } else {
        st->failed++;
    }
    st->last_ms = now;
}

void pi_probe_stats_reset(pi_probe_stats_t *st)
{
    if (st != NULL) {
        memset(st, 0, sizeof(*st));
    }
}
