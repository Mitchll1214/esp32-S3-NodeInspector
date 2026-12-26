#include "nodeinsp/probe.h"

#include <stddef.h>
#include <string.h>

/* The URL rules themselves live in the core cache layer (ni_source_validate):
 * a probe must judge the same string a fetch would, so it never re-implements
 * "is this http(s)" and cannot drift from it. */

bool ni_probe_eligible(const ni_source_t *s)
{
    /* A local source has no address (its body is pasted in the UI) and a
     * disabled source is not going to be fetched while parked: dialing either
     * would report a failure the device caused, not the source. */
    if (s == NULL || ni_source_is_local(s)) {
        return false;
    }
    return s->enabled;
}

const char *ni_probe_blocker(const ni_source_t *s)
{
    if (s == NULL) {
        return "missing";
    }
    if (ni_source_is_local(s)) {
        return "local source: nothing to dial";
    }
    if (!s->enabled) {
        return "source disabled";
    }
    return ni_source_validate(s);
}

ni_probe_verdict_t ni_probe_classify(int http, bool tls_failure, size_t body_len,
                                    bool has_content, const char **reason)
{
    const char *why = "";
    ni_probe_verdict_t v;
    if (tls_failure) {
        v = NI_PROBE_TLS;
        why = "tls: certificate or handshake";
    } else if (http <= 0) {
        v = NI_PROBE_NETWORK;
        why = "unreachable: dns or connect failed";
    } else if (http >= 200 && http < 300) {
        if (body_len == 0 || !has_content) {
            v = NI_PROBE_EMPTY;
            why = "reachable but the body is empty";
        } else {
            v = NI_PROBE_OK;
            why = "ok";
        }
    } else {
        v = NI_PROBE_HTTP_ERROR;
        why = "reachable but the status is not 2xx";
    }
    if (reason != NULL) {
        *reason = why;
    }
    return v;
}

const char *ni_probe_verdict_name(uint8_t v)
{
    switch (v) {
    case NI_PROBE_OK: return "ok";
    case NI_PROBE_EMPTY: return "empty";
    case NI_PROBE_HTTP_ERROR: return "http";
    case NI_PROBE_NETWORK: return "network";
    case NI_PROBE_TLS: return "tls";
    case NI_PROBE_SKIPPED: return "skipped";
    case NI_PROBE_NONE:
    default: return "none";
    }
}

void ni_probe_stats_add(ni_probe_stats_t *st, uint8_t verdict, uint32_t latency_ms,
                        uint32_t now)
{
    if (st == NULL) {
        return;
    }
    st->runs++;
    if (verdict == NI_PROBE_OK) {
        st->ok++;
    } else if (verdict == NI_PROBE_SKIPPED) {
        st->skipped++;
    } else {
        st->failed++;
    }
    st->last_ms = now;
}

void ni_probe_stats_reset(ni_probe_stats_t *st)
{
    if (st != NULL) {
        memset(st, 0, sizeof(*st));
    }
}
