/* Check-result model and failure classification (stage 3, p3_model).
 *
 * Pure C, no allocation. Every rule that decides what a failed check *means*
 * lives here so it can be tested on a host; see check.h for the contract. */
#include "nodeinsp/check.h"

#include <string.h>

const char *ni_check_reach_name(ni_check_reach_t r)
{
    switch (r) {
    case NI_REACH_NONE: return "none";
    case NI_REACH_DNS: return "dns";
    case NI_REACH_TCP: return "tcp";
    case NI_REACH_TLS: return "tls";
    case NI_REACH_AUTH: return "auth";
    case NI_REACH_PROXY: return "proxy";
    }
    return "none";
}

const char *ni_result_name(ni_result_t r)
{
    switch (r) {
    case NI_RESULT_OK: return "ok";
    case NI_RESULT_UNSUPPORTED: return "unsupported";
    case NI_RESULT_CONFIG_ERROR: return "config_error";
    case NI_RESULT_DNS_ERROR: return "dns_error";
    case NI_RESULT_CONNECT_ERROR: return "connect_error";
    case NI_RESULT_DEVICE_OFFLINE: return "device_offline";
    case NI_RESULT_TIMEOUT: return "timeout";
    case NI_RESULT_TLS_ERROR: return "tls_error";
    case NI_RESULT_TLS_UNTRUSTED: return "tls_untrusted";
    case NI_RESULT_AUTH_FAILED: return "auth_failed";
    case NI_RESULT_PROTOCOL_ERROR: return "protocol_error";
    case NI_RESULT_PROXY_ERROR: return "proxy_error";
    case NI_RESULT_REMOTE_ERROR: return "remote_error";
    case NI_RESULT_TOO_MANY: return "out_of_memory";
    }
    return "unknown";
}

const char *ni_check_state_name(ni_check_state_t s)
{
    switch (s) {
    case NI_CHECK_PENDING: return "pending";
    case NI_CHECK_CHECKING: return "checking";
    case NI_CHECK_VALID: return "valid";
    case NI_CHECK_RETEST: return "retest";
    case NI_CHECK_INVALID: return "invalid";
    case NI_CHECK_UNSUPPORTED: return "unsupported";
    case NI_CHECK_CONFIG_ERROR: return "config_error";
    case NI_CHECK_NETWORK_ERROR: return "network_error";
    case NI_CHECK_AUTH_FAILED: return "auth_failed";
    case NI_CHECK_TIMEOUT: return "timeout";
    case NI_CHECK_TLS_ERROR: return "tls_error";
    case NI_CHECK_REMOTE_ERROR: return "remote_error";
    case NI_CHECK_COUNT: break;
    }
    return "unknown";
}

const char *ni_check_via_name(ni_check_via_t v)
{
    switch (v) {
    case NI_CHECK_VIA_DEVICE: return "device";
    case NI_CHECK_VIA_CLOUD: return "cloud";
    }
    return "device";
}

ni_check_state_t ni_check_state_for(ni_result_t r)
{
    switch (r) {
    case NI_RESULT_OK:
        return NI_CHECK_VALID;
    case NI_RESULT_UNSUPPORTED:
        return NI_CHECK_UNSUPPORTED;
    case NI_RESULT_CONFIG_ERROR:
        return NI_CHECK_CONFIG_ERROR;
    case NI_RESULT_DNS_ERROR:
    case NI_RESULT_CONNECT_ERROR:
        return NI_CHECK_NETWORK_ERROR;
    case NI_RESULT_DEVICE_OFFLINE:
        /* Device-side: reported separately so it is never mistaken for the
         * node being dead (PRD §6.3). */
        return NI_CHECK_NETWORK_ERROR;
    case NI_RESULT_TIMEOUT:
        return NI_CHECK_TIMEOUT;
    case NI_RESULT_TLS_ERROR:
        return NI_CHECK_TLS_ERROR;
    case NI_RESULT_TLS_UNTRUSTED:
        /* The handshake completed and the peer spoke TLS; only its certificate
         * is not trusted. That is a different report from "not TLS at all": the
         * node did carry a TLS session, so it must not look like a dead host. */
        return NI_CHECK_TLS_ERROR;
    case NI_RESULT_AUTH_FAILED:
        return NI_CHECK_AUTH_FAILED;
    case NI_RESULT_PROTOCOL_ERROR:
    case NI_RESULT_PROXY_ERROR:
    case NI_RESULT_REMOTE_ERROR:
        return NI_CHECK_REMOTE_ERROR;
    case NI_RESULT_TOO_MANY:
        /* Not a node verdict, not a device-network verdict: leave it pending so
         * the scheduler simply comes back to it. */
        return NI_CHECK_PENDING;
    }
    return NI_CHECK_PENDING;
}

ni_check_reach_t ni_check_reach_for(ni_result_t r)
{
    switch (r) {
    case NI_RESULT_OK:
        return NI_REACH_PROXY;
    case NI_RESULT_DNS_ERROR:
    case NI_RESULT_DEVICE_OFFLINE:
        return NI_REACH_NONE;
    case NI_RESULT_CONNECT_ERROR:
    case NI_RESULT_TIMEOUT:
        /* A timeout cannot tell us whether the connect or the handshake hung,
         * so claim only what was certainly achieved: nothing. Reporting a
         * higher reach here would overstate what a timeout proves. */
        return NI_REACH_DNS;
    case NI_RESULT_TLS_ERROR:
        return NI_REACH_TCP;
    case NI_RESULT_TLS_UNTRUSTED:
        /* The handshake itself completed, so the claim that TLS was reached is
         * true; only the chain failed. Reporting TCP here would understate what
         * the check proved and hide a working-but-untrusted node. */
        return NI_REACH_TLS;
    case NI_RESULT_AUTH_FAILED:
        return NI_REACH_TLS;
    case NI_RESULT_PROTOCOL_ERROR:
    case NI_RESULT_PROXY_ERROR:
    case NI_RESULT_REMOTE_ERROR:
        return NI_REACH_AUTH;
    case NI_RESULT_UNSUPPORTED:
    case NI_RESULT_CONFIG_ERROR:
    case NI_RESULT_TOO_MANY:
        return NI_REACH_NONE;
    }
    return NI_REACH_NONE;
}

bool ni_result_is_node_fault(ni_result_t r)
{
    switch (r) {
    case NI_RESULT_TIMEOUT:
    case NI_RESULT_TLS_ERROR:
    case NI_RESULT_TLS_UNTRUSTED:
    case NI_RESULT_AUTH_FAILED:
    case NI_RESULT_PROTOCOL_ERROR:
    case NI_RESULT_PROXY_ERROR:
    case NI_RESULT_REMOTE_ERROR:
        return true;
    /* Everything below says nothing about the node itself. In particular a
     * DNS or connect failure *can* be the node's fault, but it can equally be
     * the network path, so it must not push a node towards INVALID (§6.3). */
    case NI_RESULT_OK:
    case NI_RESULT_UNSUPPORTED:
    case NI_RESULT_CONFIG_ERROR:
    case NI_RESULT_DNS_ERROR:
    case NI_RESULT_CONNECT_ERROR:
    case NI_RESULT_DEVICE_OFFLINE:
    case NI_RESULT_TOO_MANY:
        return false;
    }
    return false;
}

bool ni_result_retryable(ni_result_t r)
{
    switch (r) {
    case NI_RESULT_UNSUPPORTED:
    case NI_RESULT_CONFIG_ERROR:
        return false;
    case NI_RESULT_OK:
        return true; /* a valid node is re-checked for stability, not "retried" */
    default:
        return true;
    }
}

uint32_t ni_check_elapsed_ms(uint32_t started_ms, uint32_t finished_ms)
{
    /* Unsigned subtraction survives a single wraparound of the 32-bit clock. */
    const uint32_t d = finished_ms - started_ms;
    if (d == 0 || d > NI_CHECK_LATENCY_CAP_MS) {
        return 0;
    }
    return d;
}

uint32_t ni_check_timeout_clamp(uint32_t configured_ms)
{
    if (configured_ms == 0) {
        return NI_CHECK_TIMEOUT_DEFAULT_MS;
    }
    if (configured_ms < NI_CHECK_TIMEOUT_MIN_MS) {
        return NI_CHECK_TIMEOUT_MIN_MS;
    }
    if (configured_ms > NI_CHECK_TIMEOUT_MAX_MS) {
        return NI_CHECK_TIMEOUT_MAX_MS;
    }
    return configured_ms;
}

uint32_t ni_retest_interval_clamp(uint32_t configured_s)
{
    if (configured_s == 0) {
        return NI_RETEST_DEFAULT_S;
    }
    if (configured_s < NI_RETEST_MIN_S) {
        return NI_RETEST_MIN_S;
    }
    if (configured_s > NI_RETEST_MAX_S) {
        return NI_RETEST_MAX_S;
    }
    return configured_s;
}

bool ni_check_state_terminal(uint8_t state)
{
    return state == NI_CHECK_UNSUPPORTED || state == NI_CHECK_CONFIG_ERROR;
}

void ni_check_apply(ni_known_node_t *known, ni_result_t r, uint32_t now,
                    uint32_t latency_ms)
{
    if (known == NULL) {
        return;
    }
    known->last_check = now;

    if (r == NI_RESULT_OK) {
        known->state = NI_CHECK_VALID;
        known->fail_count = 0;
        if (known->success_count < UINT16_MAX) {
            known->success_count++;
        }
        if (latency_ms > 0) {
            known->latency_ms = latency_ms;
        }
        return;
    }

    /* Device-side or resource failure: the attempt did not judge the node.
     * Keep the previous verdict and leave both counters alone, otherwise a
     * flaky Wi-Fi link would eventually mark every node INVALID. */
    if (!ni_result_is_node_fault(r)) {
        const ni_check_state_t s = ni_check_state_for(r);
        if (s == NI_CHECK_UNSUPPORTED || s == NI_CHECK_CONFIG_ERROR) {
            /* Terminal verdicts come from the node's own configuration, so
             * they do describe the node: apply them. */
            known->state = (uint8_t)s;
        }
        /* Timeout is a node fault (handled below); everything else leaves the
         * stored state untouched. */
        if (r != NI_RESULT_TIMEOUT) {
            return;
        }
    }

    /* Node fault: count it, but never delete on the first timeout (§6.5). */
    if (known->fail_count < UINT16_MAX) {
        known->fail_count++;
    }
    if (known->fail_count >= NI_CHECK_FAIL_THRESHOLD) {
        known->state = NI_CHECK_INVALID;
    } else {
        known->state = NI_CHECK_RETEST;
    }
}
