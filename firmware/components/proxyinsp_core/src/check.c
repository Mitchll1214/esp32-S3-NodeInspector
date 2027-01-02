/* Check-result model and failure classification (stage 3, p3_model).
 *
 * Pure C, no allocation. Every rule that decides what a failed check *means*
 * lives here so it can be tested on a host; see check.h for the contract. */
#include "proxyinsp/check.h"

#include <string.h>

const char *pi_check_reach_name(pi_check_reach_t r)
{
    switch (r) {
    case PI_REACH_NONE: return "none";
    case PI_REACH_DNS: return "dns";
    case PI_REACH_TCP: return "tcp";
    case PI_REACH_TLS: return "tls";
    case PI_REACH_AUTH: return "auth";
    case PI_REACH_PROXY: return "proxy";
    }
    return "none";
}

const char *pi_result_name(pi_result_t r)
{
    switch (r) {
    case PI_RESULT_OK: return "ok";
    case PI_RESULT_UNSUPPORTED: return "unsupported";
    case PI_RESULT_CONFIG_ERROR: return "config_error";
    case PI_RESULT_DNS_ERROR: return "dns_error";
    case PI_RESULT_CONNECT_ERROR: return "connect_error";
    case PI_RESULT_DEVICE_OFFLINE: return "device_offline";
    case PI_RESULT_TIMEOUT: return "timeout";
    case PI_RESULT_TLS_ERROR: return "tls_error";
    case PI_RESULT_TLS_UNTRUSTED: return "tls_untrusted";
    case PI_RESULT_AUTH_FAILED: return "auth_failed";
    case PI_RESULT_PROTOCOL_ERROR: return "protocol_error";
    case PI_RESULT_PROXY_ERROR: return "proxy_error";
    case PI_RESULT_REMOTE_ERROR: return "remote_error";
    case PI_RESULT_TOO_MANY: return "out_of_memory";
    }
    return "unknown";
}

const char *pi_check_state_name(pi_check_state_t s)
{
    switch (s) {
    case PI_CHECK_PENDING: return "pending";
    case PI_CHECK_CHECKING: return "checking";
    case PI_CHECK_VALID: return "valid";
    case PI_CHECK_RETEST: return "retest";
    case PI_CHECK_INVALID: return "invalid";
    case PI_CHECK_UNSUPPORTED: return "unsupported";
    case PI_CHECK_CONFIG_ERROR: return "config_error";
    case PI_CHECK_NETWORK_ERROR: return "network_error";
    case PI_CHECK_AUTH_FAILED: return "auth_failed";
    case PI_CHECK_TIMEOUT: return "timeout";
    case PI_CHECK_TLS_ERROR: return "tls_error";
    case PI_CHECK_REMOTE_ERROR: return "remote_error";
    case PI_CHECK_COUNT: break;
    }
    return "unknown";
}

const char *pi_check_via_name(pi_check_via_t v)
{
    switch (v) {
    case PI_CHECK_VIA_DEVICE: return "device";
    case PI_CHECK_VIA_CLOUD: return "cloud";
    }
    return "device";
}

pi_check_state_t pi_check_state_for(pi_result_t r)
{
    switch (r) {
    case PI_RESULT_OK:
        return PI_CHECK_VALID;
    case PI_RESULT_UNSUPPORTED:
        return PI_CHECK_UNSUPPORTED;
    case PI_RESULT_CONFIG_ERROR:
        return PI_CHECK_CONFIG_ERROR;
    case PI_RESULT_DNS_ERROR:
    case PI_RESULT_CONNECT_ERROR:
        return PI_CHECK_NETWORK_ERROR;
    case PI_RESULT_DEVICE_OFFLINE:
        /* Device-side: reported separately so it is never mistaken for the
         * node being dead (PRD §6.3). */
        return PI_CHECK_NETWORK_ERROR;
    case PI_RESULT_TIMEOUT:
        return PI_CHECK_TIMEOUT;
    case PI_RESULT_TLS_ERROR:
        return PI_CHECK_TLS_ERROR;
    case PI_RESULT_TLS_UNTRUSTED:
        /* The handshake completed and the peer spoke TLS; only its certificate
         * is not trusted. That is a different report from "not TLS at all": the
         * node did carry a TLS session, so it must not look like a dead host. */
        return PI_CHECK_TLS_ERROR;
    case PI_RESULT_AUTH_FAILED:
        return PI_CHECK_AUTH_FAILED;
    case PI_RESULT_PROTOCOL_ERROR:
    case PI_RESULT_PROXY_ERROR:
    case PI_RESULT_REMOTE_ERROR:
        return PI_CHECK_REMOTE_ERROR;
    case PI_RESULT_TOO_MANY:
        /* Not a node verdict, not a device-network verdict: leave it pending so
         * the scheduler simply comes back to it. */
        return PI_CHECK_PENDING;
    }
    return PI_CHECK_PENDING;
}

pi_check_reach_t pi_check_reach_for(pi_result_t r)
{
    switch (r) {
    case PI_RESULT_OK:
        return PI_REACH_PROXY;
    case PI_RESULT_DNS_ERROR:
    case PI_RESULT_DEVICE_OFFLINE:
        return PI_REACH_NONE;
    case PI_RESULT_CONNECT_ERROR:
    case PI_RESULT_TIMEOUT:
        /* A timeout cannot tell us whether the connect or the handshake hung,
         * so claim only what was certainly achieved: nothing. Reporting a
         * higher reach here would overstate what a timeout proves. */
        return PI_REACH_DNS;
    case PI_RESULT_TLS_ERROR:
        return PI_REACH_TCP;
    case PI_RESULT_TLS_UNTRUSTED:
        /* The handshake itself completed, so the claim that TLS was reached is
         * true; only the chain failed. Reporting TCP here would understate what
         * the check proved and hide a working-but-untrusted node. */
        return PI_REACH_TLS;
    case PI_RESULT_AUTH_FAILED:
        return PI_REACH_TLS;
    case PI_RESULT_PROTOCOL_ERROR:
    case PI_RESULT_PROXY_ERROR:
    case PI_RESULT_REMOTE_ERROR:
        return PI_REACH_AUTH;
    case PI_RESULT_UNSUPPORTED:
    case PI_RESULT_CONFIG_ERROR:
    case PI_RESULT_TOO_MANY:
        return PI_REACH_NONE;
    }
    return PI_REACH_NONE;
}

bool pi_result_is_node_fault(pi_result_t r)
{
    switch (r) {
    case PI_RESULT_TIMEOUT:
    case PI_RESULT_TLS_ERROR:
    case PI_RESULT_TLS_UNTRUSTED:
    case PI_RESULT_AUTH_FAILED:
    case PI_RESULT_PROTOCOL_ERROR:
    case PI_RESULT_PROXY_ERROR:
    case PI_RESULT_REMOTE_ERROR:
        return true;
    /* Everything below says nothing about the node itself. In particular a
     * DNS or connect failure *can* be the node's fault, but it can equally be
     * the network path, so it must not push a node towards INVALID (§6.3). */
    case PI_RESULT_OK:
    case PI_RESULT_UNSUPPORTED:
    case PI_RESULT_CONFIG_ERROR:
    case PI_RESULT_DNS_ERROR:
    case PI_RESULT_CONNECT_ERROR:
    case PI_RESULT_DEVICE_OFFLINE:
    case PI_RESULT_TOO_MANY:
        return false;
    }
    return false;
}

bool pi_result_retryable(pi_result_t r)
{
    switch (r) {
    case PI_RESULT_UNSUPPORTED:
    case PI_RESULT_CONFIG_ERROR:
        return false;
    case PI_RESULT_OK:
        return true; /* a valid node is re-checked for stability, not "retried" */
    default:
        return true;
    }
}

uint32_t pi_check_elapsed_ms(uint32_t started_ms, uint32_t finished_ms)
{
    /* Unsigned subtraction survives a single wraparound of the 32-bit clock. */
    const uint32_t d = finished_ms - started_ms;
    if (d == 0 || d > PI_CHECK_LATENCY_CAP_MS) {
        return 0;
    }
    return d;
}

uint32_t pi_check_timeout_clamp(uint32_t configured_ms)
{
    if (configured_ms == 0) {
        return PI_CHECK_TIMEOUT_DEFAULT_MS;
    }
    if (configured_ms < PI_CHECK_TIMEOUT_MIN_MS) {
        return PI_CHECK_TIMEOUT_MIN_MS;
    }
    if (configured_ms > PI_CHECK_TIMEOUT_MAX_MS) {
        return PI_CHECK_TIMEOUT_MAX_MS;
    }
    return configured_ms;
}

uint32_t pi_retest_interval_clamp(uint32_t configured_s)
{
    if (configured_s == 0) {
        return PI_RETEST_DEFAULT_S;
    }
    if (configured_s < PI_RETEST_MIN_S) {
        return PI_RETEST_MIN_S;
    }
    if (configured_s > PI_RETEST_MAX_S) {
        return PI_RETEST_MAX_S;
    }
    return configured_s;
}

bool pi_check_state_terminal(uint8_t state)
{
    return state == PI_CHECK_UNSUPPORTED || state == PI_CHECK_CONFIG_ERROR;
}

void pi_check_apply(pi_proxy_row_t *known, pi_result_t r, uint32_t now,
                    uint32_t latency_ms)
{
    if (known == NULL) {
        return;
    }
    known->last_check = now;

    if (r == PI_RESULT_OK) {
        known->state = PI_CHECK_VALID;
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
    if (!pi_result_is_node_fault(r)) {
        const pi_check_state_t s = pi_check_state_for(r);
        if (s == PI_CHECK_UNSUPPORTED || s == PI_CHECK_CONFIG_ERROR) {
            /* Terminal verdicts come from the node's own configuration, so
             * they do describe the node: apply them. */
            known->state = (uint8_t)s;
        }
        /* Timeout is a node fault (handled below); everything else leaves the
         * stored state untouched. */
        if (r != PI_RESULT_TIMEOUT) {
            return;
        }
    }

    /* Node fault: count it, but never delete on the first timeout (§6.5). */
    if (known->fail_count < UINT16_MAX) {
        known->fail_count++;
    }
    if (known->fail_count >= PI_CHECK_FAIL_THRESHOLD) {
        known->state = PI_CHECK_INVALID;
    } else {
        known->state = PI_CHECK_RETEST;
    }
}
