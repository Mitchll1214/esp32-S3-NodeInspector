/* Host test: check-result model and failure classification (stage 3, p3_model).
 *
 * The contracts that matter, all from PRD §6.2/§6.3/§6.5:
 *   - only L3 success makes a node VALID
 *   - UNSUPPORTED is never INVALID
 *   - a device-side failure (offline, OOM) never moves a node towards INVALID
 *   - one timeout does not delete a node; repeated node faults eventually do
 *   - a failure never erases a known-good latency
 */
#include "pi_test.h"

#include "proxyinsp/check.h"

static pi_proxy_row_t fresh_node(void)
{
    pi_proxy_row_t k;
    memset(&k, 0, sizeof(k));
    k.state = PI_CHECK_PENDING;
    return k;
}

static void test_state_mapping(void)
{
    /* Only L3 success is VALID. */
    PI_CHECK(pi_check_state_for(PI_RESULT_OK) == PI_CHECK_VALID);

    /* PRD §6.3: a mode we cannot check is UNSUPPORTED, never INVALID. */
    PI_CHECK(pi_check_state_for(PI_RESULT_UNSUPPORTED) == PI_CHECK_UNSUPPORTED);
    PI_CHECK(pi_check_state_for(PI_RESULT_UNSUPPORTED) != PI_CHECK_INVALID);

    PI_CHECK(pi_check_state_for(PI_RESULT_CONFIG_ERROR) == PI_CHECK_CONFIG_ERROR);
    PI_CHECK(pi_check_state_for(PI_RESULT_TIMEOUT) == PI_CHECK_TIMEOUT);
    PI_CHECK(pi_check_state_for(PI_RESULT_TLS_ERROR) == PI_CHECK_TLS_ERROR);
    PI_CHECK(pi_check_state_for(PI_RESULT_AUTH_FAILED) == PI_CHECK_AUTH_FAILED);
    PI_CHECK(pi_check_state_for(PI_RESULT_DNS_ERROR) == PI_CHECK_NETWORK_ERROR);
    PI_CHECK(pi_check_state_for(PI_RESULT_CONNECT_ERROR) == PI_CHECK_NETWORK_ERROR);
    PI_CHECK(pi_check_state_for(PI_RESULT_DEVICE_OFFLINE) == PI_CHECK_NETWORK_ERROR);
    PI_CHECK(pi_check_state_for(PI_RESULT_PROXY_ERROR) == PI_CHECK_REMOTE_ERROR);
    PI_CHECK(pi_check_state_for(PI_RESULT_REMOTE_ERROR) == PI_CHECK_REMOTE_ERROR);

    /* Out of memory is not a verdict: the node goes back in the queue. */
    PI_CHECK(pi_check_state_for(PI_RESULT_TOO_MANY) == PI_CHECK_PENDING);

    /* PENDING / CHECKING are lifecycle states this module never fabricates. */
    for (int r = 0; r <= PI_RESULT_TOO_MANY; r++) {
        const pi_check_state_t s = pi_check_state_for((pi_result_t)r);
        PI_CHECK(s != PI_CHECK_CHECKING);
    }
}

static void test_reach_never_overstates(pi_result_t r, pi_check_reach_t max_ok)
{
    /* The reach a result claims must not exceed what it actually proved. */
    PI_CHECK(pi_check_reach_for(r) <= max_ok);
}

static void test_reach(void)
{
    PI_CHECK(pi_check_reach_for(PI_RESULT_OK) == PI_REACH_PROXY);
    PI_CHECK(pi_check_reach_for(PI_RESULT_DNS_ERROR) == PI_REACH_NONE);
    PI_CHECK(pi_check_reach_for(PI_RESULT_DEVICE_OFFLINE) == PI_REACH_NONE);
    /* A timeout proves only that the name resolved, never that TLS or auth
     * completed: the timeout may have hit before the handshake. */
    PI_CHECK(pi_check_reach_for(PI_RESULT_TIMEOUT) <= PI_REACH_DNS);
    PI_CHECK(pi_check_reach_for(PI_RESULT_TLS_ERROR) == PI_REACH_TCP);
    PI_CHECK(pi_check_reach_for(PI_RESULT_AUTH_FAILED) == PI_REACH_TLS);
    PI_CHECK(pi_check_reach_for(PI_RESULT_PROXY_ERROR) == PI_REACH_AUTH);

    test_reach_never_overstates(PI_RESULT_TIMEOUT, PI_REACH_DNS);
    test_reach_never_overstates(PI_RESULT_TLS_ERROR, PI_REACH_TCP);
    test_reach_never_overstates(PI_RESULT_PROXY_ERROR, PI_REACH_AUTH);

    /* "Reached L2 but failed L3" must stay distinguishable from "never
     * connected" — that is the whole point of the separate reach field. */
    PI_CHECK(pi_check_reach_for(PI_RESULT_PROXY_ERROR) >
             pi_check_reach_for(PI_RESULT_CONNECT_ERROR));
}

static void test_node_fault(void)
{
    PI_CHECK(pi_result_is_node_fault(PI_RESULT_TIMEOUT));
    PI_CHECK(pi_result_is_node_fault(PI_RESULT_TLS_ERROR));
    PI_CHECK(pi_result_is_node_fault(PI_RESULT_AUTH_FAILED));
    PI_CHECK(pi_result_is_node_fault(PI_RESULT_PROXY_ERROR));

    /* Never the node's fault. */
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_DEVICE_OFFLINE));
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_TOO_MANY));
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_OK));
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_UNSUPPORTED));
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_CONFIG_ERROR));
    /* DNS/connect can be either side: they must not count against the node. */
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_DNS_ERROR));
    PI_CHECK(!pi_result_is_node_fault(PI_RESULT_CONNECT_ERROR));
}

static void test_retryable(void)
{
    PI_CHECK(!pi_result_retryable(PI_RESULT_UNSUPPORTED));
    PI_CHECK(!pi_result_retryable(PI_RESULT_CONFIG_ERROR));
    PI_CHECK(pi_result_retryable(PI_RESULT_TIMEOUT));
    PI_CHECK(pi_result_retryable(PI_RESULT_PROXY_ERROR));
    PI_CHECK(pi_result_retryable(PI_RESULT_DEVICE_OFFLINE));
}

static void test_elapsed(void)
{
    PI_CHECK(pi_check_elapsed_ms(1000, 1500) == 500);
    /* Clock wraparound must not produce a negative or huge latency. */
    PI_CHECK(pi_check_elapsed_ms(0xFFFFFF00u, 0x00000100u) == 512);
    /* A backwards jump (finished before started) reports 0, not garbage. */
    PI_CHECK(pi_check_elapsed_ms(2000, 1000) == 0);
    /* Absurd gaps are capped to 0 rather than reported as real latency. */
    PI_CHECK(pi_check_elapsed_ms(0, PI_CHECK_LATENCY_CAP_MS + 1) == 0);
}

static void test_clamps(void)
{
    /* A bad config row must not make the checker hang or give up instantly. */
    PI_CHECK(pi_check_timeout_clamp(0) == PI_CHECK_TIMEOUT_DEFAULT_MS);
    PI_CHECK(pi_check_timeout_clamp(1) == PI_CHECK_TIMEOUT_MIN_MS);
    PI_CHECK(pi_check_timeout_clamp(12000) == 12000);
    PI_CHECK(pi_check_timeout_clamp(999999) == PI_CHECK_TIMEOUT_MAX_MS);

    PI_CHECK(pi_retest_interval_clamp(0) == PI_RETEST_DEFAULT_S);
    PI_CHECK(pi_retest_interval_clamp(1) == PI_RETEST_MIN_S);
    PI_CHECK(pi_retest_interval_clamp(1800) == 1800);
    PI_CHECK(pi_retest_interval_clamp(999999) == PI_RETEST_MAX_S);
}

static void test_apply_success(void)
{
    pi_proxy_row_t k = fresh_node();
    k.fail_count = 2;
    k.state = PI_CHECK_RETEST;

    pi_check_apply(&k, PI_RESULT_OK, 5000, 120);
    PI_CHECK(k.state == PI_CHECK_VALID);
    PI_CHECK(k.fail_count == 0);
    PI_CHECK(k.success_count == 1);
    PI_CHECK(k.latency_ms == 120);
    PI_CHECK(k.last_check == 5000);
}

static void test_apply_single_timeout_does_not_delete(void)
{
    /* PRD §6.5: "不得因一次临时超时就永久删除节点". */
    pi_proxy_row_t k = fresh_node();
    k.state = PI_CHECK_VALID;
    k.latency_ms = 90;

    pi_check_apply(&k, PI_RESULT_TIMEOUT, 100, 0);
    PI_CHECK(k.state == PI_CHECK_RETEST);
    PI_CHECK(k.state != PI_CHECK_INVALID);
    PI_CHECK(k.fail_count == 1);
    /* A failure must not erase a known-good latency. */
    PI_CHECK(k.latency_ms == 90);
}

static void test_apply_repeated_output(void)
{
    pi_proxy_row_t k = fresh_node();
    for (unsigned i = 1; i < PI_CHECK_FAIL_THRESHOLD; i++) {
        pi_check_apply(&k, PI_RESULT_PROXY_ERROR, 100u * i, 0);
        PI_CHECK(k.state == PI_CHECK_RETEST);
        PI_CHECK(k.fail_count == i);
    }
    pi_check_apply(&k, PI_RESULT_PROXY_ERROR, 999, 0);
    PI_CHECK(k.fail_count == PI_CHECK_FAIL_THRESHOLD);
    PI_CHECK(k.state == PI_CHECK_INVALID);
}

static void test_apply_device_offline_never_invalidates(void)
{
    /* The device loses Wi-Fi: no node may be marked INVALID for that, however
     * many attempts fail (§6.3/§12.1). */
    pi_proxy_row_t k = fresh_node();
    k.state = PI_CHECK_VALID;
    for (int i = 0; i < 50; i++) {
        pi_check_apply(&k, PI_RESULT_DEVICE_OFFLINE, (uint32_t)i, 0);
    }
    PI_CHECK(k.state == PI_CHECK_VALID);
    PI_CHECK(k.fail_count == 0);
    PI_CHECK(k.success_count == 0);
}

static void test_apply_oom_keeps_state(void)
{
    pi_proxy_row_t k = fresh_node();
    k.state = PI_CHECK_RETEST;
    k.fail_count = 1;
    pi_check_apply(&k, PI_RESULT_TOO_MANY, 10, 0);
    PI_CHECK(k.state == PI_CHECK_RETEST);
    PI_CHECK(k.fail_count == 1);
}

static void test_apply_terminal_states(void)
{
    /* Unsupported / config error come from the node's own config, so they are
     * terminal verdicts — but they are never INVALID. */
    pi_proxy_row_t k = fresh_node();
    pi_check_apply(&k, PI_RESULT_UNSUPPORTED, 10, 0);
    PI_CHECK(k.state == PI_CHECK_UNSUPPORTED);
    PI_CHECK(k.fail_count == 0);
    PI_CHECK(pi_check_state_terminal(PI_CHECK_UNSUPPORTED));

    k = fresh_node();
    pi_check_apply(&k, PI_RESULT_CONFIG_ERROR, 10, 0);
    PI_CHECK(k.state == PI_CHECK_CONFIG_ERROR);
    PI_CHECK(pi_check_state_terminal(PI_CHECK_CONFIG_ERROR));

    PI_CHECK(!pi_check_state_terminal(PI_CHECK_VALID));
    PI_CHECK(!pi_check_state_terminal(PI_CHECK_RETEST));
    PI_CHECK(!pi_check_state_terminal(PI_CHECK_INVALID));
}

static void test_apply_recovery(void)
{
    /* A node that went RETEST can come back to VALID (§6.5 recovery). */
    pi_proxy_row_t k = fresh_node();
    pi_check_apply(&k, PI_RESULT_TIMEOUT, 10, 0);
    PI_CHECK(k.state == PI_CHECK_RETEST);
    pi_check_apply(&k, PI_RESULT_OK, 20, 77);
    PI_CHECK(k.state == PI_CHECK_VALID);
    PI_CHECK(k.fail_count == 0);
    PI_CHECK(k.latency_ms == 77);
}

static void test_nulls_and_names(void)
{
    /* A NULL record must be ignored, not crash. */
    pi_check_apply(NULL, PI_RESULT_OK, 0, 0);

    for (int r = 0; r <= PI_RESULT_TOO_MANY; r++) {
        PI_CHECK(pi_result_name((pi_result_t)r) != NULL);
        PI_CHECK(pi_result_name((pi_result_t)r)[0] != '\0');
    }
    PI_CHECK_STR_EQ(pi_result_name(PI_RESULT_OK), "ok");
    PI_CHECK_STR_EQ(pi_result_name(PI_RESULT_TLS_ERROR), "tls_error");
    PI_CHECK_STR_EQ(pi_check_reach_name(PI_REACH_PROXY), "proxy");
}

int main(void)
{
    test_state_mapping();
    test_reach();
    test_node_fault();
    test_retryable();
    test_elapsed();
    test_clamps();
    test_apply_success();
    test_apply_single_timeout_does_not_delete();
    test_apply_repeated_output();
    test_apply_device_offline_never_invalidates();
    test_apply_oom_keeps_state();
    test_apply_terminal_states();
    test_apply_recovery();
    test_nulls_and_names();
    return pi_test_summary("check");
}
