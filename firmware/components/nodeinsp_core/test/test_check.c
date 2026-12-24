/* Host test: check-result model and failure classification (stage 3, p3_model).
 *
 * The contracts that matter, all from PRD §6.2/§6.3/§6.5:
 *   - only L3 success makes a node VALID
 *   - UNSUPPORTED is never INVALID
 *   - a device-side failure (offline, OOM) never moves a node towards INVALID
 *   - one timeout does not delete a node; repeated node faults eventually do
 *   - a failure never erases a known-good latency
 */
#include "ni_test.h"

#include "nodeinsp/check.h"

static ni_known_node_t fresh_node(void)
{
    ni_known_node_t k;
    memset(&k, 0, sizeof(k));
    k.state = NI_CHECK_PENDING;
    return k;
}

static void test_state_mapping(void)
{
    /* Only L3 success is VALID. */
    NI_CHECK(ni_check_state_for(NI_RESULT_OK) == NI_CHECK_VALID);

    /* PRD §6.3: a mode we cannot check is UNSUPPORTED, never INVALID. */
    NI_CHECK(ni_check_state_for(NI_RESULT_UNSUPPORTED) == NI_CHECK_UNSUPPORTED);
    NI_CHECK(ni_check_state_for(NI_RESULT_UNSUPPORTED) != NI_CHECK_INVALID);

    NI_CHECK(ni_check_state_for(NI_RESULT_CONFIG_ERROR) == NI_CHECK_CONFIG_ERROR);
    NI_CHECK(ni_check_state_for(NI_RESULT_TIMEOUT) == NI_CHECK_TIMEOUT);
    NI_CHECK(ni_check_state_for(NI_RESULT_TLS_ERROR) == NI_CHECK_TLS_ERROR);
    NI_CHECK(ni_check_state_for(NI_RESULT_AUTH_FAILED) == NI_CHECK_AUTH_FAILED);
    NI_CHECK(ni_check_state_for(NI_RESULT_DNS_ERROR) == NI_CHECK_NETWORK_ERROR);
    NI_CHECK(ni_check_state_for(NI_RESULT_CONNECT_ERROR) == NI_CHECK_NETWORK_ERROR);
    NI_CHECK(ni_check_state_for(NI_RESULT_DEVICE_OFFLINE) == NI_CHECK_NETWORK_ERROR);
    NI_CHECK(ni_check_state_for(NI_RESULT_PROXY_ERROR) == NI_CHECK_REMOTE_ERROR);
    NI_CHECK(ni_check_state_for(NI_RESULT_REMOTE_ERROR) == NI_CHECK_REMOTE_ERROR);

    /* Out of memory is not a verdict: the node goes back in the queue. */
    NI_CHECK(ni_check_state_for(NI_RESULT_TOO_MANY) == NI_CHECK_PENDING);

    /* PENDING / CHECKING are lifecycle states this module never fabricates. */
    for (int r = 0; r <= NI_RESULT_TOO_MANY; r++) {
        const ni_check_state_t s = ni_check_state_for((ni_result_t)r);
        NI_CHECK(s != NI_CHECK_CHECKING);
    }
}

static void test_reach_never_overstates(ni_result_t r, ni_check_reach_t max_ok)
{
    /* The reach a result claims must not exceed what it actually proved. */
    NI_CHECK(ni_check_reach_for(r) <= max_ok);
}

static void test_reach(void)
{
    NI_CHECK(ni_check_reach_for(NI_RESULT_OK) == NI_REACH_PROXY);
    NI_CHECK(ni_check_reach_for(NI_RESULT_DNS_ERROR) == NI_REACH_NONE);
    NI_CHECK(ni_check_reach_for(NI_RESULT_DEVICE_OFFLINE) == NI_REACH_NONE);
    /* A timeout proves only that the name resolved, never that TLS or auth
     * completed: the timeout may have hit before the handshake. */
    NI_CHECK(ni_check_reach_for(NI_RESULT_TIMEOUT) <= NI_REACH_DNS);
    NI_CHECK(ni_check_reach_for(NI_RESULT_TLS_ERROR) == NI_REACH_TCP);
    NI_CHECK(ni_check_reach_for(NI_RESULT_AUTH_FAILED) == NI_REACH_TLS);
    NI_CHECK(ni_check_reach_for(NI_RESULT_PROXY_ERROR) == NI_REACH_AUTH);

    test_reach_never_overstates(NI_RESULT_TIMEOUT, NI_REACH_DNS);
    test_reach_never_overstates(NI_RESULT_TLS_ERROR, NI_REACH_TCP);
    test_reach_never_overstates(NI_RESULT_PROXY_ERROR, NI_REACH_AUTH);

    /* "Reached L2 but failed L3" must stay distinguishable from "never
     * connected" — that is the whole point of the separate reach field. */
    NI_CHECK(ni_check_reach_for(NI_RESULT_PROXY_ERROR) >
             ni_check_reach_for(NI_RESULT_CONNECT_ERROR));
}

static void test_node_fault(void)
{
    NI_CHECK(ni_result_is_node_fault(NI_RESULT_TIMEOUT));
    NI_CHECK(ni_result_is_node_fault(NI_RESULT_TLS_ERROR));
    NI_CHECK(ni_result_is_node_fault(NI_RESULT_AUTH_FAILED));
    NI_CHECK(ni_result_is_node_fault(NI_RESULT_PROXY_ERROR));

    /* Never the node's fault. */
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_DEVICE_OFFLINE));
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_TOO_MANY));
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_OK));
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_UNSUPPORTED));
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_CONFIG_ERROR));
    /* DNS/connect can be either side: they must not count against the node. */
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_DNS_ERROR));
    NI_CHECK(!ni_result_is_node_fault(NI_RESULT_CONNECT_ERROR));
}

static void test_retryable(void)
{
    NI_CHECK(!ni_result_retryable(NI_RESULT_UNSUPPORTED));
    NI_CHECK(!ni_result_retryable(NI_RESULT_CONFIG_ERROR));
    NI_CHECK(ni_result_retryable(NI_RESULT_TIMEOUT));
    NI_CHECK(ni_result_retryable(NI_RESULT_PROXY_ERROR));
    NI_CHECK(ni_result_retryable(NI_RESULT_DEVICE_OFFLINE));
}

static void test_elapsed(void)
{
    NI_CHECK(ni_check_elapsed_ms(1000, 1500) == 500);
    /* Clock wraparound must not produce a negative or huge latency. */
    NI_CHECK(ni_check_elapsed_ms(0xFFFFFF00u, 0x00000100u) == 512);
    /* A backwards jump (finished before started) reports 0, not garbage. */
    NI_CHECK(ni_check_elapsed_ms(2000, 1000) == 0);
    /* Absurd gaps are capped to 0 rather than reported as real latency. */
    NI_CHECK(ni_check_elapsed_ms(0, NI_CHECK_LATENCY_CAP_MS + 1) == 0);
}

static void test_clamps(void)
{
    /* A bad config row must not make the checker hang or give up instantly. */
    NI_CHECK(ni_check_timeout_clamp(0) == NI_CHECK_TIMEOUT_DEFAULT_MS);
    NI_CHECK(ni_check_timeout_clamp(1) == NI_CHECK_TIMEOUT_MIN_MS);
    NI_CHECK(ni_check_timeout_clamp(12000) == 12000);
    NI_CHECK(ni_check_timeout_clamp(999999) == NI_CHECK_TIMEOUT_MAX_MS);

    NI_CHECK(ni_retest_interval_clamp(0) == NI_RETEST_DEFAULT_S);
    NI_CHECK(ni_retest_interval_clamp(1) == NI_RETEST_MIN_S);
    NI_CHECK(ni_retest_interval_clamp(1800) == 1800);
    NI_CHECK(ni_retest_interval_clamp(999999) == NI_RETEST_MAX_S);
}

static void test_apply_success(void)
{
    ni_known_node_t k = fresh_node();
    k.fail_count = 2;
    k.state = NI_CHECK_RETEST;

    ni_check_apply(&k, NI_RESULT_OK, 5000, 120);
    NI_CHECK(k.state == NI_CHECK_VALID);
    NI_CHECK(k.fail_count == 0);
    NI_CHECK(k.success_count == 1);
    NI_CHECK(k.latency_ms == 120);
    NI_CHECK(k.last_check == 5000);
}

static void test_apply_single_timeout_does_not_delete(void)
{
    /* PRD §6.5: "不得因一次临时超时就永久删除节点". */
    ni_known_node_t k = fresh_node();
    k.state = NI_CHECK_VALID;
    k.latency_ms = 90;

    ni_check_apply(&k, NI_RESULT_TIMEOUT, 100, 0);
    NI_CHECK(k.state == NI_CHECK_RETEST);
    NI_CHECK(k.state != NI_CHECK_INVALID);
    NI_CHECK(k.fail_count == 1);
    /* A failure must not erase a known-good latency. */
    NI_CHECK(k.latency_ms == 90);
}

static void test_apply_repeated_output(void)
{
    ni_known_node_t k = fresh_node();
    for (unsigned i = 1; i < NI_CHECK_FAIL_THRESHOLD; i++) {
        ni_check_apply(&k, NI_RESULT_PROXY_ERROR, 100u * i, 0);
        NI_CHECK(k.state == NI_CHECK_RETEST);
        NI_CHECK(k.fail_count == i);
    }
    ni_check_apply(&k, NI_RESULT_PROXY_ERROR, 999, 0);
    NI_CHECK(k.fail_count == NI_CHECK_FAIL_THRESHOLD);
    NI_CHECK(k.state == NI_CHECK_INVALID);
}

static void test_apply_device_offline_never_invalidates(void)
{
    /* The device loses Wi-Fi: no node may be marked INVALID for that, however
     * many attempts fail (§6.3/§12.1). */
    ni_known_node_t k = fresh_node();
    k.state = NI_CHECK_VALID;
    for (int i = 0; i < 50; i++) {
        ni_check_apply(&k, NI_RESULT_DEVICE_OFFLINE, (uint32_t)i, 0);
    }
    NI_CHECK(k.state == NI_CHECK_VALID);
    NI_CHECK(k.fail_count == 0);
    NI_CHECK(k.success_count == 0);
}

static void test_apply_oom_keeps_state(void)
{
    ni_known_node_t k = fresh_node();
    k.state = NI_CHECK_RETEST;
    k.fail_count = 1;
    ni_check_apply(&k, NI_RESULT_TOO_MANY, 10, 0);
    NI_CHECK(k.state == NI_CHECK_RETEST);
    NI_CHECK(k.fail_count == 1);
}

static void test_apply_terminal_states(void)
{
    /* Unsupported / config error come from the node's own config, so they are
     * terminal verdicts — but they are never INVALID. */
    ni_known_node_t k = fresh_node();
    ni_check_apply(&k, NI_RESULT_UNSUPPORTED, 10, 0);
    NI_CHECK(k.state == NI_CHECK_UNSUPPORTED);
    NI_CHECK(k.fail_count == 0);
    NI_CHECK(ni_check_state_terminal(NI_CHECK_UNSUPPORTED));

    k = fresh_node();
    ni_check_apply(&k, NI_RESULT_CONFIG_ERROR, 10, 0);
    NI_CHECK(k.state == NI_CHECK_CONFIG_ERROR);
    NI_CHECK(ni_check_state_terminal(NI_CHECK_CONFIG_ERROR));

    NI_CHECK(!ni_check_state_terminal(NI_CHECK_VALID));
    NI_CHECK(!ni_check_state_terminal(NI_CHECK_RETEST));
    NI_CHECK(!ni_check_state_terminal(NI_CHECK_INVALID));
}

static void test_apply_recovery(void)
{
    /* A node that went RETEST can come back to VALID (§6.5 recovery). */
    ni_known_node_t k = fresh_node();
    ni_check_apply(&k, NI_RESULT_TIMEOUT, 10, 0);
    NI_CHECK(k.state == NI_CHECK_RETEST);
    ni_check_apply(&k, NI_RESULT_OK, 20, 77);
    NI_CHECK(k.state == NI_CHECK_VALID);
    NI_CHECK(k.fail_count == 0);
    NI_CHECK(k.latency_ms == 77);
}

static void test_nulls_and_names(void)
{
    /* A NULL record must be ignored, not crash. */
    ni_check_apply(NULL, NI_RESULT_OK, 0, 0);

    for (int r = 0; r <= NI_RESULT_TOO_MANY; r++) {
        NI_CHECK(ni_result_name((ni_result_t)r) != NULL);
        NI_CHECK(ni_result_name((ni_result_t)r)[0] != '\0');
    }
    NI_CHECK_STR_EQ(ni_result_name(NI_RESULT_OK), "ok");
    NI_CHECK_STR_EQ(ni_result_name(NI_RESULT_TLS_ERROR), "tls_error");
    NI_CHECK_STR_EQ(ni_check_reach_name(NI_REACH_PROXY), "proxy");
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
    return ni_test_summary("check");
}
