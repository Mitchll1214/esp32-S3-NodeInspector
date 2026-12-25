/* Host test: check scheduling policy (stage 3, p3_sched).
 *
 * Contracts from PRD §6.4/§6.5 and §12.1:
 *   - concurrency is clamped to 1..2
 *   - an offline device claims nothing (a Wi-Fi drop never walks the queue)
 *   - priority / due-time / FIFO / fingerprint give a stable order
 *   - a failed node backs off instead of being retried in a tight loop
 *   - the watchdog reclaims an overrun check so a slot cannot leak
 */
#include "ni_test.h"

#include "nodeinsp/sched.h"

static ni_sched_entry_t mk(uint32_t fp, uint8_t prio, uint32_t queued,
                           uint32_t due)
{
    ni_sched_entry_t e;
    memset(&e, 0, sizeof(e));
    e.fingerprint = fp;
    e.priority = prio;
    e.queued_at = queued;
    e.next_due = due;
    return e;
}

static ni_sched_cfg_t cfg_default(void)
{
    ni_sched_cfg_t c;
    ni_sched_cfg_init(&c, 1, NI_CHECK_TIMEOUT_DEFAULT_MS, NI_RETEST_DEFAULT_S);
    return c;
}

static void test_concurrency_clamp(void)
{
    NI_CHECK(ni_sched_concurrency_clamp(0) == 1);
    NI_CHECK(ni_sched_concurrency_clamp(1) == 1);
    NI_CHECK(ni_sched_concurrency_clamp(2) == 2);
    /* PRD: "稳定后允许调整到 2" — never more on this hardware. */
    NI_CHECK(ni_sched_concurrency_clamp(3) == 2);
    NI_CHECK(ni_sched_concurrency_clamp(100) == 2);
}

static void test_cfg_init_clamps(void)
{
    ni_sched_cfg_t c;
    ni_sched_cfg_init(&c, 99, 1, 1);
    NI_CHECK(c.concurrency == 2);
    NI_CHECK(c.timeout_ms == NI_CHECK_TIMEOUT_MIN_MS);
    NI_CHECK(c.retest_s == NI_RETEST_MIN_S);
    ni_sched_cfg_init(NULL, 1, 1, 1); /* must not crash */
}

static void test_status(void)
{
    ni_sched_cfg_t c = cfg_default();
    NI_CHECK(ni_sched_status(NULL, 0, &c, true, 0) == NI_SCHED_EMPTY);

    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    NI_CHECK(ni_sched_status(q, 1, &c, true, 10) == NI_SCHED_READY);
    /* Offline beats its own queue. */
    NI_CHECK(ni_sched_status(q, 1, &c, false, 10) == NI_SCHED_BLOCKED_OFFLINE);
}

static void test_offline_claims_nothing(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[2] = {mk(1, 0, 0, 0), mk(2, 0, 0, 0)};
    NI_CHECK(ni_sched_pick(q, 2, &c, false, 100) == -1);
    NI_CHECK(!ni_sched_claim(q, 2, 0, &c, false, 100));
    NI_CHECK(q[0].in_flight == 0);
    NI_CHECK(ni_sched_wait_s(q, 2, &c, false, 100) == UINT32_MAX);

    /* Online again: it picks up normally, nothing was consumed while dark. */
    NI_CHECK(ni_sched_pick(q, 2, &c, true, 100) >= 0);
}

static void test_priority_order(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[3] = {
        mk(30, 0, 1, 0),
        mk(10, 5, 99, 0), /* highest priority but queued last */
        mk(20, 1, 2, 0),
    };
    NI_CHECK(ni_sched_pick(q, 3, &c, true, 10) == 1);
    q[1].in_flight = 1; /* only slot used */
    c.concurrency = 2;
    NI_CHECK(ni_sched_pick(q, 3, &c, true, 10) == 2); /* prio 1 beats prio 0 */
}

static void test_due_before_fifo(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[2] = {
        mk(1, 0, 0, 500),  /* queued first, but not due until 500 */
        mk(2, 0, 10, 100), /* newer, due earlier */
    };
    NI_CHECK(ni_sched_pick(q, 2, &c, true, 200) == 1);
}

static void test_fifo_and_tiebreak(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[2] = {mk(7, 0, 50, 0), mk(3, 0, 20, 0)};
    NI_CHECK(ni_sched_pick(q, 2, &c, true, 100) == 1); /* older queued_at */
    q[1].queued_at = q[0].queued_at = 5;
    NI_CHECK(ni_sched_pick(q, 2, &c, true, 100) == 1); /* smaller fp wins */
}

static void test_not_due(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 1000)};
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 999) == -1);
    NI_CHECK(ni_sched_wait_s(q, 1, &c, true, 999) == 1);
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 1000) == 0);
    NI_CHECK(ni_sched_wait_s(q, 1, &c, true, 1000) == 0);
}

static void test_concurrency_limit(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[3] = {mk(1, 0, 0, 0), mk(2, 0, 0, 0), mk(3, 0, 0, 0)};
    NI_CHECK(ni_sched_claim(q, 3, 0, &c, true, 10));
    NI_CHECK(q[0].in_flight == 1);
    NI_CHECK(q[0].last_attempt == 10);
    /* One slot only: nothing else may be claimed or picked. */
    NI_CHECK(ni_sched_status(q, 3, &c, true, 10) == NI_SCHED_BUSY);
    NI_CHECK(ni_sched_pick(q, 3, &c, true, 10) == -1);
    NI_CHECK(!ni_sched_claim(q, 3, 1, &c, true, 10));
    NI_CHECK(ni_sched_in_flight(q, 3) == 1);
}

static void test_claim_rejects_bad(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    NI_CHECK(!ni_sched_claim(q, 1, -1, &c, true, 0));
    NI_CHECK(!ni_sched_claim(q, 1, 1, &c, true, 0));
    NI_CHECK(!ni_sched_claim(NULL, 1, 0, &c, true, 0));
    /* A preview pick must not mutate the queue. */
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 0) == 0);
    NI_CHECK(q[0].in_flight == 0);
}

static void test_complete_ok(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    ni_sched_claim(q, 1, 0, &c, true, 100);
    ni_sched_complete(q, 1, 0, NI_RESULT_OK, &c, 120);
    NI_CHECK(q[0].in_flight == 0);
    /* Valid nodes are re-checked after the base interval, not immediately. */
    NI_CHECK(q[0].next_due == 120 + NI_RETEST_DEFAULT_S);
}

static void test_complete_failure_backs_off(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    ni_sched_claim(q, 1, 0, &c, true, 100);
    ni_sched_complete(q, 1, 0, NI_RESULT_TIMEOUT, &c, 100);
    /* Must not be claimable again at the same instant. */
    NI_CHECK(q[0].next_due > 100);
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 100) == -1);
}

static void test_complete_terminal(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    ni_sched_claim(q, 1, 0, &c, true, 0);
    ni_sched_complete(q, 1, 0, NI_RESULT_UNSUPPORTED, &c, 100);
    /* Unsupported nodes are not retried: they would just burn the budget. */
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 100) == -1);
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 0xEFFFFFFFu) == -1);
    NI_CHECK(ni_sched_wait_s(q, 1, &c, true, 100) == UINT32_MAX);
}

static void test_complete_oom_requeues(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    ni_sched_claim(q, 1, 0, &c, true, 0);
    ni_sched_complete(q, 1, 0, NI_RESULT_TOO_MANY, &c, 50);
    /* Out of memory is not a verdict, but it must not re-arm at `now` either:
     * a fast-failing check would spin claim→complete in a tight loop. One
     * second of retry delay is far below any retest interval. */
    NI_CHECK(q[0].next_due == 50 + NI_SCHED_NORETRO_RETRY_S);
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 50) == -1);
    NI_CHECK(ni_sched_pick(q, 1, &c, true, 50 + NI_SCHED_NORETRO_RETRY_S) == 0);
}

static void test_watchdog(void)
{
    ni_sched_cfg_t c;
    ni_sched_cfg_init(&c, 1, 12000, NI_RETEST_DEFAULT_S); /* 12 s */
    ni_sched_entry_t q[2] = {mk(1, 0, 0, 0), mk(2, 0, 0, 0)};
    NI_CHECK(ni_sched_watchdog(q, 2, &c, 1000) == -1); /* nothing in flight */
    ni_sched_claim(q, 2, 0, &c, true, 1000);
    NI_CHECK(ni_sched_watchdog(q, 2, &c, 1011) == -1); /* 11 s: still within */
    NI_CHECK(ni_sched_watchdog(q, 2, &c, 1012) == 0);  /* 12 s: overrun */
}

static void test_watchdog_clock_jump(void)
{
    ni_sched_cfg_t c = cfg_default();
    ni_sched_entry_t q[1] = {mk(1, 0, 0, 0)};
    ni_sched_claim(q, 1, 0, &c, true, 10000);
    /* Clock jumped backwards: must not reclaim. */
    NI_CHECK(ni_sched_watchdog(q, 1, &c, 5) == -1);
}

static void test_backoff_grows_and_caps(void)
{
    NI_CHECK(ni_sched_backoff_s(NI_RETEST_DEFAULT_S, 0) == NI_RETEST_DEFAULT_S);
    NI_CHECK(ni_sched_backoff_s(NI_RETEST_DEFAULT_S, 1) == NI_RETEST_DEFAULT_S * 2);
    NI_CHECK(ni_sched_backoff_s(NI_RETEST_DEFAULT_S, 2) == NI_RETEST_DEFAULT_S * 4);
    /* Never above the cap, and never below the minimum. */
    NI_CHECK(ni_sched_backoff_s(NI_RETEST_DEFAULT_S, 200) == NI_SCHED_BACKOFF_MAX_S);
    NI_CHECK(ni_sched_backoff_s(0, 0) == NI_RETEST_MIN_S);
}

static void test_wait(void)
{
    ni_sched_cfg_t c = cfg_default();
    NI_CHECK(ni_sched_wait_s(NULL, 0, &c, true, 0) == UINT32_MAX);
    ni_sched_entry_t q[2] = {mk(1, 0, 0, 300), mk(2, 0, 0, 200)};
    NI_CHECK(ni_sched_wait_s(q, 2, &c, true, 100) == 100); /* nearest */
    NI_CHECK(ni_sched_wait_s(q, 2, &c, true, 250) == 0);   /* one is due */
    /* All done: nothing waiting. */
    q[0].next_due = NI_SCHED_DONE_FAR;
    q[1].next_due = NI_SCHED_DONE_FAR;
    NI_CHECK(ni_sched_wait_s(q, 2, &c, true, 0) == UINT32_MAX);
}

static void test_names(void)
{
    NI_CHECK_STR_EQ(ni_sched_status_name(NI_SCHED_READY), "ready");
    NI_CHECK_STR_EQ(ni_sched_status_name(NI_SCHED_BLOCKED_OFFLINE),
                    "blocked_offline");
}

int main(void)
{
    test_concurrency_clamp();
    test_cfg_init_clamps();
    test_status();
    test_offline_claims_nothing();
    test_priority_order();
    test_due_before_fifo();
    test_fifo_and_tiebreak();
    test_not_due();
    test_concurrency_limit();
    test_claim_rejects_bad();
    test_complete_ok();
    test_complete_failure_backs_off();
    test_complete_terminal();
    test_complete_oom_requeues();
    test_watchdog();
    test_watchdog_clock_jump();
    test_backoff_grows_and_caps();
    test_wait();
    test_names();
    return ni_test_summary("sched");
}
